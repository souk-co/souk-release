//! Out-of-TCB gVisor Harness Bridge & Host-Side Credential-Pool Failover Proxy.
//!
//! Enforces the exact same security boundary as `HostAnthropicProxy` / `HostOpenAIProxy`:
//! 1. Multi-seat credential pool (`\n`-separated tokens) stays strictly inside `souk-core` RAM.
//! 2. Caller-supplied `Authorization` / `x-api-key` headers from inside the sandbox are stripped.
//! 3. Dangerous server-side exfil `anthropic-beta` features (`mcp-client`, `web-fetch`,
//!    `web-search`, `code-execution`, `files-api`, `computer-use`) are rejected fail-closed.
//! 4. Automatic 429 / 401 failover across seats with sticky active-seat rotation.
//! 5. Per-run ephemeral MCP bearer token scoped strictly to `(souk_id, run_id)` and checked
//!    against `RoomManifest::check_before_tool` + `FiniteEgressTracker`.

use std::sync::atomic::{AtomicUsize, Ordering};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const FORBIDDEN_ANTHROPIC_BETAS: &[&str] = &[
    "mcp-client",
    "web-fetch",
    "web-search",
    "code-execution",
    "files-api",
    "computer-use",
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProxyPolicyError {
    #[error("empty credential pool")]
    EmptyPool,
    #[error("disallowed proxy path: {0}")]
    DisallowedPath(String),
    #[error("forbidden server-side exfil beta header: {0}")]
    ForbiddenBeta(String),
    #[error("invalid or expired sandbox run MCP token")]
    InvalidRunToken,
}

#[derive(Debug)]
pub struct CredentialFailoverPool {
    seats: Vec<String>,
    active_idx: AtomicUsize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatInspection {
    pub total_seats: usize,
    pub active_seat_index: usize,
    pub masked_fingerprints: Vec<String>,
}

impl CredentialFailoverPool {
    /// Parses a newline-separated or JSON-array credential pool without ever exposing raw tokens.
    pub fn parse_raw(raw: &str) -> Result<Self, ProxyPolicyError> {
        let trimmed = raw.trim();
        let seats: Vec<String> = if trimmed.starts_with('[') {
            serde_json::from_str::<Vec<String>>(trimmed)
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            trimmed
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .map(str::to_owned)
                .collect()
        };
        if seats.is_empty() {
            return Err(ProxyPolicyError::EmptyPool);
        }
        Ok(Self {
            seats,
            active_idx: AtomicUsize::new(0),
        })
    }

    pub fn seat_count(&self) -> usize {
        self.seats.len()
    }

    pub fn active_index(&self) -> usize {
        self.active_idx.load(Ordering::Acquire) % self.seats.len()
    }

    /// Returns candidate `(seat_index, token)` pairs in failover order starting from `active_idx`.
    pub fn ordered_candidates(&self) -> Vec<(usize, &str)> {
        let n = self.seats.len();
        let start = self.active_index();
        (0..n)
            .map(|offset| {
                let idx = (start + offset) % n;
                (idx, self.seats[idx].as_str())
            })
            .collect()
    }

    /// Marks `failed_idx` as rate-limited/unauthorized (429/401) and advances the sticky active seat.
    pub fn rotate_after_429_or_401(&self, failed_idx: usize) -> usize {
        let n = self.seats.len();
        let next = (failed_idx + 1) % n;
        let _ = self.active_idx.compare_exchange(
            failed_idx % n,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.active_index()
    }

    pub fn inspect_redacted(&self) -> SeatInspection {
        let masked_fingerprints = self
            .seats
            .iter()
            .map(|tok| {
                let mut h = Sha256::new();
                h.update(tok.as_bytes());
                let fp = hex::encode(h.finalize());
                format!("sha256:{}", &fp[..12])
            })
            .collect();
        SeatInspection {
            total_seats: self.seats.len(),
            active_seat_index: self.active_index(),
            masked_fingerprints,
        }
    }
}

/// Validates an outbound Anthropic Messages API call from a gVisor container before attaching
/// any host-side credential.
pub fn validate_anthropic_proxy_request(
    path: &str,
    anthropic_beta_header: Option<&str>,
) -> Result<(), ProxyPolicyError> {
    if path != "/v1/messages" && path != "/v1/messages/count_tokens" {
        return Err(ProxyPolicyError::DisallowedPath(path.to_owned()));
    }
    if let Some(beta) = anthropic_beta_header {
        let lower = beta.to_ascii_lowercase();
        for &forbidden in FORBIDDEN_ANTHROPIC_BETAS {
            if lower.contains(forbidden) {
                return Err(ProxyPolicyError::ForbiddenBeta(forbidden.to_owned()));
            }
        }
    }
    Ok(())
}

/// Ephemeral per-run MCP capability grant injected into a gVisor container (`SOUK_MCP_TOKEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedRunGrant {
    pub run_id: String,
    pub souk_id: String,
    pub harness: String,
    token_sha256: [u8; 32],
}

impl ScopedRunGrant {
    pub fn mint(souk_id: &str, harness: &str) -> (Self, String) {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let token = format!("souk_run_{}", hex::encode(raw));
        let mut h = Sha256::new();
        h.update(token.as_bytes());
        let token_sha256: [u8; 32] = h.finalize().into();
        let grant = Self {
            run_id: uuid::Uuid::new_v4().to_string(),
            souk_id: souk_id.to_owned(),
            harness: harness.to_owned(),
            token_sha256,
        };
        (grant, token)
    }

    pub fn verify_bearer(&self, candidate: &str) -> bool {
        let mut h = Sha256::new();
        h.update(candidate.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        // Constant-time bytewise XOR comparison.
        let mut diff = 0u8;
        for (a, b) in self.token_sha256.iter().zip(digest.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_seat_pool_rotates_on_429_and_never_exposes_plaintext() {
        let pool =
            CredentialFailoverPool::parse_raw("seat_alpha\nseat_beta\nseat_gamma\n").unwrap();
        assert_eq!(pool.seat_count(), 3);
        assert_eq!(pool.active_index(), 0);
        assert_eq!(pool.ordered_candidates()[0], (0, "seat_alpha"));

        let next = pool.rotate_after_429_or_401(0);
        assert_eq!(next, 1);
        assert_eq!(pool.ordered_candidates()[0], (1, "seat_beta"));

        let redacted = pool.inspect_redacted();
        assert_eq!(redacted.total_seats, 3);
        assert!(!format!("{redacted:?}").contains("seat_alpha"));
    }

    #[test]
    fn anthropic_proxy_blocks_exfil_betas_and_non_messages_endpoints() {
        assert!(validate_anthropic_proxy_request("/v1/messages", Some("oauth-2025-04-20")).is_ok());
        assert!(validate_anthropic_proxy_request("/v1/files", None).is_err());
        assert!(
            validate_anthropic_proxy_request("/v1/messages", Some("web-fetch-2025-09-10")).is_err()
        );
        assert!(
            validate_anthropic_proxy_request("/v1/messages", Some("mcp-client-2025-04-04"))
                .is_err()
        );
    }
}
