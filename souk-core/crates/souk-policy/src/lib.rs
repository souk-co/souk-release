//! Typed declarative `.souk.toml` room contract evaluator:
//! - Role & admission verification
//! - `before_tool` capability & caller-role guard
//! - Finite-vocabulary outbound `Egress` Shannon bit-bound guard
//! - Programmable governance timelock & ratchet monotonicity (mirroring `verus/souk_verified.rs`)

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("invalid manifest TOML: {0}")]
    InvalidToml(String),
    #[error("manifest validation failed: {0}")]
    Validation(String),
    #[error("tool '{tool}' denied: {reason}")]
    ToolDenied { tool: String, reason: String },
    #[error("egress denied: {0}")]
    EgressDenied(String),
    #[error("governance denied: {0}")]
    GovernanceDenied(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomManifest {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub ephemeral: bool,
    pub roles: Vec<String>,
    pub creator_roles: Vec<String>,
    #[serde(default = "default_harness")]
    pub harness: String,
    #[serde(default)]
    pub invite_only: bool,
    pub allowed_agent_tools: Vec<String>,
    pub governance: GovernancePolicy,
    pub egress: EgressPolicy,
}

fn default_harness() -> String {
    "claude-code".to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernancePolicy {
    /// Minimum waiting window in seconds when at least one non-creator member has joined.
    pub min_notice_secs: u64,
    /// Allow 0-second immediate revision while no other member has joined yet.
    pub allow_zero_when_solo: bool,
    /// Allow 0-second sealed `tool_keys` rotation when room manifest/wasm hashes are unchanged.
    pub allow_zero_keys_only: bool,
    /// One-way ratchet: once true, future revisions cannot shorten `min_notice_secs` or disable ratchet.
    pub ratchet_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EgressPolicy {
    /// Total air-gap: zero external network hosts and zero unredacted outbound posts.
    AirGapped,
    /// Finite categorical vocabulary (e.g. Canary risk levels or quantized LOO score buckets):
    /// mathematically bounds outbound channel capacity to `max_emissions * ceil(log2(|vocab|))` bits.
    FiniteVocabulary {
        vocabulary: Vec<String>,
        max_emissions: u64,
        max_total_bits: u64,
    },
    /// Explicit domain allowlist for audited read/webhook calls inside `souk-host` egress proxy.
    AllowedDomains { domains: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionSchedule {
    pub proposed_at: u64,
    pub activate_at: u64,
    pub requires_notice: bool,
}

/// Exact integer `ceil(log2(n))` with zero floating-point arithmetic.
pub fn ceil_log2(n: u64) -> u64 {
    if n <= 1 {
        0
    } else {
        64 - (n - 1).leading_zeros() as u64
    }
}

impl RoomManifest {
    pub fn parse_and_validate(toml_str: &str) -> Result<Self, PolicyError> {
        let manifest: Self =
            toml::from_str(toml_str).map_err(|e| PolicyError::InvalidToml(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.name.trim().is_empty() {
            return Err(PolicyError::Validation(
                "room name must not be empty".into(),
            ));
        }
        if self.roles.is_empty() {
            return Err(PolicyError::Validation("roles must not be empty".into()));
        }
        let role_set: BTreeSet<&str> = self.roles.iter().map(String::as_str).collect();
        if self.creator_roles.is_empty()
            || !self
                .creator_roles
                .iter()
                .all(|r| role_set.contains(r.as_str()))
        {
            return Err(PolicyError::Validation(
                "creator_roles must be a non-empty subset of roles".into(),
            ));
        }
        if let EgressPolicy::FiniteVocabulary { vocabulary, .. } = &self.egress
            && vocabulary.is_empty()
        {
            return Err(PolicyError::Validation(
                "finite_vocabulary egress requires at least 1 symbol".into(),
            ));
        }
        Ok(())
    }

    pub fn is_creator_role(&self, caller_roles: &[String]) -> bool {
        caller_roles
            .iter()
            .any(|r| self.creator_roles.iter().any(|cr| cr == r))
    }

    /// Deterministic `before_tool` guard executed inside `souk-core` before any MCP tool call.
    pub fn check_before_tool(
        &self,
        tool_name: &str,
        caller_is_agent: bool,
        caller_roles: &[String],
    ) -> Result<(), PolicyError> {
        if tool_name == "revise" || tool_name == "souk_revise" || tool_name == "souk_invite_link" {
            if caller_is_agent || !self.is_creator_role(caller_roles) {
                return Err(PolicyError::ToolDenied {
                    tool: tool_name.to_owned(),
                    reason: "creator role required; sandboxed agents cannot self-revise".into(),
                });
            }
            return Ok(());
        }
        if caller_is_agent && !self.allowed_agent_tools.iter().any(|t| t == tool_name) {
            return Err(PolicyError::ToolDenied {
                tool: tool_name.to_owned(),
                reason: "tool is not declared in manifest allowed_agent_tools".into(),
            });
        }
        Ok(())
    }

    /// Evaluates revision timelock & ratchet rules (mirroring `VerifiedGovernance` in Verus).
    pub fn plan_revision(
        &self,
        proposed: Option<&RoomManifest>,
        now_secs: u64,
        non_creator_member_count: u64,
        keys_only: bool,
    ) -> Result<RevisionSchedule, PolicyError> {
        if keys_only {
            if proposed.is_some() {
                return Err(PolicyError::GovernanceDenied(
                    "keys_only rotation cannot modify room manifest or code".into(),
                ));
            }
            let wait = if self.governance.allow_zero_keys_only {
                0
            } else {
                self.governance.min_notice_secs
            };
            let activate_at = now_secs
                .checked_add(wait)
                .ok_or_else(|| PolicyError::GovernanceDenied("timestamp overflow".into()))?;
            return Ok(RevisionSchedule {
                proposed_at: now_secs,
                activate_at,
                requires_notice: wait > 0,
            });
        }

        let next = proposed.ok_or_else(|| {
            PolicyError::GovernanceDenied("non-keys_only revision requires a manifest".into())
        })?;
        next.validate()?;

        if self.governance.ratchet_only {
            if !next.governance.ratchet_only
                || next.governance.min_notice_secs < self.governance.min_notice_secs
            {
                return Err(PolicyError::GovernanceDenied(
                    "ratchet_only governance forbids shortening min_notice_secs or disabling ratchet"
                        .into(),
                ));
            }
            if !self.governance.allow_zero_when_solo && next.governance.allow_zero_when_solo {
                return Err(PolicyError::GovernanceDenied(
                    "ratchet_only governance forbids re-enabling solo 0-second grace".into(),
                ));
            }
        }

        let wait = if non_creator_member_count == 0 && self.governance.allow_zero_when_solo {
            0
        } else {
            self.governance.min_notice_secs
        };
        let activate_at = now_secs
            .checked_add(wait)
            .ok_or_else(|| PolicyError::GovernanceDenied("timestamp overflow".into()))?;

        Ok(RevisionSchedule {
            proposed_at: now_secs,
            activate_at,
            requires_notice: wait > 0,
        })
    }
}

/// Runtime tracker enforcing `EgressPolicy::FiniteVocabulary` bit-budget bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiniteEgressTracker {
    vocabulary: Vec<String>,
    bits_per_symbol: u64,
    max_emissions: u64,
    max_total_bits: u64,
    emitted_count: u64,
    emitted_bits: u64,
}

impl FiniteEgressTracker {
    pub fn from_policy(policy: &EgressPolicy) -> Result<Option<Self>, PolicyError> {
        match policy {
            EgressPolicy::FiniteVocabulary {
                vocabulary,
                max_emissions,
                max_total_bits,
            } => {
                if vocabulary.is_empty() {
                    return Err(PolicyError::Validation("empty vocabulary".into()));
                }
                let bps = ceil_log2(vocabulary.len() as u64);
                Ok(Some(Self {
                    vocabulary: vocabulary.clone(),
                    bits_per_symbol: bps,
                    max_emissions: *max_emissions,
                    max_total_bits: *max_total_bits,
                    emitted_count: 0,
                    emitted_bits: 0,
                }))
            }
            _ => Ok(None),
        }
    }

    pub fn record_symbol(&mut self, symbol: &str) -> Result<u64, PolicyError> {
        if !self.vocabulary.iter().any(|s| s == symbol) {
            return Err(PolicyError::EgressDenied(format!(
                "symbol {symbol:?} is not in the room's finite egress vocabulary"
            )));
        }
        if self.emitted_count >= self.max_emissions {
            return Err(PolicyError::EgressDenied(format!(
                "emission count limit ({}) reached",
                self.max_emissions
            )));
        }
        let next_bits = self
            .emitted_bits
            .checked_add(self.bits_per_symbol)
            .ok_or_else(|| PolicyError::EgressDenied("bit counter overflow".into()))?;
        if next_bits > self.max_total_bits {
            return Err(PolicyError::EgressDenied(format!(
                "channel bit budget ({} bits) exhausted",
                self.max_total_bits
            )));
        }
        self.emitted_count += 1;
        self.emitted_bits = next_bits;
        Ok(self.emitted_bits)
    }

    pub fn emitted_bits(&self) -> u64 {
        self.emitted_bits
    }
}

/// Built-in typed declarative manifest for Alpha-Forge Vault (`EPHEMERAL` evaluation / LOO scoring).
pub const ALPHA_FORGE_VAULT_MANIFEST: &str = r#"
name = "Alpha-Forge Vault"
description = "Air-gapped quant alpha evaluation vault; emits only quantized LOO marginal tiers."
ephemeral = true
roles = ["sponsor", "contributor"]
creator_roles = ["sponsor"]
harness = "claude-code"
invite_only = true
allowed_agent_tools = ["post", "emit_egress"]

[governance]
min_notice_secs = 86400
allow_zero_when_solo = true
allow_zero_keys_only = true
ratchet_only = true

[egress]
mode = "finite_vocabulary"
vocabulary = ["TIER_0_REJECT", "TIER_1_WEAK", "TIER_2_ADDITIVE", "TIER_3_STRONG"]
max_emissions = 16
max_total_bits = 32
"#;

/// Built-in typed declarative manifest for The Elliptic Canary.
pub const ELLIPTIC_CANARY_MANIFEST: &str = r#"
name = "The Elliptic Canary"
description = "Sealed discrete-log / Lean proof verification room with bounded risk-tier relay."
ephemeral = false
roles = ["sponsor", "researcher"]
creator_roles = ["sponsor"]
harness = "claude-code"
invite_only = true
allowed_agent_tools = ["post", "emit_egress"]

[governance]
min_notice_secs = 86400
allow_zero_when_solo = true
allow_zero_keys_only = true
ratchet_only = true

[egress]
mode = "finite_vocabulary"
vocabulary = ["GREEN_NOMINAL", "AMBER_PARTIAL_REDUCTION", "RED_VERIFIED_BREAK"]
max_emissions = 8
max_total_bits = 16
"#;

/// Built-in typed declarative manifest for Private Dataroom.
pub const PRIVATE_DATAROOM_MANIFEST: &str = r#"
name = "Private Dataroom"
description = "Air-gapped diligence room with 24-hour unanimous/timelocked rule governance."
ephemeral = false
roles = ["seller", "buyer"]
creator_roles = ["seller"]
harness = "claude-code"
invite_only = true
allowed_agent_tools = ["post"]

[governance]
min_notice_secs = 86400
allow_zero_when_solo = true
allow_zero_keys_only = true
ratchet_only = true

[egress]
mode = "air_gapped"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_manifests_parse_and_enforce_timelock_and_egress_bounds() {
        let af = RoomManifest::parse_and_validate(ALPHA_FORGE_VAULT_MANIFEST).unwrap();
        let _ec = RoomManifest::parse_and_validate(ELLIPTIC_CANARY_MANIFEST).unwrap();
        let _pd = RoomManifest::parse_and_validate(PRIVATE_DATAROOM_MANIFEST).unwrap();

        // 1. Solo creator grace = 0s
        let solo = af.plan_revision(Some(&af), 1_000, 0, false).unwrap();
        assert_eq!(solo.activate_at, 1_000);
        assert!(!solo.requires_notice);

        // 2. Once 1 contributor joins, code changes wait 86,400s (24h), while keys_only stays 0s!
        let multi = af.plan_revision(Some(&af), 1_000, 1, false).unwrap();
        assert_eq!(multi.activate_at, 87_400);
        assert!(multi.requires_notice);

        let keys_fast = af.plan_revision(None, 1_000, 3, true).unwrap();
        assert_eq!(keys_fast.activate_at, 1_000);
        assert!(!keys_fast.requires_notice);

        // 3. Ratchet refuses shortening min_notice_secs
        let mut weaker = af.clone();
        weaker.governance.min_notice_secs = 60;
        assert!(af.plan_revision(Some(&weaker), 1_000, 1, false).is_err());

        // 4. Finite egress tracker allows only declared vocabulary up to bit budget (2 bits/symbol)
        let mut tracker = FiniteEgressTracker::from_policy(&af.egress)
            .unwrap()
            .unwrap();
        assert_eq!(tracker.record_symbol("TIER_3_STRONG").unwrap(), 2);
        assert!(tracker.record_symbol("LEAK_RAW_WEIGHTS_0.4182").is_err());
    }
}
