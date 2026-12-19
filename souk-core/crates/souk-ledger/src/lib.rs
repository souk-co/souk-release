//! Crash-safe SQLite append-only hash-chained event ledger, deterministic room replay,
//! encrypted blob custody, and contributor data withdrawal (`WithdrawData` tombstoning).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use souk_crypto::{CryptoError, VaultKeyRing};
use thiserror::Error;
use uuid::Uuid;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("room not found: {0}")]
    RoomNotFound(String),
    #[error("hash-chain integrity mismatch at seq {seq}: expected {expected}, got {actual}")]
    HashChainBroken {
        seq: u64,
        expected: String,
        actual: String,
    },
    #[error("sequence discontinuity: expected {expected}, got {actual}")]
    SequenceGap { expected: u64, actual: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomRecord {
    pub souk_id: String,
    pub name: String,
    pub creator: String,
    pub ephemeral: bool,
    pub manifest_toml: String,
    pub manifest_hash: String,
    pub wasm_hash: Option<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRevisionRecord {
    pub souk_id: String,
    pub proposer: String,
    pub manifest_toml: String,
    pub manifest_hash: String,
    pub proposed_at: u64,
    pub activate_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEvent {
    pub souk_id: String,
    pub seq: u64,
    pub kind: String,
    pub sender: String,
    pub payload: Value,
    pub at: u64,
    pub withdrawn: bool,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayedRoomState {
    pub members: BTreeMap<String, Vec<String>>,
    pub active_messages: Vec<LedgerEvent>,
    pub withdrawn_seqs: BTreeSet<u64>,
    pub head_seq: Option<u64>,
    pub head_hash: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn compute_entry_hash(
    souk_id: &str,
    seq: u64,
    kind: &str,
    sender: &str,
    payload_digest_hex: &str,
    at: u64,
    prev_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"souk-core:ledger-entry:v1:");
    h.update(souk_id.as_bytes());
    h.update(b":");
    h.update(seq.to_be_bytes());
    h.update(b":");
    h.update(kind.as_bytes());
    h.update(b":");
    h.update(sender.as_bytes());
    h.update(b":");
    h.update(payload_digest_hex.as_bytes());
    h.update(b":");
    h.update(at.to_be_bytes());
    h.update(b":");
    h.update(prev_hash.as_bytes());
    hex::encode(h.finalize())
}

pub struct SqliteLedger {
    conn: Connection,
}

pub struct NewRoomSpec<'a> {
    pub name: &'a str,
    pub creator: &'a str,
    pub creator_roles: &'a [String],
    pub ephemeral: bool,
    pub manifest_toml: &'a str,
    pub wasm_bytes: Option<&'a [u8]>,
    pub now_secs: u64,
}

impl SqliteLedger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let conn = Connection::open(path)?;
        let ledger = Self { conn };
        ledger.init_schema()?;
        Ok(ledger)
    }

    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        let ledger = Self { conn };
        ledger.init_schema()?;
        Ok(ledger)
    }

    fn init_schema(&self) -> Result<(), LedgerError> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS rooms (
                 souk_id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 creator TEXT NOT NULL,
                 ephemeral INTEGER NOT NULL,
                 manifest_toml TEXT NOT NULL,
                 manifest_hash TEXT NOT NULL,
                 wasm_blob BLOB,
                 wasm_hash TEXT,
                 created_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS pending_revisions (
                 souk_id TEXT PRIMARY KEY REFERENCES rooms(souk_id) ON DELETE CASCADE,
                 proposer TEXT NOT NULL,
                 manifest_toml TEXT NOT NULL,
                 manifest_hash TEXT NOT NULL,
                 proposed_at INTEGER NOT NULL,
                 activate_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS events (
                 souk_id TEXT NOT NULL REFERENCES rooms(souk_id) ON DELETE CASCADE,
                 seq INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 sender TEXT NOT NULL,
                 sealed_payload BLOB NOT NULL,
                 original_payload_digest TEXT NOT NULL,
                 at INTEGER NOT NULL,
                 withdrawn INTEGER NOT NULL DEFAULT 0,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL,
                 PRIMARY KEY (souk_id, seq)
             );

             CREATE TABLE IF NOT EXISTS sealed_tool_keys (
                 souk_id TEXT NOT NULL REFERENCES rooms(souk_id) ON DELETE CASCADE,
                 tool_name TEXT NOT NULL,
                 sealed_value BLOB NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (souk_id, tool_name)
             );

             CREATE TABLE IF NOT EXISTS invite_links (
                 token_id TEXT PRIMARY KEY,
                 secret_hash TEXT NOT NULL,
                 souk_id TEXT NOT NULL REFERENCES rooms(souk_id) ON DELETE CASCADE,
                 roles_json TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 remaining_uses INTEGER NOT NULL
             );",
        )?;
        Ok(())
    }

    pub fn create_room(
        &mut self,
        ring: &mut VaultKeyRing,
        spec: NewRoomSpec<'_>,
    ) -> Result<RoomRecord, LedgerError> {
        let souk_id = Uuid::new_v4().to_string();
        if spec.ephemeral {
            ring.register_ephemeral_room(&souk_id);
        }
        let manifest_hash = sha256_hex(spec.manifest_toml.as_bytes());
        let wasm_hash = spec.wasm_bytes.map(sha256_hex);

        self.conn.execute(
            "INSERT INTO rooms (souk_id, name, creator, ephemeral, manifest_toml, manifest_hash, wasm_blob, wasm_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                souk_id,
                spec.name,
                spec.creator,
                i64::from(spec.ephemeral),
                spec.manifest_toml,
                manifest_hash,
                spec.wasm_bytes,
                wasm_hash,
                spec.now_secs as i64,
            ],
        )?;

        self.append_event(
            ring,
            &souk_id,
            "MemberJoined",
            spec.creator,
            &serde_json::json!({ "member": spec.creator, "roles": spec.creator_roles }),
            spec.now_secs,
        )?;

        Ok(RoomRecord {
            souk_id,
            name: spec.name.to_owned(),
            creator: spec.creator.to_owned(),
            ephemeral: spec.ephemeral,
            manifest_toml: spec.manifest_toml.to_owned(),
            manifest_hash,
            wasm_hash,
            created_at: spec.now_secs,
        })
    }

    pub fn get_room(&self, souk_id: &str) -> Result<RoomRecord, LedgerError> {
        self.conn
            .query_row(
                "SELECT souk_id, name, creator, ephemeral, manifest_toml, manifest_hash, wasm_hash, created_at
                 FROM rooms WHERE souk_id = ?1",
                params![souk_id],
                |row| {
                    Ok(RoomRecord {
                        souk_id: row.get(0)?,
                        name: row.get(1)?,
                        creator: row.get(2)?,
                        ephemeral: row.get::<_, i64>(3)? != 0,
                        manifest_toml: row.get(4)?,
                        manifest_hash: row.get(5)?,
                        wasm_hash: row.get(6)?,
                        created_at: row.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| LedgerError::RoomNotFound(souk_id.to_owned()))
    }

    pub fn get_room_wasm(&self, souk_id: &str) -> Result<Option<Vec<u8>>, LedgerError> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT wasm_blob FROM rooms WHERE souk_id = ?1",
                params![souk_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| LedgerError::RoomNotFound(souk_id.to_owned()))?;
        Ok(blob)
    }

    pub fn list_rooms(&self) -> Result<Vec<RoomRecord>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT souk_id, name, creator, ephemeral, manifest_toml, manifest_hash, wasm_hash, created_at
             FROM rooms ORDER BY created_at DESC, souk_id ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(RoomRecord {
                    souk_id: row.get(0)?,
                    name: row.get(1)?,
                    creator: row.get(2)?,
                    ephemeral: row.get::<_, i64>(3)? != 0,
                    manifest_toml: row.get(4)?,
                    manifest_hash: row.get(5)?,
                    wasm_hash: row.get(6)?,
                    created_at: row.get::<_, i64>(7)? as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn append_event(
        &mut self,
        ring: &VaultKeyRing,
        souk_id: &str,
        kind: &str,
        sender: &str,
        payload: &Value,
        now_secs: u64,
    ) -> Result<LedgerEvent, LedgerError> {
        let room = self.get_room(souk_id)?;
        let tx = self.conn.transaction()?;
        let tail: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM events WHERE souk_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![souk_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (seq, prev_hash) = match tail {
            Some((last_seq, last_hash)) => ((last_seq as u64) + 1, last_hash),
            None => (0, GENESIS_HASH.to_owned()),
        };

        let payload_bytes = serde_json::to_vec(payload)?;
        let payload_digest = sha256_hex(&payload_bytes);
        let entry_hash = compute_entry_hash(
            souk_id,
            seq,
            kind,
            sender,
            &payload_digest,
            now_secs,
            &prev_hash,
        );
        let aad = format!("{souk_id}:{seq}:{kind}:{sender}");
        let sealed =
            ring.seal_room_blob(souk_id, room.ephemeral, aad.as_bytes(), &payload_bytes)?;

        tx.execute(
            "INSERT INTO events (souk_id, seq, kind, sender, sealed_payload, original_payload_digest, at, withdrawn, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)",
            params![
                souk_id,
                seq as i64,
                kind,
                sender,
                sealed,
                payload_digest,
                now_secs as i64,
                prev_hash,
                entry_hash,
            ],
        )?;
        tx.commit()?;

        Ok(LedgerEvent {
            souk_id: souk_id.to_owned(),
            seq,
            kind: kind.to_owned(),
            sender: sender.to_owned(),
            payload: payload.clone(),
            at: now_secs,
            withdrawn: false,
            prev_hash,
            entry_hash,
        })
    }

    /// Cryptographically erases every `Message` / `Contribution` ciphertext submitted by `member`
    /// while keeping the hash-chained header sequence intact (`original_payload_digest` verifies
    /// historical chain links without retaining plaintext or ciphertext bytes) and records a
    /// `MemberWithdrew` event removing `member` from future room evaluations.
    pub fn withdraw_member_data(
        &mut self,
        ring: &VaultKeyRing,
        souk_id: &str,
        member: &str,
        now_secs: u64,
    ) -> Result<usize, LedgerError> {
        let _room = self.get_room(souk_id)?;
        let wiped = self.conn.execute(
            "UPDATE events
             SET sealed_payload = X'', withdrawn = 1
             WHERE souk_id = ?1 AND sender = ?2 AND kind IN ('Message', 'Contribution') AND withdrawn = 0",
            params![souk_id, member],
        )?;
        self.append_event(
            ring,
            souk_id,
            "MemberWithdrew",
            member,
            &serde_json::json!({ "member": member, "wiped_entries": wiped }),
            now_secs,
        )?;
        Ok(wiped)
    }

    /// Deterministically replays and cryptographically verifies the entire hash chain of `souk_id`.
    pub fn replay_room(
        &self,
        ring: &VaultKeyRing,
        souk_id: &str,
    ) -> Result<(Vec<LedgerEvent>, ReplayedRoomState), LedgerError> {
        let room = self.get_room(souk_id)?;
        let mut stmt = self.conn.prepare(
            "SELECT seq, kind, sender, sealed_payload, original_payload_digest, at, withdrawn, prev_hash, entry_hash
             FROM events WHERE souk_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![souk_id], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)? as u64,
                row.get::<_, i64>(6)? != 0,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })?;

        let mut events = Vec::new();
        let mut state = ReplayedRoomState {
            head_hash: GENESIS_HASH.to_owned(),
            ..Default::default()
        };
        let mut expected_prev = GENESIS_HASH.to_owned();

        for (idx, item) in rows.enumerate() {
            let expected_seq = idx as u64;
            let (seq, kind, sender, sealed, orig_digest, at, withdrawn, prev_hash, entry_hash) =
                item?;
            if seq != expected_seq {
                return Err(LedgerError::SequenceGap {
                    expected: expected_seq,
                    actual: seq,
                });
            }
            if prev_hash != expected_prev {
                return Err(LedgerError::HashChainBroken {
                    seq,
                    expected: expected_prev,
                    actual: prev_hash,
                });
            }
            let recomputed =
                compute_entry_hash(souk_id, seq, &kind, &sender, &orig_digest, at, &prev_hash);
            if recomputed != entry_hash {
                return Err(LedgerError::HashChainBroken {
                    seq,
                    expected: recomputed,
                    actual: entry_hash,
                });
            }

            let payload: Value = if withdrawn {
                state.withdrawn_seqs.insert(seq);
                serde_json::json!({ "withdrawn": true })
            } else {
                let aad = format!("{souk_id}:{seq}:{kind}:{sender}");
                let plain =
                    ring.open_room_blob(souk_id, room.ephemeral, aad.as_bytes(), &sealed)?;
                serde_json::from_slice(&plain)?
            };

            match kind.as_str() {
                "MemberJoined" => {
                    if let Some(m) = payload.get("member").and_then(Value::as_str) {
                        let roles = payload
                            .get("roles")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        state.members.insert(m.to_owned(), roles);
                    }
                }
                "MemberWithdrew" => {
                    if let Some(m) = payload.get("member").and_then(Value::as_str) {
                        state.members.remove(m);
                    }
                }
                _ => {}
            }

            let ev = LedgerEvent {
                souk_id: souk_id.to_owned(),
                seq,
                kind,
                sender,
                payload,
                at,
                withdrawn,
                prev_hash,
                entry_hash: entry_hash.clone(),
            };
            if !withdrawn {
                state.active_messages.push(ev.clone());
            }
            events.push(ev);
            state.head_seq = Some(seq);
            state.head_hash = entry_hash.clone();
            expected_prev = entry_hash;
        }

        Ok((events, state))
    }

    pub fn set_tool_key(
        &self,
        ring: &VaultKeyRing,
        souk_id: &str,
        tool_name: &str,
        raw_secret: &[u8],
        now_secs: u64,
    ) -> Result<(), LedgerError> {
        let room = self.get_room(souk_id)?;
        let aad = format!("{souk_id}:tool_key:{tool_name}");
        let sealed = ring.seal_room_blob(souk_id, room.ephemeral, aad.as_bytes(), raw_secret)?;
        self.conn.execute(
            "INSERT INTO sealed_tool_keys (souk_id, tool_name, sealed_value, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(souk_id, tool_name) DO UPDATE SET
               sealed_value = excluded.sealed_value,
               updated_at = excluded.updated_at",
            params![souk_id, tool_name, sealed, now_secs as i64],
        )?;
        Ok(())
    }

    pub fn list_tool_key_names(&self, souk_id: &str) -> Result<Vec<String>, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT tool_name FROM sealed_tool_keys WHERE souk_id = ?1 ORDER BY tool_name ASC",
        )?;
        let names = stmt
            .query_map(params![souk_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    }

    pub fn open_tool_key(
        &self,
        ring: &VaultKeyRing,
        souk_id: &str,
        tool_name: &str,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let room = self.get_room(souk_id)?;
        let sealed: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT sealed_value FROM sealed_tool_keys WHERE souk_id = ?1 AND tool_name = ?2",
                params![souk_id, tool_name],
                |row| row.get(0),
            )
            .optional()?;
        match sealed {
            Some(frame) => {
                let aad = format!("{souk_id}:tool_key:{tool_name}");
                Ok(Some(ring.open_room_blob(
                    souk_id,
                    room.ephemeral,
                    aad.as_bytes(),
                    &frame,
                )?))
            }
            None => Ok(None),
        }
    }

    pub fn stage_or_apply_revision(
        &self,
        souk_id: &str,
        proposer: &str,
        manifest_toml: &str,
        proposed_at: u64,
        activate_at: u64,
    ) -> Result<Option<PendingRevisionRecord>, LedgerError> {
        let manifest_hash = sha256_hex(manifest_toml.as_bytes());
        if activate_at <= proposed_at {
            self.conn.execute(
                "UPDATE rooms SET manifest_toml = ?1, manifest_hash = ?2 WHERE souk_id = ?3",
                params![manifest_toml, manifest_hash, souk_id],
            )?;
            self.conn.execute(
                "DELETE FROM pending_revisions WHERE souk_id = ?1",
                params![souk_id],
            )?;
            Ok(None)
        } else {
            self.conn.execute(
                "INSERT INTO pending_revisions (souk_id, proposer, manifest_toml, manifest_hash, proposed_at, activate_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(souk_id) DO UPDATE SET
                   proposer = excluded.proposer,
                   manifest_toml = excluded.manifest_toml,
                   manifest_hash = excluded.manifest_hash,
                   proposed_at = excluded.proposed_at,
                   activate_at = excluded.activate_at",
                params![
                    souk_id,
                    proposer,
                    manifest_toml,
                    manifest_hash,
                    proposed_at as i64,
                    activate_at as i64,
                ],
            )?;
            Ok(Some(PendingRevisionRecord {
                souk_id: souk_id.to_owned(),
                proposer: proposer.to_owned(),
                manifest_toml: manifest_toml.to_owned(),
                manifest_hash,
                proposed_at,
                activate_at,
            }))
        }
    }

    pub fn get_pending_revision(
        &self,
        souk_id: &str,
    ) -> Result<Option<PendingRevisionRecord>, LedgerError> {
        self.conn
            .query_row(
                "SELECT souk_id, proposer, manifest_toml, manifest_hash, proposed_at, activate_at
                 FROM pending_revisions WHERE souk_id = ?1",
                params![souk_id],
                |row| {
                    Ok(PendingRevisionRecord {
                        souk_id: row.get(0)?,
                        proposer: row.get(1)?,
                        manifest_toml: row.get(2)?,
                        manifest_hash: row.get(3)?,
                        proposed_at: row.get::<_, i64>(4)? as u64,
                        activate_at: row.get::<_, i64>(5)? as u64,
                    })
                },
            )
            .optional()
            .map_err(LedgerError::from)
    }

    pub fn settle_due_revisions(&self, now_secs: u64) -> Result<usize, LedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT souk_id, manifest_toml, manifest_hash FROM pending_revisions WHERE activate_at <= ?1",
        )?;
        let due = stmt
            .query_map(params![now_secs as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (souk_id, toml_str, hash_str) in &due {
            self.conn.execute(
                "UPDATE rooms SET manifest_toml = ?1, manifest_hash = ?2 WHERE souk_id = ?3",
                params![toml_str, hash_str, souk_id],
            )?;
            self.conn.execute(
                "DELETE FROM pending_revisions WHERE souk_id = ?1",
                params![souk_id],
            )?;
        }
        Ok(due.len())
    }

    pub fn store_invite(
        &self,
        token_id: &str,
        secret_hash: &str,
        souk_id: &str,
        roles: &[String],
        expires_at: u64,
        uses: u32,
    ) -> Result<(), LedgerError> {
        let roles_json = serde_json::to_string(roles)?;
        self.conn.execute(
            "INSERT INTO invite_links (token_id, secret_hash, souk_id, roles_json, expires_at, remaining_uses)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                token_id,
                secret_hash,
                souk_id,
                roles_json,
                expires_at as i64,
                i64::from(uses),
            ],
        )?;
        Ok(())
    }

    pub fn consume_invite(
        &self,
        token_id: &str,
        secret_hash: &str,
        now_secs: u64,
    ) -> Result<Option<(String, Vec<String>)>, LedgerError> {
        let row: Option<(String, String, u64, i64)> = self
            .conn
            .query_row(
                "SELECT souk_id, roles_json, expires_at, remaining_uses
                 FROM invite_links WHERE token_id = ?1 AND secret_hash = ?2",
                params![token_id, secret_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64, r.get(3)?)),
            )
            .optional()?;
        let Some((souk_id, roles_json, expires_at, rem)) = row else {
            return Ok(None);
        };
        if now_secs >= expires_at || rem <= 0 {
            return Ok(None);
        }
        self.conn.execute(
            "UPDATE invite_links SET remaining_uses = remaining_uses - 1 WHERE token_id = ?1",
            params![token_id],
        )?;
        let roles: Vec<String> = serde_json::from_str(&roles_json)?;
        Ok(Some((souk_id, roles)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chained_replay_and_contributor_withdrawal_tombstoning() {
        let mut ring = VaultKeyRing::new([9u8; 32]);
        let mut db = SqliteLedger::open_in_memory().unwrap();
        let roles = vec!["sponsor".into()];
        let room = db
            .create_room(
                &mut ring,
                NewRoomSpec {
                    name: "Alpha-Forge Vault",
                    creator: "sponsor_1",
                    creator_roles: &roles,
                    ephemeral: false,
                    manifest_toml: "name = 'Alpha-Forge'",
                    wasm_bytes: None,
                    now_secs: 1_000,
                },
            )
            .unwrap();

        db.append_event(
            &ring,
            &room.souk_id,
            "MemberJoined",
            "sponsor_1",
            &serde_json::json!({ "member": "quant_a", "roles": ["contributor"] }),
            1_010,
        )
        .unwrap();
        db.append_event(
            &ring,
            &room.souk_id,
            "Contribution",
            "quant_a",
            &serde_json::json!({ "signal": "very-secret-alpha-weights" }),
            1_020,
        )
        .unwrap();

        // Contributor withdraws before a pending revision activates:
        let wiped = db
            .withdraw_member_data(&ring, &room.souk_id, "quant_a", 1_030)
            .unwrap();
        assert_eq!(wiped, 1);

        // Hash chain still verifies end-to-end, while quant_a's ciphertext & membership are gone!
        let (events, state) = db.replay_room(&ring, &room.souk_id).unwrap();
        assert_eq!(events.len(), 4);
        assert!(events[2].withdrawn);
        assert_eq!(events[2].payload, serde_json::json!({ "withdrawn": true }));
        assert!(!state.members.contains_key("quant_a"));
        assert!(state.members.contains_key("sponsor_1"));
    }
}
