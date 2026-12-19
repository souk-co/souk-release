//! `souk-server`: Single-binary Enclave HTTP + JSON-RPC MCP + Explorer host (`axum`).
//!
//! Capabilities:
//! - Serves `GET /api/health`, `GET /evidences/binding`, `GET /explorer`, `GET /rooms/{id}`,
//!   `GET /invite/{token}`, `GET /keys`, and `GET /souk.py` directly from `connector/*.html`!
//! - Implements authenticated JSON-RPC 2.0 `POST /mcp` + REST `POST /api/{tool}` for:
//!   `souk_create`, `souk_list`, `souk_program`, `souk_invite_link`, `souk_join`, `souk_send`,
//!   `souk_inbox`, `souk_revise`, `souk_withdraw`, `souk_settle_loo`, and sandbox agent MCP
//!   callbacks `post` / `emit_egress` (gated by `RoomManifest::check_before_tool` +
//!   `FiniteEgressTracker`).

pub mod harness_bridge;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use souk_credits::{CreditLedger, LooContribution};
use souk_crypto::{EnclaveSealingKey, SealedHpkeBox, VaultKeyRing};
use souk_ledger::{NewRoomSpec, SqliteLedger, sha256_hex};
use souk_policy::{
    ALPHA_FORGE_VAULT_MANIFEST, ELLIPTIC_CANARY_MANIFEST, FiniteEgressTracker,
    PRIVATE_DATAROOM_MANIFEST, RoomManifest,
};
use souk_wasm::DeterministicWasmHost;

use crate::harness_bridge::{CredentialFailoverPool, ScopedRunGrant};

pub struct KernelInner {
    pub started_at: u64,
    pub clock_override: Option<u64>,
    pub compose_hash: String,
    pub enclave_key: EnclaveSealingKey,
    pub key_ring: VaultKeyRing,
    pub ledger: SqliteLedger,
    pub credits: BTreeMap<String, CreditLedger>,
    pub egress_trackers: BTreeMap<String, FiniteEgressTracker>,
    pub active_pools: BTreeMap<(String, String), Arc<CredentialFailoverPool>>,
    pub active_runs: BTreeMap<String, ScopedRunGrant>,
    /// Bearer token SHA-256 hex -> principal member ID.
    pub api_tokens: BTreeMap<String, String>,
    pub wasm_host: DeterministicWasmHost,
    pub connector_dir: PathBuf,
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Mutex<KernelInner>>,
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AppState {
    pub fn new_in_memory(connector_dir: impl Into<PathBuf>, compose_hash: &str) -> Self {
        let mut master = [0u8; 32];
        OsRng.fill_bytes(&mut master);
        let inner = KernelInner {
            started_at: unix_now(),
            clock_override: None,
            compose_hash: compose_hash.to_owned(),
            enclave_key: EnclaveSealingKey::generate(),
            key_ring: VaultKeyRing::new(master),
            ledger: SqliteLedger::open_in_memory().expect("in-memory sqlite"),
            credits: BTreeMap::new(),
            egress_trackers: BTreeMap::new(),
            active_pools: BTreeMap::new(),
            active_runs: BTreeMap::new(),
            api_tokens: BTreeMap::new(),
            wasm_host: DeterministicWasmHost::default(),
            connector_dir: connector_dir.into(),
        };
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub fn open_sqlite(
        db_path: impl AsRef<Path>,
        master_secret: [u8; 32],
        connector_dir: impl Into<PathBuf>,
        compose_hash: &str,
    ) -> Result<Self, String> {
        let ledger = SqliteLedger::open(db_path).map_err(|e| e.to_string())?;
        let inner = KernelInner {
            started_at: unix_now(),
            clock_override: None,
            compose_hash: compose_hash.to_owned(),
            enclave_key: EnclaveSealingKey::generate(),
            key_ring: VaultKeyRing::new(master_secret),
            ledger,
            credits: BTreeMap::new(),
            egress_trackers: BTreeMap::new(),
            active_pools: BTreeMap::new(),
            active_runs: BTreeMap::new(),
            api_tokens: BTreeMap::new(),
            wasm_host: DeterministicWasmHost::default(),
            connector_dir: connector_dir.into(),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Issues an API bearer token for `member_id` (used by sign-in / OAuth / CLI bootstrap).
    pub fn issue_member_token(&self, member_id: &str) -> String {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let tok = format!("souk_k_{}", hex::encode(raw));
        let digest = sha256_hex(tok.as_bytes());
        let mut guard = self.inner.lock().unwrap();
        guard.api_tokens.insert(digest, member_id.to_owned());
        tok
    }

    pub fn advance_test_clock(&self, now_secs: u64) {
        let mut guard = self.inner.lock().unwrap();
        guard.clock_override = Some(now_secs);
        let _ = guard.ledger.settle_due_revisions(now_secs);
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(handle_health))
        .route("/evidences/binding", get(handle_evidence_binding))
        .route("/explorer", get(handle_explorer_html))
        .route("/rooms/{souk_id}", get(handle_explorer_html))
        .route("/invite/{token}", get(handle_invite_html))
        .route("/keys", get(handle_keys_html))
        .route("/souk.py", get(handle_connector_py))
        .route("/mcp", post(handle_mcp))
        .route("/mcp/", post(handle_mcp))
        .route("/api/{tool}", post(handle_rest_tool))
        .with_state(state)
}

async fn handle_health(State(state): State<AppState>) -> Json<Value> {
    let guard = state.inner.lock().unwrap();
    let now = guard.clock_override.unwrap_or_else(unix_now);
    let rooms = guard.ledger.list_rooms().map(|r| r.len()).unwrap_or(0);
    Json(json!({
        "ok": true,
        "engine": "souk-core-rust-verus",
        "version": env!("CARGO_PKG_VERSION"),
        "compose_hash": guard.compose_hash,
        "sealing_pubkey": guard.enclave_key.public_key_b64(),
        "database": true,
        "rooms_count": rooms,
        "uptime_seconds": now.saturating_sub(guard.started_at),
    }))
}

async fn handle_evidence_binding(State(state): State<AppState>) -> Json<Value> {
    let guard = state.inner.lock().unwrap();
    let binding = guard.enclave_key.tdx_report_binding(&guard.compose_hash);
    Json(serde_json::to_value(binding).unwrap())
}

fn serve_connector_file(dir: &Path, filename: &str, content_type: &'static str) -> Response {
    let path = dir.join(filename);
    match std::fs::read_to_string(&path) {
        Ok(body) => ([(header::CONTENT_TYPE, content_type)], body).into_response(),
        Err(_) => (
            StatusCode::OK,
            Html(format!(
                "<!doctype html><html><head><title>Souk Core ({filename})</title></head>\
                 <body><h1>Souk Core (Rust + Verus)</h1><p>UI asset: {filename}</p></body></html>"
            )),
        )
            .into_response(),
    }
}

async fn handle_explorer_html(State(state): State<AppState>) -> Response {
    let dir = state.inner.lock().unwrap().connector_dir.clone();
    serve_connector_file(&dir, "explorer.html", "text/html; charset=utf-8")
}

async fn handle_invite_html(
    AxumPath(_token): AxumPath<String>,
    State(state): State<AppState>,
) -> Response {
    let dir = state.inner.lock().unwrap().connector_dir.clone();
    serve_connector_file(&dir, "invite.html", "text/html; charset=utf-8")
}

async fn handle_keys_html(State(state): State<AppState>) -> Response {
    let dir = state.inner.lock().unwrap().connector_dir.clone();
    serve_connector_file(&dir, "keys.html", "text/html; charset=utf-8")
}

async fn handle_connector_py(State(state): State<AppState>) -> Response {
    let dir = state.inner.lock().unwrap().connector_dir.clone();
    serve_connector_file(&dir, "souk.py", "text/x-python; charset=utf-8")
}

enum CallerIdentity {
    Member(String),
    SandboxAgent { souk_id: String, run_id: String },
}

fn authenticate(headers: &HeaderMap, inner: &KernelInner) -> Result<CallerIdentity, String> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| "missing Authorization: Bearer token".to_owned())?;

    if raw.starts_with("souk_run_") {
        for grant in inner.active_runs.values() {
            if grant.verify_bearer(raw) {
                return Ok(CallerIdentity::SandboxAgent {
                    souk_id: grant.souk_id.clone(),
                    run_id: grant.run_id.clone(),
                });
            }
        }
        return Err("invalid or expired sandbox run token".into());
    }

    let digest = sha256_hex(raw.as_bytes());
    let member = inner
        .api_tokens
        .get(&digest)
        .cloned()
        .ok_or_else(|| "invalid API bearer token".to_owned())?;
    Ok(CallerIdentity::Member(member))
}

async fn handle_rest_tool(
    AxumPath(tool): AxumPath<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(args): Json<Value>,
) -> Response {
    let mut guard = state.inner.lock().unwrap();
    let caller = match authenticate(&headers, &guard) {
        Ok(c) => c,
        Err(msg) => {
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response();
        }
    };
    match dispatch_tool(&mut guard, &caller, &tool, &args) {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn handle_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let id = req.id.unwrap_or(Value::Null);
    let _ = req.jsonrpc;
    let mut guard = state.inner.lock().unwrap();

    if req.method == "ping" {
        return Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        })
        .into_response();
    }
    if req.method == "initialize" {
        return Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2025-03-26",
                "serverInfo": { "name": "souk-core", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": { "tools": {} }
            })),
            error: None,
        })
        .into_response();
    }

    let caller = match authenticate(&headers, &guard) {
        Ok(c) => c,
        Err(msg) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(json!({ "code": -32001, "message": msg })),
                }),
            )
                .into_response();
        }
    };

    if req.method == "tools/list" {
        return Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "tools": [
                    { "name": "souk_create", "description": "Create an attested Souk room" },
                    { "name": "souk_list", "description": "List accessible Souk rooms" },
                    { "name": "souk_program", "description": "Inspect attested room manifest and timelock status" },
                    { "name": "souk_invite_link", "description": "Mint an auto-expiring single/bounded-use invite link" },
                    { "name": "souk_join", "description": "Join a Souk room with an invite token" },
                    { "name": "souk_send", "description": "Append an encrypted message or contribution" },
                    { "name": "souk_inbox", "description": "Replay and read room events" },
                    { "name": "souk_revise", "description": "Propose/apply a manifest revision or rotate HPKE-sealed tool_keys" },
                    { "name": "souk_withdraw", "description": "Cryptographically withdraw contributor data and exit room" },
                    { "name": "souk_settle_loo", "description": "Settle Leave-One-Out marginal credits deterministically" },
                    { "name": "post", "description": "Agent tool: post a message inside the room" },
                    { "name": "emit_egress", "description": "Agent tool: emit a finite-vocabulary symbol within bit-budget" }
                ]
            })),
            error: None,
        })
        .into_response();
    }

    if req.method == "tools/call" {
        let name = req
            .params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let arguments = req
            .params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        return match dispatch_tool(&mut guard, &caller, name, &arguments) {
            Ok(val) => Json(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string(&val).unwrap() }],
                    "structuredContent": val,
                    "isError": false
                })),
                error: None,
            })
            .into_response(),
            Err(err) => Json(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{ "type": "text", "text": err }],
                    "isError": true
                })),
                error: None,
            })
            .into_response(),
        };
    }

    Json(JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(json!({ "code": -32601, "message": "method not found" })),
    })
    .into_response()
}

fn resolve_template_manifest(
    template: Option<&str>,
    inline_manifest: Option<&str>,
) -> Result<String, String> {
    if let Some(m) = inline_manifest {
        return Ok(m.to_owned());
    }
    match template.unwrap_or("alpha-forge-vault") {
        "alpha-forge-vault" => Ok(ALPHA_FORGE_VAULT_MANIFEST.to_owned()),
        "elliptic-canary" | "dark-autoresearch" => Ok(ELLIPTIC_CANARY_MANIFEST.to_owned()),
        "private-dataroom" => Ok(PRIVATE_DATAROOM_MANIFEST.to_owned()),
        other => Err(format!("unknown built-in template: {other}")),
    }
}

fn store_tool_keys_map(
    inner: &mut KernelInner,
    souk_id: &str,
    tool_keys_val: &Value,
    now: u64,
) -> Result<Vec<String>, String> {
    let obj = tool_keys_val
        .as_object()
        .ok_or_else(|| "tool_keys must be an object".to_owned())?;
    let mut updated = Vec::new();
    for (tool_name, entry) in obj {
        let raw_bytes: Vec<u8> = if let Some(plain) = entry.as_str() {
            plain.as_bytes().to_vec()
        } else {
            let hpke_box: SealedHpkeBox =
                serde_json::from_value(entry.clone()).map_err(|e| e.to_string())?;
            let aad = format!("room:{souk_id}:{tool_name}");
            inner
                .enclave_key
                .open(&hpke_box, b"souk-tool-key:v1", aad.as_bytes())
                .map_err(|e| e.to_string())?
        };
        let raw_str = std::str::from_utf8(&raw_bytes).map_err(|e| e.to_string())?;
        let pool = CredentialFailoverPool::parse_raw(raw_str).map_err(|e| e.to_string())?;
        inner
            .ledger
            .set_tool_key(&inner.key_ring, souk_id, tool_name, &raw_bytes, now)
            .map_err(|e| e.to_string())?;
        inner
            .active_pools
            .insert((souk_id.to_owned(), tool_name.clone()), Arc::new(pool));
        updated.push(tool_name.clone());
    }
    updated.sort();
    Ok(updated)
}

fn dispatch_tool(
    inner: &mut KernelInner,
    caller: &CallerIdentity,
    tool: &str,
    args: &Value,
) -> Result<Value, String> {
    let now = inner.clock_override.unwrap_or_else(unix_now);
    let _ = inner.ledger.settle_due_revisions(now);

    match (caller, tool) {
        (CallerIdentity::Member(member), "souk_create") => {
            let manifest_toml = resolve_template_manifest(
                args.get("template").and_then(Value::as_str),
                args.get("manifest").and_then(Value::as_str),
            )?;
            let mut manifest =
                RoomManifest::parse_and_validate(&manifest_toml).map_err(|e| e.to_string())?;
            if let Some(custom_name) = args.get("name").and_then(Value::as_str) {
                manifest.name = custom_name.to_owned();
            }
            if let Some(eph) = args.get("ephemeral").and_then(Value::as_bool) {
                manifest.ephemeral = eph;
            }
            let canonical_toml = toml::to_string(&manifest).map_err(|e| e.to_string())?;
            let wasm_bytes = match args.get("wasm_b64").and_then(Value::as_str) {
                Some(b64) => {
                    use base64::Engine as _;
                    Some(
                        base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| e.to_string())?,
                    )
                }
                None => None,
            };

            let room = inner
                .ledger
                .create_room(
                    &mut inner.key_ring,
                    NewRoomSpec {
                        name: &manifest.name,
                        creator: member,
                        creator_roles: &manifest.creator_roles,
                        ephemeral: manifest.ephemeral,
                        manifest_toml: &canonical_toml,
                        wasm_bytes: wasm_bytes.as_deref(),
                        now_secs: now,
                    },
                )
                .map_err(|e| e.to_string())?;

            if let Some(tracker) =
                FiniteEgressTracker::from_policy(&manifest.egress).map_err(|e| e.to_string())?
            {
                inner.egress_trackers.insert(room.souk_id.clone(), tracker);
            }
            inner
                .credits
                .insert(room.souk_id.clone(), CreditLedger::new());

            let mut keyed = Vec::new();
            if let Some(tk) = args.get("tool_keys") {
                keyed = store_tool_keys_map(inner, &room.souk_id, tk, now)?;
            }

            Ok(json!({
                "souk_id": room.souk_id,
                "name": room.name,
                "ephemeral": room.ephemeral,
                "manifest_hash": room.manifest_hash,
                "wasm_hash": room.wasm_hash,
                "tool_keys": keyed,
            }))
        }

        (CallerIdentity::Member(member), "souk_list") => {
            let rooms = inner.ledger.list_rooms().map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for r in rooms {
                let (_, state) = inner
                    .ledger
                    .replay_room(&inner.key_ring, &r.souk_id)
                    .map_err(|e| e.to_string())?;
                if let Some(roles) = state.members.get(member) {
                    out.push(json!({
                        "souk_id": r.souk_id,
                        "name": r.name,
                        "ephemeral": r.ephemeral,
                        "roles": roles,
                        "manifest_hash": r.manifest_hash,
                    }));
                }
            }
            Ok(json!({ "souks": out }))
        }

        (CallerIdentity::Member(_), "souk_program") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let room = inner.ledger.get_room(souk_id).map_err(|e| e.to_string())?;
            let pending = inner
                .ledger
                .get_pending_revision(souk_id)
                .map_err(|e| e.to_string())?;
            let keys = inner
                .ledger
                .list_tool_key_names(souk_id)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "souk_id": room.souk_id,
                "name": room.name,
                "ephemeral": room.ephemeral,
                "manifest": room.manifest_toml,
                "revision": room.manifest_hash,
                "wasm_hash": room.wasm_hash,
                "tool_keys": keys,
                "pending": pending,
            }))
        }

        (CallerIdentity::Member(member), "souk_invite_link") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let room = inner.ledger.get_room(souk_id).map_err(|e| e.to_string())?;
            let manifest =
                RoomManifest::parse_and_validate(&room.manifest_toml).map_err(|e| e.to_string())?;
            let (_, state) = inner
                .ledger
                .replay_room(&inner.key_ring, souk_id)
                .map_err(|e| e.to_string())?;
            let caller_roles = state.members.get(member).cloned().unwrap_or_default();
            manifest
                .check_before_tool("souk_invite_link", false, &caller_roles)
                .map_err(|e| e.to_string())?;

            let roles: Vec<String> = args
                .get("roles")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| vec![manifest.roles.last().cloned().unwrap_or_default()]);
            // Default GitHub-style auto-expiring 7-day, 1-use invite policy!
            let expires_in = args
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(7 * 86400);
            let uses = args
                .get("uses")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .clamp(1, 1000) as u32;

            let mut id_bytes = [0u8; 8];
            let mut sec_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut id_bytes);
            OsRng.fill_bytes(&mut sec_bytes);
            let link_id = hex::encode(id_bytes);
            let secret = hex::encode(sec_bytes);
            let secret_hash = sha256_hex(secret.as_bytes());
            let expires_at = now.saturating_add(expires_in);

            inner
                .ledger
                .store_invite(&link_id, &secret_hash, souk_id, &roles, expires_at, uses)
                .map_err(|e| e.to_string())?;

            Ok(json!({
                "link_id": link_id,
                "token": format!("{link_id}.{secret}"),
                "roles": roles,
                "expires": expires_at,
                "uses": uses,
            }))
        }

        (CallerIdentity::Member(member), "souk_join") => {
            let token = args
                .get("invite_token")
                .and_then(Value::as_str)
                .ok_or("missing invite_token")?;
            let (link_id, secret) = token.split_once('.').ok_or("malformed invite_token")?;
            let secret_hash = sha256_hex(secret.as_bytes());
            let (souk_id, roles) = inner
                .ledger
                .consume_invite(link_id, &secret_hash, now)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "invite link expired, exhausted, or invalid".to_owned())?;

            inner
                .ledger
                .append_event(
                    &inner.key_ring,
                    &souk_id,
                    "MemberJoined",
                    member,
                    &json!({ "member": member, "roles": roles }),
                    now,
                )
                .map_err(|e| e.to_string())?;

            Ok(json!({ "admitted": true, "souk_id": souk_id, "roles": roles }))
        }

        (CallerIdentity::Member(member), "souk_send") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let (_, state) = inner
                .ledger
                .replay_room(&inner.key_ring, souk_id)
                .map_err(|e| e.to_string())?;
            if !state.members.contains_key(member) {
                return Err("caller is not an active member of this room".into());
            }
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("Message");
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let ev = inner
                .ledger
                .append_event(
                    &inner.key_ring,
                    souk_id,
                    kind,
                    member,
                    &json!({ "text": text, "data": args.get("data") }),
                    now,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({ "seq": ev.seq, "entry_hash": ev.entry_hash }))
        }

        (CallerIdentity::Member(member), "souk_inbox") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let (events, state) = inner
                .ledger
                .replay_room(&inner.key_ring, souk_id)
                .map_err(|e| e.to_string())?;
            if !state.members.contains_key(member) {
                return Err("caller is not an active member of this room".into());
            }
            Ok(json!(events))
        }

        (CallerIdentity::Member(member), "souk_revise") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let room = inner.ledger.get_room(souk_id).map_err(|e| e.to_string())?;
            let cur_manifest =
                RoomManifest::parse_and_validate(&room.manifest_toml).map_err(|e| e.to_string())?;
            let (_, state) = inner
                .ledger
                .replay_room(&inner.key_ring, souk_id)
                .map_err(|e| e.to_string())?;
            let caller_roles = state.members.get(member).cloned().unwrap_or_default();
            cur_manifest
                .check_before_tool("souk_revise", false, &caller_roles)
                .map_err(|e| e.to_string())?;

            let non_creator_count = state
                .members
                .iter()
                .filter(|(m, _)| m.as_str() != room.creator)
                .count() as u64;

            let new_manifest_str = args.get("manifest").and_then(Value::as_str);
            let keys_only = new_manifest_str.is_none();

            if keys_only {
                let tk = args
                    .get("tool_keys")
                    .ok_or("keys_only revision requires tool_keys")?;
                let sched = cur_manifest
                    .plan_revision(None, now, non_creator_count, true)
                    .map_err(|e| e.to_string())?;
                let updated = store_tool_keys_map(inner, souk_id, tk, now)?;
                return Ok(json!({
                    "souk_id": souk_id,
                    "keys_only": true,
                    "tool_keys": updated,
                    "activate_at": sched.activate_at,
                    "pending": sched.requires_notice,
                }));
            }

            let next_str = new_manifest_str.unwrap();
            let next_manifest =
                RoomManifest::parse_and_validate(next_str).map_err(|e| e.to_string())?;
            let sched = cur_manifest
                .plan_revision(Some(&next_manifest), now, non_creator_count, false)
                .map_err(|e| e.to_string())?;
            let canonical_next = toml::to_string(&next_manifest).map_err(|e| e.to_string())?;
            let staged = inner
                .ledger
                .stage_or_apply_revision(
                    souk_id,
                    member,
                    &canonical_next,
                    sched.proposed_at,
                    sched.activate_at,
                )
                .map_err(|e| e.to_string())?;

            inner
                .ledger
                .append_event(
                    &inner.key_ring,
                    souk_id,
                    "RevisionProposed",
                    member,
                    &json!({
                        "activate_at": sched.activate_at,
                        "requires_notice": sched.requires_notice,
                    }),
                    now,
                )
                .map_err(|e| e.to_string())?;

            Ok(json!({
                "souk_id": souk_id,
                "pending": staged.is_some(),
                "activate_at": sched.activate_at,
            }))
        }

        (CallerIdentity::Member(member), "souk_withdraw") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let wiped = inner
                .ledger
                .withdraw_member_data(&inner.key_ring, souk_id, member, now)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "souk_id": souk_id,
                "withdrawn_member": member,
                "wiped_entries": wiped,
            }))
        }

        (CallerIdentity::Member(member), "souk_settle_loo") => {
            let souk_id = args
                .get("souk_id")
                .and_then(Value::as_str)
                .ok_or("missing souk_id")?;
            let room = inner.ledger.get_room(souk_id).map_err(|e| e.to_string())?;
            let manifest =
                RoomManifest::parse_and_validate(&room.manifest_toml).map_err(|e| e.to_string())?;
            let (_, state) = inner
                .ledger
                .replay_room(&inner.key_ring, souk_id)
                .map_err(|e| e.to_string())?;
            let caller_roles = state.members.get(member).cloned().unwrap_or_default();
            if !manifest.is_creator_role(&caller_roles) {
                return Err("only creator/sponsor role may trigger LOO settlement".into());
            }

            let pool = args
                .get("pool")
                .and_then(Value::as_u64)
                .ok_or("missing integer pool")?;
            let combined_score = args
                .get("combined_score")
                .and_then(Value::as_i64)
                .ok_or("missing integer combined_score")?;
            let contribs: Vec<LooContribution> = serde_json::from_value(
                args.get("contributions")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;

            // If room carries a compiled deterministic Wasm mechanism, execute & verify via wasmtime!
            let wasm_fuel = if let Some(wasm_bytes) = inner
                .ledger
                .get_room_wasm(souk_id)
                .map_err(|e| e.to_string())?
            {
                let scores_without: Vec<i64> = contribs.iter().map(|c| c.score_without).collect();
                let res = inner
                    .wasm_host
                    .evaluate_loo_guest(&wasm_bytes, pool, combined_score, &scores_without)
                    .map_err(|e| e.to_string())?;
                Some(res.fuel_consumed)
            } else {
                None
            };

            let credit_ledger = inner.credits.entry(souk_id.to_owned()).or_default();
            if credit_ledger.balance_of(member) < pool && credit_ledger.hold_of(member) < pool {
                credit_ledger
                    .mint(member, pool)
                    .map_err(|e| e.to_string())?;
            }
            if credit_ledger.hold_of(member) < pool {
                let need = pool - credit_ledger.hold_of(member);
                credit_ledger
                    .lock_escrow(member, need)
                    .map_err(|e| e.to_string())?;
            }
            let receipt = credit_ledger
                .settle_loo_bounty(member, pool, combined_score, &contribs)
                .map_err(|e| e.to_string())?;

            Ok(json!({
                "receipt": receipt,
                "wasm_fuel_consumed": wasm_fuel,
                "total_supply": credit_ledger.total_supply(),
            }))
        }

        // Sandboxed Out-of-TCB Agent MCP Tool Callbacks (strictly gated by before_tool + Egress):
        (CallerIdentity::SandboxAgent { souk_id, run_id }, agent_tool) => {
            let room = inner.ledger.get_room(souk_id).map_err(|e| e.to_string())?;
            let manifest =
                RoomManifest::parse_and_validate(&room.manifest_toml).map_err(|e| e.to_string())?;
            manifest
                .check_before_tool(agent_tool, true, &[])
                .map_err(|e| e.to_string())?;

            match agent_tool {
                "post" => {
                    let text = args.get("text").and_then(Value::as_str).unwrap_or("");
                    let ev = inner
                        .ledger
                        .append_event(
                            &inner.key_ring,
                            souk_id,
                            "AminPost",
                            &format!("amin:{run_id}"),
                            &json!({ "text": text }),
                            now,
                        )
                        .map_err(|e| e.to_string())?;
                    Ok(json!({ "posted_seq": ev.seq }))
                }
                "emit_egress" => {
                    let symbol = args
                        .get("symbol")
                        .and_then(Value::as_str)
                        .ok_or("missing symbol")?;
                    let tracker = inner
                        .egress_trackers
                        .get_mut(souk_id)
                        .ok_or("room has no finite_vocabulary egress channel")?;
                    let used_bits = tracker.record_symbol(symbol).map_err(|e| e.to_string())?;
                    let ev = inner
                        .ledger
                        .append_event(
                            &inner.key_ring,
                            souk_id,
                            "EgressSymbol",
                            &format!("amin:{run_id}"),
                            &json!({ "symbol": symbol, "emitted_bits": used_bits }),
                            now,
                        )
                        .map_err(|e| e.to_string())?;
                    Ok(json!({ "seq": ev.seq, "symbol": symbol, "emitted_bits": used_bits }))
                }
                other => Err(format!("unsupported sandbox agent tool: {other}")),
            }
        }

        (_, other) => Err(format!("unknown or unauthorized tool: {other}")),
    }
}
