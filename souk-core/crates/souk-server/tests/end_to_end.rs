//! Full end-to-end integration test for `souk-core` (Rust + Verus + Wasm + HPKE + Explorer UI).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;

use base64::Engine as _;
use serde_json::{Value, json};
use souk_crypto::hpke_seal_to_enclave;
use souk_policy::ALPHA_FORGE_VAULT_MANIFEST;
use souk_server::harness_bridge::ScopedRunGrant;
use souk_server::{AppState, build_router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn compile_bonus_loo_wasm() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let guest_manifest = manifest_dir.join("../../guests/bonus-loo/Cargo.toml");
    let target_dir = manifest_dir.join("../../target/guest-wasm");
    let status = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            guest_manifest.to_str().unwrap(),
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        .status()
        .expect("invoke cargo build --target wasm32-unknown-unknown");
    assert!(status.success(), "guest wasm compilation failed");
    let wasm_path = target_dir.join("wasm32-unknown-unknown/release/souk_guest_bonus_loo.wasm");
    std::fs::read(&wasm_path).expect("read compiled bonus-loo wasm")
}

async fn raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or(b"");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp_body.to_owned())
}

async fn mcp_call(addr: SocketAddr, token: &str, name: &str, args: Value) -> Value {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": args }
    }))
    .unwrap();
    let (status, resp_body) = raw_http(addr, "POST", "/mcp", Some(token), Some(&body)).await;
    assert_eq!(status, 200, "unexpected HTTP status {status}: {resp_body}");
    let resp: Value = serde_json::from_str(&resp_body).unwrap();
    resp["result"].clone()
}

#[tokio::test]
async fn end_to_end_vault_hpke_timelock_withdrawal_egress_and_wasm_loo() {
    let wasm_bytes = compile_bonus_loo_wasm();
    let wasm_b64 = base64::engine::general_purpose::STANDARD.encode(&wasm_bytes);

    let connector_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../connector");
    let state = AppState::new_in_memory(&connector_dir, "6e403520892f63ee");
    state.advance_test_clock(10_000);

    let sponsor_tok = state.issue_member_token("sponsor@souk.network");
    let quant_tok = state.issue_member_token("quant@external.org");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served_state = state.clone();
    tokio::spawn(async move {
        axum::serve(listener, build_router(served_state))
            .await
            .unwrap();
    });

    // 1. Verify /api/health, TDX report_data binding, and Universal Souk Explorer UI serving.
    let (h_status, h_body) = raw_http(addr, "GET", "/api/health", None, None).await;
    assert_eq!(h_status, 200);
    let health: Value = serde_json::from_str(&h_body).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["engine"], "souk-core-rust-verus");
    let enclave_pubkey = health["sealing_pubkey"].as_str().unwrap().to_owned();

    let (e_status, explorer_html) = raw_http(addr, "GET", "/explorer", None, None).await;
    assert_eq!(e_status, 200);
    assert!(explorer_html.to_ascii_lowercase().contains("souk"));

    // 2. Create an EPHEMERAL Alpha-Forge Vault with compiled Rust-to-Wasm LOO mechanism.
    let created = mcp_call(
        addr,
        &sponsor_tok,
        "souk_create",
        json!({
            "template": "alpha-forge-vault",
            "name": "Alpha-Forge (Rust+Verus Vault)",
            "wasm_b64": wasm_b64,
        }),
    )
    .await;
    assert_eq!(created["isError"], false);
    let souk_id = created["structuredContent"]["souk_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created["structuredContent"]["ephemeral"], true);

    // 3. HPKE-seal a 3-seat Claude credential pool to the Enclave's public key (0s solo rotation).
    let aad = format!("room:{souk_id}:claude-code");
    let sealed_pool = hpke_seal_to_enclave(
        &enclave_pubkey,
        b"souk-tool-key:v1",
        aad.as_bytes(),
        b"seat_1_tok\nseat_2_tok\nseat_3_tok\n",
    )
    .unwrap();
    let key_rev = mcp_call(
        addr,
        &sponsor_tok,
        "souk_revise",
        json!({
            "souk_id": souk_id,
            "tool_keys": { "claude-code": sealed_pool }
        }),
    )
    .await;
    assert_eq!(key_rev["isError"], false);
    assert_eq!(key_rev["structuredContent"]["pending"], false);
    assert_eq!(
        key_rev["structuredContent"]["tool_keys"],
        json!(["claude-code"])
    );

    // 4. Solo creator grace: while 0 external contributors have joined, manifest change applies in 0s!
    let solo_manifest =
        ALPHA_FORGE_VAULT_MANIFEST.replace("max_emissions = 16", "max_emissions = 12");
    let solo_rev = mcp_call(
        addr,
        &sponsor_tok,
        "souk_revise",
        json!({
            "souk_id": souk_id,
            "manifest": solo_manifest,
        }),
    )
    .await;
    assert_eq!(solo_rev["isError"], false);
    assert_eq!(solo_rev["structuredContent"]["pending"], false);

    // 5. Mint a 1-use expiring invite link and admit an external quant contributor.
    let inv = mcp_call(
        addr,
        &sponsor_tok,
        "souk_invite_link",
        json!({ "souk_id": souk_id, "roles": ["contributor"], "uses": 1 }),
    )
    .await;
    let invite_token = inv["structuredContent"]["token"].as_str().unwrap();

    let joined = mcp_call(
        addr,
        &quant_tok,
        "souk_join",
        json!({ "invite_token": invite_token }),
    )
    .await;
    assert_eq!(joined["structuredContent"]["admitted"], true);

    // Single-use invite token cannot be reused!
    let replay_join = mcp_call(
        addr,
        &quant_tok,
        "souk_join",
        json!({ "invite_token": invite_token }),
    )
    .await;
    assert_eq!(replay_join["isError"], true);

    // Quant submits proprietary trading signal (encrypted under RAM-only ephemeral key).
    let sent = mcp_call(
        addr,
        &quant_tok,
        "souk_send",
        json!({
            "souk_id": souk_id,
            "kind": "Contribution",
            "text": "proprietary-orderflow-alpha-v1"
        }),
    )
    .await;
    assert_eq!(sent["isError"], false);

    // 6. Sandboxed Out-of-TCB Agent MCP Callback:
    //    - Allowed to emit declared 2-bit vocabulary symbol `TIER_3_STRONG`
    //    - Blocked from emitting arbitrary raw weights (`Egress` guard)
    //    - Blocked from calling `souk_revise` (`before_tool` guard)
    let (grant, run_token) = ScopedRunGrant::mint(&souk_id, "claude-code");
    state
        .inner
        .lock()
        .unwrap()
        .active_runs
        .insert(grant.run_id.clone(), grant);

    let ok_egress = mcp_call(
        addr,
        &run_token,
        "emit_egress",
        json!({ "symbol": "TIER_3_STRONG" }),
    )
    .await;
    assert_eq!(ok_egress["isError"], false);
    assert_eq!(ok_egress["structuredContent"]["emitted_bits"], 2);

    let blocked_leak = mcp_call(
        addr,
        &run_token,
        "emit_egress",
        json!({ "symbol": "RAW_WEIGHTS=[0.91,-0.33]" }),
    )
    .await;
    assert_eq!(blocked_leak["isError"], true);

    let blocked_self_revise = mcp_call(
        addr,
        &run_token,
        "souk_revise",
        json!({ "souk_id": souk_id, "manifest": solo_manifest }),
    )
    .await;
    assert_eq!(blocked_self_revise["isError"], true);

    // 7. Execute deterministic Wasm Leave-One-Out marginal settlement via `wasmtime`!
    let settled = mcp_call(
        addr,
        &sponsor_tok,
        "souk_settle_loo",
        json!({
            "souk_id": souk_id,
            "pool": 1000,
            "combined_score": 2500,
            "contributions": [
                { "contributor": "quant@external.org", "score_without": 1900 }
            ]
        }),
    )
    .await;
    assert_eq!(settled["isError"], false);
    assert_eq!(
        settled["structuredContent"]["receipt"]["payouts"]["quant@external.org"],
        600
    );
    assert_eq!(
        settled["structuredContent"]["receipt"]["refunded_to_sponsor"],
        400
    );
    assert!(
        settled["structuredContent"]["wasm_fuel_consumed"]
            .as_u64()
            .unwrap()
            > 0
    );

    // 8. Sponsor proposes a code change AFTER quant joined -> MUST be timelocked for 86,400s (24h)!
    let delayed_manifest = solo_manifest.replace("max_emissions = 12", "max_emissions = 10");
    let delayed_rev = mcp_call(
        addr,
        &sponsor_tok,
        "souk_revise",
        json!({
            "souk_id": souk_id,
            "manifest": delayed_manifest,
        }),
    )
    .await;
    assert_eq!(delayed_rev["isError"], false);
    assert_eq!(delayed_rev["structuredContent"]["pending"], true);
    assert_eq!(
        delayed_rev["structuredContent"]["activate_at"],
        10_000 + 86_400
    );

    // 9. During the 24h notice window, quant exercises `souk_withdraw` to cryptographically shred
    //    their sealed contribution before the new rules activate!
    let withdrew = mcp_call(
        addr,
        &quant_tok,
        "souk_withdraw",
        json!({ "souk_id": souk_id }),
    )
    .await;
    assert_eq!(withdrew["isError"], false);
    assert_eq!(withdrew["structuredContent"]["wiped_entries"], 1);

    let inbox = mcp_call(
        addr,
        &sponsor_tok,
        "souk_inbox",
        json!({ "souk_id": souk_id }),
    )
    .await;
    let inbox_str = serde_json::to_string(&inbox).unwrap();
    assert!(!inbox_str.contains("proprietary-orderflow-alpha-v1"));
}
