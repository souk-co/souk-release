use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use souk_server::{AppState, build_router};

#[tokio::main]
async fn main() {
    let bind_addr: SocketAddr = env::var("SOUK_CORE_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8769".to_owned())
        .parse()
        .expect("valid SOUK_CORE_BIND socket address");
    let db_path = env::var("SOUK_CORE_DB").unwrap_or_else(|_| "/var/lib/souk/core.sqlite3".into());
    let connector_dir = env::var("SOUK_CONNECTOR_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("../connector"));
    let compose_hash = env::var("SOUK_COMPOSE_HASH").unwrap_or_else(|_| "dev-local".into());

    let mut master = [0u8; 32];
    if let Ok(seed) = env::var("SOUK_MASTER_KEY_SEED") {
        let mut h = Sha256::new();
        h.update(seed.as_bytes());
        master.copy_from_slice(&h.finalize());
    }

    let state = if db_path == ":memory:" {
        AppState::new_in_memory(connector_dir, &compose_hash)
    } else {
        AppState::open_sqlite(&db_path, master, connector_dir, &compose_hash)
            .expect("open souk-core sqlite store")
    };

    if let Ok(bootstrap_member) = env::var("SOUK_BOOTSTRAP_MEMBER") {
        let tok = state.issue_member_token(&bootstrap_member);
        eprintln!(
            "souk-core bootstrap token issued for {bootstrap_member} (len={})",
            tok.len()
        );
    }

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("bind souk-core TCP listener");
    eprintln!("souk-core (Rust + Verus) listening on http://{bind_addr}");
    axum::serve(listener, app)
        .await
        .expect("souk-core HTTP server exited");
}
