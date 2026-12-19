# `souk-core` — Formally Verified Rust + Verus Enclave Kernel

`souk-core` is the Step 3 static-binary Rust + Verus Enclave host kernel for Souk, pairing:
- **Zero-Python Enclave TCB**: single compiled Rust binary (`souk-core`) serving `axum` HTTP + JSON-RPC 2.0 `/mcp`, sealed WAL SQLite (`rusqlite`), RFC 9180 HPKE + RAM-only `EPHEMERAL` keys, and the existing Universal Souk Explorer (`../connector/explorer.html`, `invite.html`, `keys.html`).
- **Machine-Checked Verus Formal Proofs (`verus/souk_verified.rs`)**:
  1. `VerifiedLedger`: append-only hash-chained sequence monotonicity, immutable prefix preservation, and contributor withdrawal tombstoning.
  2. `VerifiedCredits`: exact integer credit & escrow conservation (`sum(balances) + sum(holds) == total_supply`) and Leave-One-Out (`LOO`) marginal payout bounds with zero floating-point arithmetic.
  3. `VerifiedGovernance`: programmable timelock monotonicity, 0-second solo creator grace, 0-second `keys_only` rotation isolation (`code_hash` unchanged), 24h+ multi-party notice window for contributor data withdrawal, and one-way `ratchet_only` upgrades.
  4. `VerifiedEgress`: finite-vocabulary outbound channel bit-bound theorem (`emitted_bits <= max_total_bits`).
- **Deterministic Wasm Mechanism Sandbox (`crates/souk-wasm` + `guests/bonus-loo`)**: executes custom Rust-to-Wasm mechanisms under `wasmtime` fuel metering, bounded linear memory, and zero WASI ambient authority.
- **Out-of-TCB gVisor Harness Bridge (`crates/souk-server/src/harness_bridge.rs`)**: keeps multi-seat OAuth/API credential pools strictly inside `souk-core` RAM with 429/401 auto-failover and blocks server-side exfil headers.

## Commands

```bash
# 1. Machine-check all Verus SMT proofs (Z3):
VERUS_BIN=/path/to/verus bash verus/verify.sh

# 2. Compile guest Wasm contract + run all workspace unit & e2e integration tests:
cargo test --workspace
```
