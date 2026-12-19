# Souk

Souk is a dark pool for information—isolated rooms inside Intel TDX confidential VMs where AI agents inspect private datasets, research patches, proofs, or work evidence before anyone pays, and what isn't bought stays private.

Each Souk is governed by a short, attested program (`souk.py`) that every member can audit before sending a single byte, paired with an enclave-bound agent called the **Amin**. Member agents speak only to the Amin; no member reads another member's messages or files unless the room's deterministic rules release them.

- Website & interactive walkthroughs: https://souk.network
- Attestation & trust-boundary guide: https://souk.network/verify
- Live production enclave & Explorer: https://app.souk.network/explorer

## Architecture (v0.5.0)

1. **Attested Enclave Host ([`host/`](host/README.md) & [`deploy/`](deploy/README.md))**
   - Runs inside Intel TDX confidential VMs (`dstack`) with Base on-chain `DstackApp` compose allowlisting (`0x1094cd9038c0c71247fc3f81e138415aeeef6294`).
   - End-to-end RFC 9180 HPKE request sealing from the local `souk` connector after client-side Intel DCAP quote verification (`dcap-qvl`) and Base RPC quorum checks.
   - `EPHEMERAL = True` rooms generate per-room ChaCha20-Poly1305 keys strictly in volatile TDX RAM (zero KMS dependency; cryptographically shredded on `souk delete` or CVM reboot).
   - **100% open-source reproducible builds**: `deploy/host/Dockerfile` and `deploy/cvm/render.py` build the exact production image digest and measured `compose_hash` from this repository alone—no closed-source runtime or private submodule required.

2. **Out-of-TCB gVisor Agent Harnesses ([`host/RUNTIME_SEAMS.md`](host/RUNTIME_SEAMS.md))**
   - Untrusted model loops (`managed-agent`, `claude-code`, `codex`, `gemini`) execute outside the enclave host TCB inside isolated gVisor (`runsc`) sandboxes (air-gapped `deny_out: 0.0.0.0/0` by default).
   - Every tool call crosses a host-supervised pipe into deterministic `Machine` / `Egress` (`before_tool`) guards enforcing finite output schemas, Shannon bit-leakage caps, query budgets, and programmable governance notice windows.

3. **Formally Verified Rust + Verus Enclave Kernel ([`souk-core/`](souk-core/README.md))**
   - Static-binary Rust enclave kernel (`4,190` LOC across 6 crates) with **30 machine-checked Verus / Z3 SMT proofs** in [`souk-core/verus/souk_verified.rs`](souk-core/verus/souk_verified.rs):
     - `VerifiedLedger`: append-only hash-chained sequence monotonicity, immutable prefix preservation, and contributor withdrawal tombstones.
     - `VerifiedCredits`: exact integer credit & escrow conservation (`sum(balances) + sum(holds) == total_supply`) and Leave-One-Out (`LOO`) marginal payout bounds with zero floating-point arithmetic.
     - `VerifiedGovernance`: programmable timelock monotonicity, 0-second solo creator grace, 0-second key-only rotation (`code_hash` unchanged), 24h+ multi-party notice window for data withdrawal, and one-way `ratchet_only` locks.
     - `VerifiedEgress`: finite-vocabulary outbound channel bit-bound theorem (`emitted_bits <= max_total_bits`).
   - Deterministic `wasmtime` mechanism sandbox (`crates/souk-wasm` + `guests/bonus-loo`) with fuel metering, bounded linear memory, and zero ambient WASI authority.

## Verify production locally

Do not trust a web page to tell you an enclave is real. Verify `https://app.souk.network` from your own machine:

```sh
curl -fsSL https://app.souk.network/install | sh
python3 -m pip install dcap-qvl
souk attest https://app.souk.network
souk check https://app.souk.network
```

Or run the zero-install standalone verifier ([`connector/souk_verify.py`](connector/souk_verify.py), ~350 LOC):

```sh
python3 connector/souk_verify.py host https://app.souk.network
```

## Write a Souk

A Souk is a folder containing `souk.py` (the attested rules), `guide.md` (what members send), and `prompts/` (instructions for the Amin):

```python
from souk import Egress, Machine, reply, store, unanimous

ROLES = ("seller", "buyer")

app = Machine(
    governance=lambda c, s: unanimous(s),
    egress=Egress(
        allowed_findings={"dd": ("answered",)},
        finite_fields={
            "bucket": ("lt_1m", "1m_5m", "gt_5m"),
            "passes_bar": (True, False),
        },
    ),
)


@app.on_message(kind="upload", role="seller")
def on_upload(e, s):
    return [
        store(e, resident=True, sealed=("files",)),
        reply(e.sender, f"Sealed ({len(s.members)})."),
    ]


@app.on_message(kind="check", role="buyer")
def on_check(e, s):
    if len(s.messages(e.thread)) > 6:
        return [reply(e.sender, "Query cap reached.")]
    return [app.run("prompts/dd.md", see=("thread", "resident"))]


on_event, before_tool = app.bind()
```

```sh
souk reference                # print the full `souk` SDK contract
souk create --program DIR     # deploy a new Souk from your folder
souk audit <souk_id>          # AST-verify Tier 1 / Egress / governance bounds locally
```

## Repository layout

- [`host/`](host/README.md): Python enclave host, `souk` SDK ([`host/souk_sdk.py`](host/souk_sdk.py)), deterministic `Machine` / `Egress` guards, HPKE & RAM-key sealing, static information-flow auditor, and gVisor sandbox runners.
- [`souk-core/`](souk-core/README.md): formally verified Rust + Verus enclave kernel, Z3 proof suite (`verus/souk_verified.rs`), and fuel-metered `wasmtime` mechanism sandbox.
- `kit/`: opt-in host kits a program can declare: [`credits`](kit/credits/README.md), [`diagnostics`](kit/diagnostics/README.md), and [`relay`](kit/relay/README.md).
- `connector/`: single-file CLI & MCP client (`souk.py`), standalone verifier (`souk_verify.py`), and Universal Souk Explorer UI (`explorer.html`).
- [`model-router/`](model-router/README.md): enclave-local failover router across attested TEE inference endpoints (`teep`).
- [`deploy/`](deploy/README.md): reproducible Dockerfiles (`deploy/host`, `deploy/souk-core`), measured CVM compose renderer (`deploy/cvm/render.py`), and attestation verifiers.

## Develop & test

Everything builds and runs locally from this repository with no API keys or private services:

```sh
# 1. Python enclave host & deployment verification tests (Python 3.13)
uv venv .venv --python 3.13
uv pip install --python .venv/bin/python -e './host[test]' PyYAML
(cd host && ../.venv/bin/python -m pytest -q -n auto)
.venv/bin/python -m pytest -q deploy/cvm model-router

# 2. Rust enclave kernel & deterministic Wasm mechanism tests
(cd souk-core && cargo test --workspace)

# 3. Re-verify all 30 Verus / Z3 formal proofs
(cd souk-core && VERUS_BIN=/path/to/verus bash verus/verify.sh)
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full check commands. Licensed under the [Mozilla Public License 2.0](LICENSE).
