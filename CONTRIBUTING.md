# Contributing to Souk

Read `host/souk_sdk.py`, `host/README.md`, and `souk-core/README.md` first. Propose changes through this repository's issues and pull requests; maintainers integrate accepted changes in the development repository and publish them through its export.

## Checks

```sh
# Python enclave host & CVM compose checks (Python 3.13)
uv venv .venv --python 3.13
uv pip install --python .venv/bin/python -e './host[test]' ruff==0.16.3 PyYAML
(cd host && ../.venv/bin/python -m pytest -q)
.venv/bin/python -m pytest -q deploy/cvm model-router
.venv/bin/ruff check .
.venv/bin/ruff format --check host model-router kit/credits kit/diagnostics kit/relay e2e connector deploy

# Rust + Verus enclave kernel & Wasm mechanism sandbox
(cd souk-core && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace)
```

Report exact results and skipped checks; keep secrets, caches, traces, and generated local artifacts out of Git.
