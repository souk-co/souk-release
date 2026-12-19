#!/usr/bin/env bash
# Machine-check all Verus formal specifications and SMT proofs in souk_verified.rs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
verus_bin=${VERUS_BIN:-$(command -v verus || true)}
if [[ -z "$verus_bin" ]]; then
  echo "verus binary not found on PATH (set VERUS_BIN=/path/to/verus)" >&2
  exit 1
fi
exec "$verus_bin" --crate-type=lib "$here/souk_verified.rs"
