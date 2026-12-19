#!/usr/bin/env bash
# adapted from the runtime upstream's deploy/test/read-compose-hash.sh @46a32b92
# Changed: --profile from metadata instead of PHALA_CLOUD_API_KEY.
set -euo pipefail

cvm_id="${1:?usage: read-compose-hash.sh <cvm-id> (needs PHALA_PROFILE, CVM_READY_TIMEOUT_SEC from metadata)}"
profile="${PHALA_PROFILE:?PHALA_PROFILE is required}"
state="$(python3 "$(dirname "$0")/phala_state.py" "$cvm_id" "$profile" "${CVM_READY_TIMEOUT_SEC:?CVM_READY_TIMEOUT_SEC is required}")"
hash="$(jq -r '.compose_hash // empty' <<<"$state" 2>/dev/null)" || hash=""
hash="${hash#0x}"
if [[ ! "$hash" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Phala did not return a valid live compose hash for $cvm_id" >&2
  exit 1
fi
printf '%s\n' "$hash"
