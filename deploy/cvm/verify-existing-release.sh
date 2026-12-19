#!/usr/bin/env bash
# adapted from the runtime upstream's deploy/test/verify-existing-release.sh @46a32b92
# Changed: --profile from metadata instead of PHALA_CLOUD_API_KEY; timeout from metadata instead of cvm-policy.env.
set -euo pipefail

cvm_id="${1:?usage: verify-existing-release.sh <cvm-id> <expected-compose-hash> <rendered-compose-file> (needs PHALA_PROFILE, CVM_READY_TIMEOUT_SEC from metadata)}"
expected_hash="${2:-}"
compose_file="${3:-}"
if [[ ! "$expected_hash" =~ ^[0-9a-fA-F]{64}$ ]] || [[ ! -f "$compose_file" ]]; then
  echo "Existing release verification requires a 64-hex compose hash and rendered compose file" >&2
  exit 1
fi
expected_hash="$(printf '%s' "$expected_hash" | tr 'A-F' 'a-f')"
profile="${PHALA_PROFILE:?PHALA_PROFILE is required}"
[[ "${CVM_READY_TIMEOUT_SEC:-}" =~ ^[1-9][0-9]*$ ]] || {
  echo "CVM verification timeout must be a positive integer" >&2
  exit 1
}
# Keep the provider response private, including parser and CLI error output.
if ! state="$(python3 "$(dirname "$0")/phala_state.py" "$cvm_id" "$profile" "$CVM_READY_TIMEOUT_SEC")"; then
  echo "Could not read existing CVM release state" >&2
  exit 1
fi
keys="$(python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from render import environment_secrets; print(json.dumps(environment_secrets(open(sys.argv[2]).read())))' "$(dirname "$0")" "$compose_file")"
if ! jq -e --arg hash "$expected_hash" --rawfile compose "$compose_file" --argjson keys "$keys" '
  type == "object" and
  .status == "running" and
  (.progress == null or .progress == "") and
  .in_progress == false and
  (.compose_hash | type == "string") and
  (.compose_hash | sub("^0x"; "")) == $hash and
  (.compose_file.allowed_envs | sort) == ($keys | sort) and
  (.compose_file.docker_compose_file | type == "string") and
  (.compose_file.docker_compose_file | sub("\n+$"; "")) == ($compose | sub("\n+$"; ""))
' <<<"$state" >/dev/null 2>&1; then
  echo "Existing CVM must be settled and running with the expected compose hash and exact rendered compose" >&2
  exit 1
fi
