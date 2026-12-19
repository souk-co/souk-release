#!/usr/bin/env bash
# adapted from the runtime upstream's deploy/test/verify-public-attestation.sh and run-tdx-verifier.py @46a32b92
# Changed: evidence is dstack-ingress's /evidences/ (no challenge endpoint), the verifier runs as a
# plain bounded docker run, and authorization is read from the app's DstackApp on Base, not AppAuth.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
usage="usage: verify-attestation.sh <dev|staging|prod> <rendered-compose.yml>"
env="${1:?$usage}"
load_env "$env"
compose="$(realpath "${2:?$usage}")"
[[ -f "$compose" ]] || die "missing rendered compose"

# Assigned before export: `export X=$(cmd)` hides a failing cmd.
RENDERED_COMPOSE="$compose"
COMPOSE_SHA256=$(sha256sum "$compose" | cut -d' ' -f1)
IMAGE_DIGEST=$(sed -n 's/.*ghcr.io\/souk-co\/souk-host@\(sha256:[a-f0-9]*\).*/\1/p' "$compose" | head -1)
CVM_COMPOSE_HASH=$("$deploy_dir/read-compose-hash.sh" "$CVM_ID")
# The compose hash covers these too, so they are compared with the repository like the compose.
EXPECTED_PRE_LAUNCH=$(pre_launch_script "$env")
EXPECTED_ALLOWED_ENVS=$(python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from render import environment_secrets; print(json.dumps(environment_secrets(open(sys.argv[2]).read())))' "$deploy_dir" "$compose")
EXPECTED_PUBLIC_LOGS=$PHALA_PUBLIC_LOGS
export RENDERED_COMPOSE COMPOSE_SHA256 IMAGE_DIGEST CVM_COMPOSE_HASH EXPECTED_PRE_LAUNCH EXPECTED_ALLOWED_ENVS EXPECTED_PUBLIC_LOGS
[[ "$APP_ID" =~ ^[0-9a-f]{40}$ ]] || die "metadata.$env.env has no APP_ID"
verifier_image=docker.io/dstacktee/dstack-verifier:0.5.11@sha256:a000adea64ba689c8949647bfaa034e56b3e1f537ddf6ae97182abb95e7f560d
work="$(mktemp -d)"
trap 'rm -rf -- "$work" "$EXPECTED_PRE_LAUNCH"' EXIT
mkdir "$work/verifier"

cert="cert-$SOUK_DOMAIN.pem"
curl -fsS --proto '=https' --max-time 20 -o "$work/sha256sum.txt" "https://$SOUK_DOMAIN/evidences/sha256sum.txt"
# Every file the list names: a host serving two domains (prod) lists both certificates.
for f in quote.json "$cert" acme-account.json $(cut -d' ' -f3- "$work/sha256sum.txt"); do
  [[ "$f" =~ ^[A-Za-z0-9._-]+$ ]] || die "sha256sum.txt names $f"
  curl -fsS --proto '=https' --max-time 20 -o "$work/$f" "https://$SOUK_DOMAIN/evidences/$f"
done
# The host serves its dstack Info app_compose; check_compose binds it to the quote's compose_hash.
curl -fsS --proto '=https' --max-time 20 "https://$SOUK_DOMAIN/api/sealing" |
  python3 -I -c 'import json, sys; sys.stdout.write(json.load(sys.stdin)["app_compose"])' > "$work/app-compose.json"
# The gateway can drop TLS for a minute after a CVM update, so give it a few tries.
for try in 1 2 3 4 5 6; do
  openssl s_client -connect "$SOUK_DOMAIN:443" -servername "$SOUK_DOMAIN" -verify_hostname "$SOUK_DOMAIN" \
    -verify_return_error </dev/null 2>/dev/null | openssl x509 -outform DER -out "$work/live-leaf.der" 2>/dev/null && break
  (( try < 6 )) || die "no TLS leaf from $SOUK_DOMAIN:443"
  sleep 10
done
openssl x509 -in "$work/$cert" -outform DER -out "$work/served-leaf.der"
cmp -s "$work/live-leaf.der" "$work/served-leaf.der" || die "the TLS leaf $SOUK_DOMAIN serves is not the one in /evidences/$cert"
echo "TLS leaf for $SOUK_DOMAIN == /evidences/$cert ($(openssl x509 -in "$work/$cert" -noout -startdate))"

cp "$work/quote.json" "$work/verifier/quote.json"
# shellcheck disable=SC2046
timeout 600 docker run --rm --runtime "$docker_runtime" $(docker_user_flags) -v "$work/verifier:/evidence" \
  -v "$work/verifier:/tmp/dstack-verifier/cache" "$verifier_image" --verify /evidence/quote.json >"$work/verifier.log" 2>&1 ||
  die "dstack-verifier failed: $(tail -n 20 "$work/verifier.log")"

python3 -I "$deploy_dir/verify-attestation.py" "$work" "$compose" "${APP_OWNER:?metadata.$env.env has no APP_OWNER}"

# The attested model provider the host will trust (ADR 0005): the same check, from here.
if [[ -n "${SOUK_PROVIDER_ATTESTATION:-}" ]]; then
  uv venv -q --python 3.13 "$work/near"
  uv pip install -q --no-config --python "$work/near/bin/python" --require-hashes --only-binary :all: \
    -r "$deploy_dir/../host/near-requirements.txt"
  SOUK_ATTESTATION_PYTHON="$work/near/bin/python" PROVIDER_MODEL="$SOUK_MODEL" \
    python3 -I "$deploy_dir/../../host/model_verifier.py"
fi
# Every attested deployment of the model in SOUK_TEEP: the image's own teep, run as the CVM runs it.
# As the model router at runtime, a deployment teep refuses or can't reach is skipped: the release
# fails only if none verifies.
if [[ -n "${SOUK_TEEP:-}" ]]; then
  TEEP_TOML=$(python3 -I -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from render import teep_toml; print(teep_toml(json.loads(sys.argv[2])), end="")' "$deploy_dir" "$SOUK_TEEP")
  export TEEP_TOML
  mapfile -t keys < <(python3 -I -c 'import json, sys; print("\n".join({p["api_key_env"] for p in json.loads(sys.argv[1]).values()}))' "$SOUK_TEEP")
  mapfile -t routes < <(python3 -I -c 'import json, sys; print("\n".join(n + " " + p["model"] for n, p in json.loads(sys.argv[1]).items()))' "$SOUK_TEEP")
  # As write-phala-env.sh: the workflow's value, else the runner's secrets file (prod keeps them there).
  for key in "${keys[@]}"; do
    [[ -n "${!key:-}" ]] || export "$key=$(sed -n "s/^$key=//p" "$secrets_dir/$env.env")"
  done
  teep_verify_routes "$IMAGE_DIGEST" "${routes[@]}"
fi
