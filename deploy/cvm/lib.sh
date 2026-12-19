# shellcheck shell=bash disable=SC2034
# Sourced by the release scripts. Not executable on its own.
deploy_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Secrets live outside the checkout on a runner (a 0700 directory); here by default.
secrets_dir="${SOUK_SECRETS_DIR:-$deploy_dir/secrets}"
mapfile -t SECRET_KEYS <"$deploy_dir/secrets.txt"

die() { echo "$*" >&2; exit 1; }

# KEY=value metadata files are parsed, not sourced: they travel through git and a
# pushed line must never be able to run as shell here.
load_kv() {
  local line key
  # Split by hand: read with IFS='=' drops a value's trailing '=', such as base64 padding.
  while IFS= read -r line; do
    key="${line%%=*}"
    [[ -z "$key" || "$key" == \#* ]] && continue
    [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ && "$line" == *=* ]] || die "$1: not a KEY=value line: $key"
    export "$key=${line#*=}"
  done <"$1"
}

load_env() {
  [[ "$1" =~ ^(dev|staging|prod)$ ]] || die "environment must be dev, staging or prod, got: $1"
  load_kv "$deploy_dir/metadata.$1.env"
  # Prod's workspace key arrives only as PHALA_CLOUD_API_KEY, which overrides any stored profile, so
  # it must never reach a Dev or Staging command, and prod must never fall back to a stored profile.
  if [[ "$1" == prod ]]; then
    [[ -n "${PHALA_CLOUD_API_KEY:-}" ]] || die "prod needs PHALA_CLOUD_API_KEY (the prod GitHub environment's)"
  else
    unset PHALA_CLOUD_API_KEY
  fi
  # A handover replaces the CVM (ADR 0016 item 4), so metadata with no CVM_ID means the app's one instance.
  if [[ -z "${CVM_ID:-}" ]]; then
    require_phala
    CVM_ID="$("$phala_bin" api "/apps/$APP_ID/cvms" --profile "$PHALA_PROFILE" | jq -r '[.[] | select(.status != "deleting" and .status != "deleted") | .id] | if length == 1 then .[0] else error("not one CVM") end')"
    export CVM_ID
  fi
}

# Phala's pre-launch script, plus the runsc registration where the environment uses gVisor.
# Writes it to a temporary file and prints the path; it is part of the measured compose.
pre_launch_script() {
  local file
  file="$(mktemp)"
  cat "$deploy_dir/pre-launch.sh" >"$file"
  ! grep -qx SOUK_SANDBOX_PROVIDER=gvisor "$deploy_dir/metadata.$1.env" || cat "$deploy_dir/pre-launch-runsc.sh" >>"$file"
  printf '%s\n' "$file"
}

# render.py refuses PHALA_PUBLIC_LOGS other than 0 (#1144).
public_logs_flag() { printf -- --no-public-logs; }

# The Base wallet that owns this environment's DstackApp. It lives only in secrets/<env>.env
# (gitignored) and is never exported globally.
# Environments may share deployment authority (prod v0 uses Staging's); their application secrets and data stay separate.
deployer_key() {
  local key
  key="$(sed -n 's/^DEPLOYER_PRIVATE_KEY=//p' "$secrets_dir/$1.env")"
  [[ "$key" =~ ^0x[0-9a-f]{64}$ ]] || die "$secrets_dir/$1.env has no DEPLOYER_PRIVATE_KEY (0x and 64 lowercase hex digits)"
  printf '%s\n' "$key"
}

# Runtime for the attestation verifier container: runc, or runsc where gVisor is installed.
docker_runtime="${SOUK_DOCKER_RUNTIME:-runc}"
docker_user_flags() { docker info -f '{{.SecurityOptions}}' | grep -q rootless || printf -- '--user %s:%s' "$(id -u)" "$(id -g)"; }

# teep verify for each "name model" route with the host image's teep, the key variables in `keys`.
# A route teep refuses (an enforced factor failed) or can't reach (the provider has no instances,
# a timeout) is a warning, since the router fails over at runtime; the release ends when no route
# verifies.
teep_verify_routes() {
  local digest=$1 route out status refused verified=0
  shift
  for route; do
    # shellcheck disable=SC2046,SC2016
    out=$(timeout 600 docker run --rm --runtime "$docker_runtime" $(docker_user_flags) --read-only --tmpfs /tmp:rw,noexec,nosuid,mode=1777 \
      -e TEEP_TOML -e TEEP_CONFIG=/tmp/teep.toml "${keys[@]/#/-e}" --entrypoint /bin/sh "ghcr.io/souk-co/souk-host@$digest" \
      -ec 'umask 077; printf %s "$TEEP_TOML" > /tmp/teep.toml; exec teep verify "$0" --model "$1"' "${route%% *}" "${route#* }" 2>&1) &&
      status=0 || status=$?
    printf '%s\n' "$out"
    if (( status == 0 )); then verified=$((verified + 1)); continue; fi
    if refused=$(grep -m1 '✗.*\[ENFORCED\]' <<<"$out"); then
      echo "::warning::teep refused the model provider ${route%% *}: ${refused#*✗ }"
    else
      echo "::warning::teep could not check the model provider ${route%% *} (exit $status)"
    fi
  done
  (( verified )) || die "teep verified no model provider in SOUK_TEEP"
}

# The CLI version is per environment (metadata PHALA_CLI_VERSION); 1.1.22 can't create a CVM.
phala_cli() {
  local dir="${XDG_CACHE_HOME:-$HOME/.cache}/souk-phala/$PHALA_CLI_VERSION"
  [[ -x "$dir/bin/phala" ]] || npm install -g --prefix "$dir" "phala@$PHALA_CLI_VERSION" >&2
  printf '%s\n' "$dir/bin/phala"
}

require_phala() {
  local version
  [[ -n "${PHALA_BIN:-}" ]] || { PHALA_BIN="$(phala_cli)"; export PHALA_BIN; }
  phala_bin="$PHALA_BIN"
  version="$("$phala_bin" --version)"
  [[ "$version" == "v$PHALA_CLI_VERSION" || "$version" == "v$PHALA_CLI_VERSION+"* ]] ||
    die "phala CLI must be $PHALA_CLI_VERSION (got $version); install it or set PHALA_BIN"
}

