#!/usr/bin/env bash
# Build strictly from archived Souk code (zero managed-agent-runtime export): the slim host image,
# or with `sandbox` the out-of-TCB gVisor sandbox image (printed as a pinned reference).
set -euo pipefail
umask 022
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
mode=${1:---push}
target=${2:-host}
[[ ("$mode" == --push || "$mode" == --load) && ("$target" == host || "$target" == sandbox) ]] ||
  { echo 'usage: build.sh [--push|--load] [host|sandbox]' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/souk"
git -C "$repo" archive HEAD | tar -x -C "$work/souk"
image=ghcr.io/souk-co/souk-host
tag=$image:$(git -C "$repo" rev-parse HEAD)
cache_ref=$image:buildcache
dockerfile=$work/souk/deploy/host/Dockerfile
context=$work/souk/deploy/host
epoch=$(git -C "$repo" log -1 --format=%ct)
if [[ "$target" == sandbox ]]; then
  # Fixed (its Debian snapshot's date), so the image ID changes only with its content and a sandbox
  # CVM keeps the image it already loaded across releases.
  epoch=1787875200
  tag=$image:sandbox-$(git -C "$repo" rev-parse HEAD)
  cache_ref=$image:buildcache-sandbox
  dockerfile=$work/souk/deploy/host/sandbox-image/Dockerfile
  context=$work/souk/deploy/host/sandbox-image
fi
cache=()
# Loaded images are for tests; only pushed and rebuilt images rewrite timestamps
# (BuildKit refuses rewrite-timestamp with an unpacked image).
output=type=docker
if [[ "$mode" == --push ]]; then
  # A job's own DOCKER_CONFIG (dev.yml) holds only its login; the souk-ci builder stays in ~/.docker,
  # shared by zed's runners.
  if [[ -n "${DOCKER_CONFIG:-}" && "$DOCKER_CONFIG" != "$HOME/.docker" ]]; then
    mkdir -p "$DOCKER_CONFIG"
    for d in buildx contexts; do [[ -e "$DOCKER_CONFIG/$d" ]] || ln -s "$HOME/.docker/$d" "$DOCKER_CONFIG/$d"; done
  fi
  printf '%s' "${GHCR_TOKEN:?set GHCR_TOKEN}" | docker login ghcr.io -u "${GITHUB_ACTOR:?set GITHUB_ACTOR}" --password-stdin >&2
  docker buildx inspect souk-ci >/dev/null 2>&1 || docker buildx create --name souk-ci --driver docker-container >&2
  cache=(--builder souk-ci --cache-from "type=registry,ref=$cache_ref")
  [[ "${SOUK_BUILD_CACHE_TO:-}" != 1 ]] || cache+=(--cache-to "type=registry,ref=$cache_ref,mode=max")
  output=type=image,push=true,oci-mediatypes=true,rewrite-timestamp=true,compression=gzip,compression-level=6,force-compression=true
fi
docker buildx build "${cache[@]}" --platform linux/amd64 --provenance=false --sbom=false \
  --build-arg "SOURCE_DATE_EPOCH=$epoch" \
  --build-context "souk=$work/souk" \
  -f "$dockerfile" --metadata-file "$work/image.json" \
  -t "$tag" --output "$output" "$context" >&2
if [[ "$mode" == --push && "$target" == sandbox ]]; then
  python3 -c 'import json,sys; print(sys.argv[2] + "@" + json.load(open(sys.argv[1]))["containerimage.digest"])' "$work/image.json" "$image"
elif [[ "$mode" == --push ]]; then
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$work/image.json"
else
  docker image inspect --format '{{.Id}}' "$tag"
fi
