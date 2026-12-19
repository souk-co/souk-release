#!/usr/bin/env bash
# Run on Linux with BuildKit >=0.13; retain both OCI layouts as evidence.
set -euo pipefail
umask 022
commit=${1:?Usage: rebuild.sh SOUK_COMMIT}
work=$(mktemp -d)
echo "Rebuild evidence: $work" >&2
git clone -q "${SOUK_REPOSITORY:-https://github.com/souk-co/souk-release.git}" "$work/git"
git -C "$work/git" checkout -q --detach "$commit"
mkdir "$work/souk"
git -C "$work/git" archive HEAD | tar -x -C "$work/souk"
cd "$work/souk"
for attempt in 1 2; do
  docker buildx build --no-cache --platform linux/amd64 --provenance=false --sbom=false \
    --build-arg "SOURCE_DATE_EPOCH=$(git -C "$work/git" log -1 --format=%ct)" \
    --build-context "souk=$work/souk" \
    -f deploy/host/Dockerfile \
    --output "type=oci,dest=$work/image-$attempt,tar=false,oci-mediatypes=true,rewrite-timestamp=true,compression=gzip,compression-level=6,force-compression=true" \
    deploy/host >&2
done
python3 - "$work" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path('deploy/cvm').resolve()))
from render import render, secrets_for

work = Path(sys.argv[1])
digests = []
for attempt in (1, 2):
    layout = work / f'image-{attempt}'
    index = json.loads((layout / 'index.json').read_text())
    manifests = index['manifests']
    if len(manifests) != 1:
        raise SystemExit('expected one platform manifest, without attestations')
    digest = manifests[0]['digest']
    blob = layout / 'blobs' / 'sha256' / digest.removeprefix('sha256:')
    if 'sha256:' + hashlib.sha256(blob.read_bytes()).hexdigest() != digest:
        raise SystemExit('manifest bytes do not match descriptor')
    digests.append(digest)
if digests[0] != digests[1]:
    raise SystemExit(f'rebuild mismatch: {digests}')
print(f'image digest: {digests[0]}')
# The compose also measures the digest-pinned gVisor sandbox image (SOUK_SANDBOX_IMAGE).
# Pass SANDBOX_TEMPLATE_DEV/_STAGING/_PROD to reproduce each environment's measured compose hash.
for environment in ('dev', 'staging', 'prod'):
    sandbox = os.environ.get(f'SANDBOX_TEMPLATE_{environment.upper()}')
    if not sandbox:
        print(f'{environment} compose hash skipped: set SANDBOX_TEMPLATE_{environment.upper()}')
        continue
    text = render(environment, digests[0], sandbox)
    (work / f'compose.{environment}.yml').write_text(text)
    print(f'{environment} compose sha256: {hashlib.sha256(text.encode()).hexdigest()}')
for environment in ('dev', 'staging', 'prod'):
    print(f'{environment} allowed_envs: ' + json.dumps(secrets_for(environment)))
PY
