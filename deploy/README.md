# Deployment & Reproducible Builds

[`host/Dockerfile`](host/Dockerfile) builds the attested enclave host image, [`host/sandbox-image/Dockerfile`](host/sandbox-image/Dockerfile) builds the out-of-TCB gVisor workspace image, and [`souk-core/Dockerfile`](souk-core/Dockerfile) builds the static-binary Rust + Verus enclave kernel image. `cvm/` renders the exact measured Docker Compose run inside an Intel TDX CVM (`dstack`) and verifies live hardware quotes against on-chain Base governance.

Every image and measured compose hash builds reproducibly from this public repository alone—zero private submodules or closed-source runtime exports are used.

## Build the images locally

On Linux with Docker buildx (BuildKit ≥ 0.13), from a clone of this repository:

```sh
bash deploy/cvm/build.sh --load            # builds souk-host for linux/amd64
bash deploy/cvm/build.sh --load sandbox    # builds the gVisor sandbox image
```

`build.sh` archives `HEAD` and builds for `linux/amd64` with `SOURCE_DATE_EPOCH` pinned to the Git commit timestamp. All Python dependencies are SHA-256 hash-locked in [`host/requirements.txt`](host/requirements.txt), and all base images are pinned by immutable `@sha256` digest.

## Reproducibly verify a release digest & compose hash

```sh
SANDBOX_TEMPLATE_PROD=ghcr.io/souk-co/souk-host@sha256:<sandbox-digest> \
  bash deploy/host/rebuild.sh <commit>
```

`rebuild.sh` clones this repository at `<commit>`, builds the host image **twice from scratch without cache**, fails if the two OCI manifest digests differ, and prints the reproduced image digest along with the SHA-256 of the rendered `dev`, `staging`, and `prod` measured compose files.

## Render the measured compose directly

```sh
python3 deploy/cvm/render.py prod \
  --image-digest sha256:<host-digest> \
  --sandbox-template ghcr.io/souk-co/souk-host@sha256:<sandbox-digest> \
  --output compose.prod.yml
shasum -a 256 compose.prod.yml
```

`render.py` fills [`cvm/compose.yml`](cvm/compose.yml) from `cvm/metadata.<env>.env` and checks that only variables listed in `cvm/secrets.txt` reach the CVM unmeasured as encrypted secret environment values. Compare the resulting SHA-256 directly against `compose_hash` returned by `souk attest https://app.souk.network` and authorized on Base (`0x1094cd9038c0c71247fc3f81e138415aeeef6294`).

## Enclave runtime layout

- **Confined enclave services**: `souk-host` runs as UID/GID `10001` with a read-only root filesystem, all Linux capabilities dropped, and `no-new-privileges`. `/var/lib/souk` holds the WAL SQLite event store (`host.sqlite3`). No Postgres, Redis, or rclone sidecars run in production.
- **Attested TEE inference**: `teep` and `model-router` run on enclave loopback (`127.0.0.1:8336` / `8337`), verifying remote GPU/CPU TEE quotes and E2EE channels before forwarding prompts.
- **Out-of-TCB gVisor sandboxes**: `deploy/cvm/pre-launch-runsc.sh` registers `runsc-hostnet` so untrusted agent loops (`managed-agent`, `claude-code`, `codex`, `gemini`) execute inside air-gapped or domain-pinned gVisor sandboxes (`host/sandbox-image/README.md`).
- **Seccomp confinement**: [`host/seccomp-probe.sh`](host/seccomp-probe.sh) verifies seccomp filtering inside a built image.
