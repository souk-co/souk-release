# Out-of-TCB gVisor sandbox image

Standalone container image for Souk's isolated Docker/`runsc` (gVisor) agent and tool workspaces.
It builds directly from this repository with zero external or private build contexts:

```sh
docker build -t souk-sandbox:local deploy/host/sandbox-image
```

In CVM releases, `bash deploy/cvm/build.sh --push sandbox` builds it reproducibly for `linux/amd64`
and pins the resulting `ghcr.io/souk-co/souk-host@sha256:<digest>` in `SOUK_SANDBOX_IMAGE`.

## Contents & security boundary

- All executable directories remain root-owned; unprivileged `user` owns only `/home/user` and `/workspace`.
- No `sudo`, no Docker socket, and no enclave secrets or operator credentials ever enter the container.
- Packages standalone digest-pinned agent harnesses (`managed-agent` in `/opt/deepagents`, plus opt-in `claude` and `codex` CLIs) so untrusted model loops execute completely outside the enclave host TCB.
- Model traffic and Souk MCP tool calls travel over host-supervised stdio pipes (`start_pipe`) where the enclave host injects credentials in memory, enforces `Machine` / `Egress` (`before_tool`) guards, and blocks server-side exfiltration headers.

## Network confinement

Every sandbox gets an isolated IPv4 bridge, no published ports or host volumes, no IPv6, dropped capabilities, `no-new-privileges`, and CPU/memory/PID limits:

- Air-gapped rooms (`deny_out: ["0.0.0.0/0"]`, the `Machine` default) block all outbound network access.
- Host-local, link-local (`169.254.0.0/16`), and private RFC1918 destinations are always blocked before public allow/deny rules.
- Exact allowlisted domains resolve once at sandbox open and are pinned in IP firewall rules and `/etc/hosts`; wildcards are refused. DNS uses `1.1.1.1` when public DNS is permitted.
- On `dstack` CVMs, `SOUK_SANDBOX_RUNTIME=runsc-hostnet` pairs Docker's per-container network namespace and bridge firewall with gVisor's user-space kernel (`deploy/cvm/pre-launch-runsc.sh`).

## Opt-in gVisor integration tests

```sh
SOUK_GVISOR_TEST=1 SOUK_SANDBOX_IMAGE=souk-sandbox:local \
  python -m pytest -q -ra host/tests/test_gvisor_sandbox.py
```
