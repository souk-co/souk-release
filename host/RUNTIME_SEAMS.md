# Out-of-TCB runtime & sandbox architecture

Souk separates the **trusted enclave host** (`host/`) from **untrusted agent harnesses** executing inside isolated gVisor (`runsc`) sandboxes. No closed-source agent runtime, Postgres, Redis, or rclone sidecar runs in the enclave TCB.

## Execution model (`SlimAgentRuntime` & `cli_harness`)

1. **Deterministic enclave host (`host/engine.py`, `host/slim_runtime.py`)**:
   - Owns the append-only SQLite event log (`host.sqlite3`), per-Souk scoped views (`Store.scoped(souk)`), HPKE request unsealing, volatile TDX RAM room keys (`EPHEMERAL = True`), programmable governance timelocks, and deterministic `Machine` / `Egress` (`before_tool`) guards.
   - Selects the exact thread/resident messages and workspace attachments visible to a run, materializes sanitized workspace files (neutralizing untrusted `CLAUDE.md`, `AGENTS.md`, `.claude/*`, `.codex/*`, `.mcp.json`), and opens an isolated gVisor container (`host/gvisor_sandbox.py`).

2. **Out-of-TCB gVisor agent loop (`deploy/host/sandbox-image/`)**:
   - Default model runs invoke `/usr/local/bin/managed-agent` (`managed_agent_cli.py`) inside gVisor; opt-in CLI runs invoke `claude-code`, `codex`, or `gemini` (`host/cli_harness.py`).
   - Inside gVisor, the harness speaks to two host-bridged stdio channels (`start_pipe`) with zero direct container network egress required:
     - **MCP tool pipe**: every tool call crosses back into the enclave host, where `before_tool` validates its schema, enforces finite-domain `Egress` bounds and approvals, and journals the result.
     - **Host inference proxy (`host/openai_proxy.py`, `host/anthropic_proxy.py`)**: forwards model requests from the air-gapped sandbox to the enclave's attested `model-router` / `teep` stack (or the room's configured provider), injecting API keys or multi-seat OAuth pools strictly on the host side with automatic `429`/`401` seat failover and server-side exfiltration header blocking.

3. **Attested web tools (`host/slim_web.py`, `host/browser_fetch.py`, `host/searxng_search.py`)**:
   - Rooms that explicitly grant `web_search` or `web_fetch` reach only the CVM-local `searxng` service (`127.0.0.1`) or an external browser CVM whose TDX quote and mTLS certificate are verified before each tab lease.
   - Tier 1 and air-gapped rooms receive neither web tools nor outbound network routes (`1.1.1.1` DNS is used only when a room's attested `network` policy permits public egress).

4. **Sealed persistence & backups (`host/pg_backup.py`, `host/uploads.py`)**:
   - Uploaded blobs and 5-minute `host.sqlite3` snapshots are encrypted inside the CVM under keys derived from `dstack` KMS before reaching S3-compatible object storage (`us-east-2` / `SEALED_STORE_ENDPOINT`).
   - Rooms declaring `EPHEMERAL = True` seal all events, projections, and blobs under a volatile 32-byte ChaCha20-Poly1305 key generated in TDX RAM (`os.urandom(32)`), never persisted to disk or KMS and permanently shredded on `souk delete` or CVM reboot.
