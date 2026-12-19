"""Tests for the opt-in headless CLI harness (claude-code, codex, gemini)."""

from __future__ import annotations

import asyncio
import stat
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cli_harness import (
    CLI_HARNESSES,
    HARNESS_SPECS,
    auth_for_secret,
    build_cli_command,
    merge_harness_network,
    run_cli_harness,
    run_cli_in_gvisor,
)
from helpers import managed_host
from sandbox import declared_harnesses, model_disclosure, widened
from souk_sdk import Joined, Member

SOUKS = Path(__file__).resolve().parents[2] / "templates"


def _write_mock_cli(tmp_path: Path, body: str) -> str:
    script = tmp_path / "mock_cli.py"
    script.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


@pytest.mark.parametrize("harness", CLI_HARNESSES)
def test_build_cli_command_and_merge_network(harness: str, tmp_path: Path) -> None:
    mcp_cfg = tmp_path / "mcp.json"
    # Fail-closed default outside gVisor (sandboxed=False)
    cmd = build_cli_command(
        harness,
        prompt="Evaluate submission.",
        mcp_config_path=mcp_cfg,
        mcp_url="http://127.0.0.1:12345/mcp",
        allowed_mcp_tools=("record", "reply"),
        binary_override="/usr/local/bin/mock",
    )
    assert cmd[0] == "/usr/local/bin/mock"
    if harness == "claude-code":
        assert (
            "--bare" not in cmd
            and "--strict-mcp-config" in cmd
            and "--setting-sources" in cmd
            and "--mcp-config" in cmd
            and "--tools" in cmd
            and "Bash" not in " ".join(cmd)
            and "mcp__souk__record" in " ".join(cmd)
        )
    elif harness == "codex":
        assert (
            cmd[1] == "exec"
            and "--ephemeral" in cmd
            and "--skip-git-repo-check" in cmd
            and "--sandbox" in cmd
            and "read-only" in cmd
            and "--dangerously-bypass-approvals-and-sandbox" not in cmd
            and "SOUK_MCP_TOKEN" in " ".join(cmd)
        )
    else:
        assert "-p" in cmd and "--yolo" not in cmd

    # Full autonomous coding tools only when isolated inside gVisor (sandboxed=True)
    sandboxed_cmd = build_cli_command(
        harness,
        prompt="Evaluate submission.",
        mcp_config_path=mcp_cfg,
        mcp_url="http://127.0.0.1:12345/mcp",
        allowed_mcp_tools=("record", "reply"),
        sandboxed=True,
        stdin_prompt=True,
        binary_override="/usr/local/bin/mock",
    )
    if harness == "claude-code":
        assert (
            "--disallowedTools" in sandboxed_cmd
            and "WebSearch,WebFetch" in sandboxed_cmd
            and "Evaluate submission." not in sandboxed_cmd
            and "Bash,Read,Edit,Write,Glob,Grep" in " ".join(sandboxed_cmd)
        )
    elif harness == "codex":
        assert (
            "--dangerously-bypass-approvals-and-sandbox" in sandboxed_cmd
            and "--skip-git-repo-check" in sandboxed_cmd
            and sandboxed_cmd[-1] == "-"
        )
    else:
        assert "--yolo" in sandboxed_cmd

    net = merge_harness_network(
        harness, {"allow_out": ["colab.research.google.com"], "deny_out": ["0.0.0.0/0"]}
    )
    # Colab hosts MUST NEVER enter container iptables (routed exclusively via HostConnectProxy).
    assert "colab.research.google.com" not in net["allow_out"]
    for host in HARNESS_SPECS[harness].api_hosts:
        assert host in net["allow_out"]
    assert net["deny_out"] == ["0.0.0.0/0"]
    assert len(net["allow_out"]) == len(HARNESS_SPECS[harness].api_hosts)
    if harness == "claude-code":
        proxied_net = merge_harness_network(
            harness,
            {"allow_out": ["colab.research.google.com"], "deny_out": ["0.0.0.0/0"]},
            proxied_api=True,
        )
        assert proxied_net["allow_out"] == []


def test_auth_for_secret_supports_codex_device_auth_and_claude_oauth() -> None:
    env, files = auth_for_secret("claude-code", "sk-ant-oat01-demo")
    assert env == {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-demo"} and files == {}
    env, files = auth_for_secret("claude-code", "sk-ant-api03-demo")
    assert env == {"ANTHROPIC_API_KEY": "sk-ant-api03-demo"} and files == {}
    env, files = auth_for_secret("codex", "sk-proj-demo")
    assert env == {"OPENAI_API_KEY": "sk-proj-demo"} and files == {}
    auth_json = '{"auth_mode": "chatgpt", "tokens": {"access_token": "tok"}}'
    env, files = auth_for_secret("codex", auth_json)
    assert env == {} and files == {".codex/auth.json": auth_json.encode("utf-8")}
    with pytest.raises(ValueError, match="JSON object"):
        auth_for_secret("codex", "[1, 2, 3]")


def test_connector_tool_key_reads_file_with_at_prefix(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "souk_connector_cli",
        Path(__file__).resolve().parents[2] / "connector" / "souk.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    auth_file = tmp_path / "auth.json"
    auth_file.write_text('{"tokens": {"access_token": "abc"}}', encoding="utf-8")
    parsed = mod.env_keys([f"codex=@{auth_file}"], "--tool-key")
    assert parsed == {"codex": '{"tokens": {"access_token": "abc"}}'}
    with pytest.raises(ValueError, match="file not found"):
        mod.env_keys([f"codex=@{tmp_path / 'missing.json'}"], "--tool-key")


@pytest.mark.parametrize("harness", CLI_HARNESSES)
def test_cli_harness_mcp_bridge_enforces_before_tool_and_ephemeral_home(
    harness: str, tmp_path: Path
) -> None:
    home_marker = tmp_path / "recorded_home.txt"
    mock_bin = _write_mock_cli(
        tmp_path,
        f"""
        import json, os, urllib.error, urllib.request
        from pathlib import Path

        Path({str(home_marker)!r}).write_text(os.environ["HOME"], encoding="utf-8")
        assert Path("seed.txt").read_text(encoding="utf-8") == "sealed-data"

        url = os.environ["SOUK_MCP_URL"]
        token = os.environ["SOUK_MCP_TOKEN"]

        def rpc(payload, auth=f"Bearer {{token}}"):
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={{"Content-Type": "application/json", "Authorization": auth}},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 1. Wrong token rejected with 401
        try:
            rpc({{"jsonrpc": "2.0", "id": 0, "method": "tools/list"}}, auth="Bearer wrong")
            raise SystemExit("expected 401")
        except urllib.error.HTTPError as err:
            assert err.code == 401

        # 2. List tools
        listed = rpc({{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}})
        names = [t["name"] for t in listed["result"]["tools"]]
        assert names == ["record", "reply"]

        # 3. Allowed call passes through before_tool
        ok = rpc({{
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {{"name": "record", "arguments": {{"finding": "score", "value": 0.91}}}},
        }})
        assert ok["result"]["isError"] is False

        # 4. Denied call blocked by before_tool
        bad = rpc({{
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {{"name": "reply", "arguments": {{"to": "alice", "text": "leak"}}}},
        }})
        assert bad["result"]["isError"] is True
        print(json.dumps({{"result": "done-from-" + {harness!r}}}))
        """,
    )

    seen: list[tuple[str, dict[str, object]]] = []

    def execute(call_id: object, name: str, args: dict[str, object]) -> dict[str, Any]:
        seen.append((name, args))
        if name == "reply":
            return {"state": "denied", "reason": "egress blocked"}
        return {"state": "done", "result": {"call_id": call_id, "saved": True}}

    tools = [
        {
            "name": "record",
            "souk_name": "record",
            "description": "save finding",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "reply",
            "souk_name": "reply",
            "description": "send reply",
            "inputSchema": {"type": "object"},
        },
    ]
    out = run_cli_harness(
        harness,
        prompt="Run backtest.",
        context_text="member submitted strategy",
        tools=tools,
        execute=execute,
        workspace_files={"seed.txt": b"sealed-data"},
        binary_override=mock_bin,
    )
    assert out == f"done-from-{harness}"
    assert seen == [
        ("record", {"finding": "score", "value": 0.91}),
        ("reply", {"to": "alice", "text": "leak"}),
    ]
    # Ephemeral HOME must be wiped after the run exits.
    ephemeral_home = Path(home_marker.read_text(encoding="utf-8"))
    assert not ephemeral_home.exists()


def test_declared_harnesses_and_engine_validation(tmp_path: Path) -> None:
    good_source = textwrap.dedent(
        """
        from souk import Machine, Message, allow

        ROLES = ("member",)
        app = Machine(states=("open",), initial="open", revise=lambda c, s: allow())

        @app.on_message()
        def on_msg(e, s):
            return [app.run("prompts/eval.md", tools=("record",), harness="claude-code")]

        on_event, before_tool = app.bind()
        """
    )
    assert declared_harnesses(good_source) == {"claude-code": ("prompts/eval.md",)}
    disclosures = model_disclosure(good_source)
    assert any(
        "claude-code" in line and "api.anthropic.com" in line for line in disclosures
    )

    old_rev = {
        "program_sha": "old",
        "bundle": {
            "souk.py": "ROLES = ('member',)\ndef on_event(e, s): return []\ndef before_tool(c, s): return None\n"
        },
        "created_by": "p1",
    }
    new_rev = {
        "program_sha": "new",
        "bundle": {"souk.py": good_source},
        "created_by": "p1",
    }
    changes = widened(old_rev, new_rev)  # type: ignore[arg-type]
    assert any("api.anthropic.com" in line for line in changes)

    bad_source = good_source.replace('harness="claude-code"', 'harness="unknown-cli"')
    with pytest.raises(ValueError, match="claude-code, codex, gemini"):
        declared_harnesses(bad_source)

    # Engine accepts literal harness and rejects undeclared dynamic harness or E2EE conflict.
    source = textwrap.dedent(
        """
        from souk import Message, allow, deny, open_thread, run

        ROLES = ("member",)

        def on_event(e, s):
            if isinstance(e, Message) and e.text == "ok":
                return [
                    open_thread(e, (e.sender,)),
                    run("prompts/eval.md", tools=("record",), harness="codex", thread="new"),
                ]
            if isinstance(e, Message) and e.text == "e2ee":
                return [
                    open_thread(e, (e.sender,)),
                    run(
                        "prompts/eval.md",
                        tools=("record",),
                        harness="codex",
                        require_attested_e2ee=True,
                        thread="new",
                    ),
                ]
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {
                "bundle": {
                    "souk.py": source,
                    "prompts/eval.md": "Evaluate privately.",
                    "guide.md": "Guide.",
                }
            },
        )
        engine = host.engines[created["souk_id"]]
        engine.receive(Joined(Member("alice", ("member",)), souk=engine.souk))
        host.call("alice", "souk_send", {"souk_id": engine.souk, "text": "ok"})
        runs = list(engine.rows("runs").values())
        assert len(runs) == 1
        assert runs[0]["harness"] == "codex"
        assert runs[0]["state"] == "queued"

        # E2EE + CLI harness must be rejected (no second run queued).
        host.call("alice", "souk_send", {"souk_id": engine.souk, "text": "e2ee"})
        assert len(engine.rows("runs")) == 1


@dataclass
class _FakeExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class _FakeGVisorProvider:
    """In-process stand-in for GVisorSandboxProvider executing SANDBOX_MCP_RELAY over real stdio."""

    def __init__(self, root: Path) -> None:
        self.image = "ghcr.io/souk-co/souk-host@sha256:test"
        self.root = root
        self.opened_spec: Any = None
        self.terminated = False

    def _map(self, remote_path: str) -> Path:
        return self.root / remote_path.lstrip("/")

    async def open(self, spec: Any) -> str:
        self.opened_spec = spec
        (self.root / "workspace").mkdir(parents=True, exist_ok=True)
        (self.root / "home/user").mkdir(parents=True, exist_ok=True)
        (self.root / "tmp").mkdir(parents=True, exist_ok=True)
        return "fake-handle"

    async def upload(self, handle: str, data: Any, remote_path: str) -> None:
        if not remote_path.startswith(("/workspace/", "/tmp/")):
            raise ValueError(
                f"sandbox path must be normalized below /workspace or /tmp: {remote_path}"
            )
        dest = self._map(remote_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data.read())

    async def start_pipe(
        self, handle: str, *command: str
    ) -> asyncio.subprocess.Process:
        mapped = [
            sys.executable
            if c == "/usr/local/bin/python3"
            else str(self._map(c))
            if c.startswith("/tmp/")
            else c
            for c in command
        ]
        return await asyncio.create_subprocess_exec(
            *mapped,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

    async def exec(self, handle: str, req: Any) -> _FakeExecResult:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.root / "tmp/_souk_home"),
        }
        cmd = req.command.replace("/tmp/", f"{self.root}/tmp/")
        proc = await asyncio.create_subprocess_shell(
            cmd,
            cwd=str(self.root / "workspace"),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await proc.communicate()
        return _FakeExecResult(
            exit_code=proc.returncode or 0,
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
        )

    async def terminate(self, handle: str) -> None:
        self.terminated = True


def test_run_cli_in_gvisor_relays_mcp_over_stdio_and_enforces_before_tool(
    tmp_path: Path,
) -> None:
    mock_bin = _write_mock_cli(
        tmp_path,
        """
        import json, os, sys, urllib.error, urllib.request
        from pathlib import Path

        prompt_text = sys.stdin.read()
        assert "Run backtest." in prompt_text and "member submitted strategy" in prompt_text
        assert Path("seed.txt").read_text(encoding="utf-8") == "sealed-alpha"
        auth = json.loads((Path(os.environ["HOME"]) / ".codex/auth.json").read_text(encoding="utf-8"))
        assert auth["tokens"]["access_token"] == "device-tok"

        url = os.environ["SOUK_MCP_URL"]
        token = os.environ["SOUK_MCP_TOKEN"]

        # GET /mcp must return 405 per Streamable HTTP MCP spec.
        try:
            urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=5)
            raise SystemExit("expected 405 on GET")
        except urllib.error.HTTPError as err:
            assert err.code == 405

        # JSON-RPC notifications (no id) must return 202 Accepted.
        notif_req = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(notif_req, timeout=5) as nresp:
            assert nresp.status == 202

        def rpc(payload, auth_hdr=f"Bearer {token}"):
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": auth_hdr},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            rpc({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}, auth_hdr="Bearer bad")
            raise SystemExit("expected 401")
        except urllib.error.HTTPError as err:
            assert err.code == 401

        ok = rpc({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "record", "arguments": {"score": 0.99}},
        })
        assert ok["result"]["isError"] is False

        denied = rpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "reply", "arguments": {"text": "secret"}},
        })
        assert denied["result"]["isError"] is True
        print(json.dumps({"result": "gvisor-codex-ok"}))
        """,
    )
    provider = _FakeGVisorProvider(tmp_path / "sandbox")
    seen: list[tuple[str, dict[str, object]]] = []

    def execute(call_id: object, name: str, args: dict[str, object]) -> dict[str, Any]:
        seen.append((name, args))
        if name == "reply":
            return {"state": "denied", "reason": "egress blocked"}
        return {"state": "done", "result": {"call_id": call_id}}

    tools = [
        {
            "name": "record",
            "souk_name": "record",
            "description": "save finding",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "reply",
            "souk_name": "reply",
            "description": "send reply",
            "inputSchema": {"type": "object"},
        },
    ]
    env, home_files = auth_for_secret(
        "codex", '{"auth_mode": "chatgpt", "tokens": {"access_token": "device-tok"}}'
    )
    out = asyncio.run(
        run_cli_in_gvisor(
            provider,
            harness="codex",
            run_id="r-1",
            prompt="Run backtest.",
            context_text="member submitted strategy",
            tools=tools,
            execute=execute,
            network={
                "allow_out": ["colab.research.google.com"],
                "deny_out": ["0.0.0.0/0"],
            },
            workspace_files={"seed.txt": b"sealed-alpha"},
            extra_env=env,
            home_files=home_files,
            binary_override=mock_bin,
        )
    )
    assert out == "gvisor-codex-ok"
    assert provider.terminated is True
    assert set(provider.opened_spec.network_policy.allow_out) == {
        "api.openai.com",
        "chatgpt.com",
        "auth.openai.com",
    }
    assert provider.opened_spec.network_policy.deny_out == ("0.0.0.0/0",)
    assert seen == [("record", {"score": 0.99}), ("reply", {"text": "secret"})]

    # Path traversal in workspace_files must be rejected before uploading.
    with pytest.raises(ValueError, match="invalid relative sandbox path"):
        asyncio.run(
            run_cli_in_gvisor(
                provider,
                harness="codex",
                run_id="r-2",
                prompt="p",
                context_text="",
                tools=tools,
                execute=execute,
                workspace_files={"../escape.txt": b"x"},
                binary_override=mock_bin,
            )
        )


def test_colab_auth_and_connect_target_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import socket

    from egress_proxy import (
        COLAB_CONTROL_HOSTS,
        COLAB_RUNTIME_SUFFIXES,
        colab_auth_for_secret,
        colab_network_requested,
        is_allowed_connect_target,
        resolve_global_ip,
    )

    assert colab_network_requested(
        {"allow_out": ["colab.research.google.com"], "deny_out": ["0.0.0.0/0"]}
    )
    assert not colab_network_requested(
        {"allow_out": ["example.com"], "deny_out": ["0.0.0.0/0"]}
    )

    # Raw macOS Keychain google-colab-cli OAuth JSON auto-gets "type": "authorized_user".
    keychain_json = json.dumps(
        {
            "client_id": "cid",
            "client_secret": "csec",
            "refresh_token": "rtok",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )
    env, files = colab_auth_for_secret(keychain_json)
    assert env == {
        "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/_souk_home/.config/colab-cli/adc.json"
    }
    adc = json.loads(files[".config/colab-cli/adc.json"].decode("utf-8"))
    # Refresh token and client_secret MUST be stripped before entering gVisor.
    assert adc["type"] == "authorized_user" and adc["refresh_token"] == ""
    assert adc["client_secret"] == ""
    assert ".config/colab-cli/token.json" in files

    with pytest.raises(ValueError, match="refresh_token"):
        colab_auth_for_secret('{"foo": "bar"}')
    with pytest.raises(ValueError, match="valid JSON"):
        colab_auth_for_secret("not-json")

    assert is_allowed_connect_target(
        "colab.pa.googleapis.com", 443, COLAB_CONTROL_HOSTS, COLAB_RUNTIME_SUFFIXES
    )
    assert is_allowed_connect_target(
        "8080-gpu-t4-s-usw4a1-abc.us-west4.prod.r.colab.dev",
        443,
        COLAB_CONTROL_HOSTS,
        COLAB_RUNTIME_SUFFIXES,
    )
    for bad_host, bad_port in (
        ("evil.com", 443),
        ("prod.r.colab.dev", 443),
        ("evilprod.r.colab.dev", 443),
        ("colab.research.google.com", 80),
        ("127.0.0.1", 443),
        ("169.254.169.254", 443),
        ("::1", 443),
    ):
        assert not is_allowed_connect_target(
            bad_host, bad_port, COLAB_CONTROL_HOSTS, COLAB_RUNTIME_SUFFIXES
        )

    # Anti-DNS-rebinding: resolving a hostname to loopback or link-local must be refused.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
        ],
    )
    with pytest.raises(PermissionError, match="non-global"):
        resolve_global_ip("rebind.prod.r.colab.dev", 443)


def test_host_connect_proxy_tunnels_allowed_colab_and_blocks_others(
    tmp_path: Path,
) -> None:
    from urllib.parse import urlparse

    from egress_proxy import (
        COLAB_CONTROL_HOSTS,
        COLAB_RUNTIME_SUFFIXES,
        HostConnectProxy,
    )

    async def scenario() -> None:
        # Local upstream echo server standing in for a Colab runtime proxy.
        async def echo(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                data = await reader.read(1024)
                writer.write(b"ECHO:" + data)
                await writer.drain()
            finally:
                writer.close()

        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]
        dialed: list[tuple[str, int]] = []

        async def fake_dial(
            host: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            dialed.append((host, port))
            return await asyncio.open_connection("127.0.0.1", up_port)

        provider = _FakeGVisorProvider(tmp_path / "proxy-sandbox")
        handle = await provider.open(None)
        proxy, proxy_url = await HostConnectProxy.start(
            provider,
            handle,
            exact_hosts=COLAB_CONTROL_HOSTS,
            suffix_hosts=COLAB_RUNTIME_SUFFIXES,
            dial=fake_dial,
        )
        try:
            parsed = urlparse(proxy_url)
            assert parsed.hostname == "127.0.0.1" and parsed.port

            # 1. Allowed dynamic Colab GPU runtime host gets 200 and full-duplex TLS-SNI-pinned tunnel.
            from test_security_audit_hardening import _fake_tls_client_hello

            hello = _fake_tls_client_hello(
                "8080-gpu-t4-s-demo.us-west4.prod.r.colab.dev"
            )
            r1, w1 = await asyncio.open_connection("127.0.0.1", parsed.port)
            w1.write(
                b"CONNECT 8080-gpu-t4-s-demo.us-west4.prod.r.colab.dev:443 HTTP/1.1\r\n"
                b"Host: 8080-gpu-t4-s-demo.us-west4.prod.r.colab.dev:443\r\n\r\n"
            )
            await w1.drain()
            resp1 = await asyncio.wait_for(r1.readuntil(b"\r\n\r\n"), timeout=5.0)
            assert resp1.startswith(b"HTTP/1.1 200")
            w1.write(hello)
            await w1.drain()
            payload = await asyncio.wait_for(r1.read(512), timeout=5.0)
            assert payload == b"ECHO:" + hello
            w1.close()

            # 2. Disallowed domain gets 403 Forbidden and never calls upstream dialer.
            r2, w2 = await asyncio.open_connection("127.0.0.1", parsed.port)
            w2.write(
                b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n"
            )
            await w2.drain()
            resp2 = await asyncio.wait_for(r2.readuntil(b"\r\n\r\n"), timeout=5.0)
            assert resp2.startswith(b"HTTP/1.1 403")
            w2.close()

            # 3. Metadata IP gets 403 Forbidden.
            r3, w3 = await asyncio.open_connection("127.0.0.1", parsed.port)
            w3.write(
                b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n"
            )
            await w3.drain()
            resp3 = await asyncio.wait_for(r3.readuntil(b"\r\n\r\n"), timeout=5.0)
            assert resp3.startswith(b"HTTP/1.1 403")
            w3.close()

            assert dialed == [("8080-gpu-t4-s-demo.us-west4.prod.r.colab.dev", 443)]
        finally:
            await proxy.stop()
            upstream.close()

    asyncio.run(scenario())


def test_extract_output_text_raises_on_is_error_even_with_exit_zero() -> None:
    from cli_harness import _extract_output_text

    assert _extract_output_text('{"is_error": false, "result": "ok"}') == "ok"
    with pytest.raises(RuntimeError, match="Not logged in"):
        _extract_output_text('{"is_error": true, "result": "Not logged in"}')


def test_claude_code_defaults_to_opus_medium_and_supports_overrides(
    tmp_path: Path,
) -> None:
    from cli_harness import (
        DEFAULT_CLAUDE_EFFORT,
        DEFAULT_CLAUDE_MODEL,
        build_cli_command,
    )
    from sandbox import declared_models
    from souk_sdk import Joined, Member

    assert DEFAULT_CLAUDE_MODEL == "opus"
    assert DEFAULT_CLAUDE_EFFORT == "medium"

    default_cmd = build_cli_command(
        "claude-code",
        prompt="hi",
        mcp_config_path=Path("/tmp/mcp.json"),
        mcp_url="http://127.0.0.1:9999/mcp",
        allowed_mcp_tools=["record"],
        sandboxed=True,
    )
    assert default_cmd[default_cmd.index("--model") + 1] == "opus"
    assert default_cmd[default_cmd.index("--effort") + 1] == "medium"

    custom_cmd = build_cli_command(
        "claude-code",
        prompt="hi",
        mcp_config_path=Path("/tmp/mcp.json"),
        mcp_url="http://127.0.0.1:9999/mcp",
        allowed_mcp_tools=["record"],
        sandboxed=True,
        model="anthropic:claude-sonnet-5-5",
        effort="high",
    )
    assert custom_cmd[custom_cmd.index("--model") + 1] == "claude-sonnet-5-5"
    assert custom_cmd[custom_cmd.index("--effort") + 1] == "high"

    codex_cmd = build_cli_command(
        "codex",
        prompt="hi",
        mcp_config_path=Path("/tmp/mcp.json"),
        mcp_url="http://127.0.0.1:9999/mcp",
        allowed_mcp_tools=["record"],
        sandboxed=True,
        model="openai:o3",
        effort="high",
    )
    assert codex_cmd[codex_cmd.index("-m") + 1] == "o3"
    assert 'model_reasoning_effort="high"' in codex_cmd

    with pytest.raises(ValueError, match="invalid CLI model name"):
        build_cli_command(
            "claude-code",
            prompt="hi",
            mcp_config_path=Path("/tmp/mcp.json"),
            mcp_url="http://127.0.0.1:9999/mcp",
            allowed_mcp_tools=[],
            model="--evil-flag",
        )
    with pytest.raises(ValueError, match="invalid CLI effort"):
        build_cli_command(
            "claude-code",
            prompt="hi",
            mcp_config_path=Path("/tmp/mcp.json"),
            mcp_url="http://127.0.0.1:9999/mcp",
            allowed_mcp_tools=[],
            effort="turbo",
        )

    # Dynamic whitelisted model/effort on a CLI harness run skips declared_models()
    # (no false model_keys demand) and lands on the queued RunRow.
    dynamic_source = textwrap.dedent(
        """
        from souk import Message, allow, creator_only, open_thread, run

        ROLES = ("member",)
        ALLOWED_MODELS = ("opus", "sonnet")
        ALLOWED_EFFORTS = ("low", "medium", "high")

        def on_event(e, s):
            if isinstance(e, Message):
                parts = e.text.split(":")
                chosen_model = parts[0] if parts[0] in ALLOWED_MODELS else "opus"
                chosen_effort = parts[1] if len(parts) > 1 and parts[1] in ALLOWED_EFFORTS else "medium"
                return [
                    open_thread(e, (e.sender,)),
                    run(
                        "prompts/eval.md",
                        tools=(),
                        harness="claude-code",
                        model=chosen_model,
                        effort=chosen_effort,
                        thread="new",
                    ),
                ]
            return []

        def before_tool(c, s):
            return creator_only(c) if c.tool == "revise" else allow()
        """
    )
    assert declared_models(dynamic_source) == {}
    assert declared_harnesses(dynamic_source) == {"claude-code": ("prompts/eval.md",)}
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {
                "bundle": {
                    "souk.py": dynamic_source,
                    "prompts/eval.md": "Evaluate privately.",
                    "guide.md": "Guide.",
                }
            },
        )
        engine = host.engines[created["souk_id"]]
        engine.receive(Joined(Member("alice", ("member",)), souk=engine.souk))
        host.call("alice", "souk_send", {"souk_id": engine.souk, "text": "sonnet:high"})
        queued = list(engine.rows("runs").values())
        assert len(queued) == 1
        assert queued[0]["harness"] == "claude-code"
        assert queued[0]["model"] == "sonnet"
        assert queued[0]["effort"] == "high"
