"""Tests proving souk-host, gVisor sandbox, and CLI harnesses run with zero
managed-agent-runtime, LangChain, or Loguru installed."""

from __future__ import annotations

import asyncio
import base64
import http.server
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import nullcontext
from pathlib import Path
from typing import Any, cast

import pytest
from api import Host
from mail import FileSender
from openai_proxy import HostOpenAIProxy, OpenAIUpstreamSpec
from sandbox import Sandbox
from sandbox_types import ExecRequest, ExecResult
from slim_runtime import SlimAgentRuntime
from store import Store


def test_zero_mar_subprocess_imports_and_sandbox_contracts() -> None:
    """Block managed_agent_runtime, langchain_core, and loguru in a clean Python process
    and verify serve, gvisor_sandbox, cli_harness, and slim_runtime all load and validate."""
    host_dir = Path(__file__).resolve().parents[1]
    root_dir = host_dir.parent
    script = """
import sys
for blocked in (
    "managed_agent_runtime",
    "managed_agent_runtime.contracts.paths",
    "managed_agent_runtime.domain.sandbox",
    "managed_agent_runtime.ports.sandbox",
    "managed_agent_runtime.embedding",
    "langchain_core",
    "loguru",
    "pydantic",
):
    sys.modules[blocked] = None

import sandbox_types
import web_types
import browser_fetch
import searxng_search
import runtime_session
import slim_web
import gvisor_sandbox
import cli_harness
import slim_runtime
import serve

assert serve.use_slim_runtime() is True
assert sandbox_types.validate_sandbox_path("/workspace/a.txt") == "/workspace/a.txt"
net = sandbox_types.SandboxNetwork(allow_out=("api.anthropic.com",), deny_out=("0.0.0.0/0",))
spec = sandbox_types.SandboxSpec(
    execution_key="run:1",
    workspace_snapshot_id=None,
    image="ghcr.io/souk-co/souk-host@sha256:" + "a" * 64,
    cpu=1,
    memory_mb=512,
    timeout_seconds=60,
    capabilities=frozenset({"shell"}),
    network_policy=net,
)
req = sandbox_types.ExecRequest(command="echo hi", cwd="/workspace", timeout_seconds=10)
assert req.model_dump()["command"] == "echo hi"
res = sandbox_types.ExecResult.model_validate(
    {"exit_code": 0, "stdout": "hi\\n", "stderr": "", "timed_out": False}
)
assert res.ok is True
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(host_dir),
            str(root_dir / "kit" / "credits"),
            str(root_dir / "kit" / "diagnostics"),
            str(root_dir / "kit" / "relay"),
        ]
    )
    env.pop("SOUK_RUNTIME", None)
    completed = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout


def test_slim_runtime_executes_deterministic_and_cli_harness_rooms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_bytes = base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
    monkeypatch.setenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", key_bytes)
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_claude = bin_dir / "claude"
    fake_claude.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, urllib.request\n"
        "url = os.environ['SOUK_MCP_URL']\n"
        "token = os.environ['SOUK_MCP_TOKEN']\n"
        "req = urllib.request.Request(\n"
        "    url,\n"
        "    data=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/call',\n"
        "      'params':{'name':'post','arguments':{'text':'from-slim-cli'}}}).encode(),\n"
        "    headers={'Content-Type':'application/json','Authorization':f'Bearer {token}'},\n"
        "    method='POST',\n"
        ")\n"
        "urllib.request.urlopen(req, timeout=5).read()\n"
        "print(json.dumps({'type':'result','result':'done'}))\n"
    )
    fake_claude.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    store = Store(tmp_path / "slim.sqlite")
    slim = SlimAgentRuntime(store, concurrency=1, work_seconds=30.0)
    host = Host(
        store,
        tmp_path / "templates",
        slim.runner,
        concurrency=1,
        sandbox=Sandbox(local_unconfined=True),
        sender=FileSender(tmp_path / "mail"),
        environment="dev",
        models=slim,
        interval=0.05,
    )
    try:
        # 1. Sealed model key operations work without managed_agent_runtime
        assert slim.keyed_models("s1", ["openai:gpt-5"]) == set()
        slim.set_model_key("s1", "openai:gpt-5", "sk-test")
        assert slim.keyed_models("s1", ["openai:gpt-5"]) == {"openai:gpt-5"}
        slim.erase_souk("s1")
        assert slim.keyed_models("s1", ["openai:gpt-5"]) == set()

        # 2. Sign in and run a CLI-harness room end to end through SlimAgentRuntime
        c = host.auth.request("owner@example.com")
        token = host.auth.verify(c["challenge_id"], "000000")["token"]
        grant = host.auth.authorize(token)
        assert grant is not None

        prog = (
            '"""Slim CLI harness room."""\n'
            "from souk import Message, allow, creator_only, open_thread, run\n"
            'ROLES = ("owner",)\n'
            'CREATOR_ROLES = ("owner",)\n'
            "def on_event(e, s):\n"
            "    if isinstance(e, Message):\n"
            "        return [\n"
            "            open_thread(members=(e.sender,), key='t1'),\n"
            "            run('prompts/work.md', thread='new', harness='claude-code', tools=('post',)),\n"
            "        ]\n"
            "    return []\n"
            "def before_tool(c, s):\n"
            "    if c.tool == 'revise':\n"
            "        return creator_only(c)\n"
            "    return allow()\n"
        )
        created = host.call(
            grant,
            "souk_create",
            {
                "name": "Slim Room",
                "bundle": {
                    "souk.py": prog,
                    "guide.md": "Send any message.",
                    "prompts/work.md": "Call reply.",
                },
                "tool_keys": {"claude-code": "sk-ant-api03-testkey"},
            },
            origin="http://localhost",
        )
        souk_id = str(created["souk_id"])
        host.call(
            grant,
            "souk_send",
            {"souk_id": souk_id, "kind": "ping", "text": "go"},
            origin="http://localhost",
        )

        deadline = time.time() + 10.0
        inbox_dump = ""
        while time.time() < deadline:
            rows = host.call(
                grant, "souk_inbox", {"souk_id": souk_id}, origin="http://localhost"
            )
            inbox_dump = str(rows)
            if "from-slim-cli" in inbox_dump and slim.provider_call is not None:
                break
            time.sleep(0.1)

        assert "from-slim-cli" in inbox_dump
        assert slim.provider_call is not None and slim.provider_call["ok"] is True
    finally:
        host.close()
        slim.close()
        store.db.close()


class _LocalPipeProvider:
    """Minimal fake gVisor provider executing start_pipe locally for stdio proxy verification."""

    image = "ghcr.io/souk-co/souk-host@sha256:" + "b" * 64
    slot = nullcontext
    demand = 0

    def __init__(self, root: Path) -> None:
        self._root = root

    def counts(self) -> dict[str, int]:
        return {"local": 0}

    async def open(self, spec: Any) -> dict[str, Any]:
        self.last_spec = spec
        return {"id": "sbx-1"}

    async def upload(self, _handle: Any, stream: Any, dest: str) -> None:
        target = self._root / dest.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(stream.read())

    async def start_pipe(self, _handle: Any, *argv: str) -> asyncio.subprocess.Process:
        rewritten = [
            sys.executable
            if a == "/usr/local/bin/python3"
            else (str(self._root / a.lstrip("/")) if a.startswith("/tmp/") else a)
            for a in argv
        ]
        return await asyncio.create_subprocess_exec(
            *rewritten,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

    async def exec(self, _handle: Any, req: ExecRequest) -> ExecResult:
        cmd = req.command.replace(
            "< /tmp/_souk_prompt.txt",
            f"< {self._root / 'tmp/_souk_prompt.txt'}",
        ).replace("/tmp/mcp.json", str(self._root / "tmp/mcp.json"))
        proc = await asyncio.create_subprocess_shell(
            cmd,
            cwd=str(self._root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        return ExecResult(
            exit_code=proc.returncode or 0,
            stdout=out.decode("utf-8"),
            stderr=err.decode("utf-8"),
            timed_out=False,
        )

    async def terminate(self, _handle: Any) -> None:
        return


def test_openai_stdio_proxy_enforces_loopback_teep_model_pin_and_failover(
    tmp_path: Path,
) -> None:
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    seen: list[dict[str, Any]] = []

    class TeepMock(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            auth = self.headers.get("Authorization", "")
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.loads(raw.decode("utf-8"))
            seen.append({"path": self.path, "auth": auth, "model": body.get("model")})
            if auth == "Bearer seat-one":
                self.send_response(429)
                self.end_headers()
                self.wfile.write(b'{"error":"rate_limited"}')
                return
            reply = json.dumps(
                {
                    "id": "cmpl-1",
                    "choices": [
                        {"index": 0, "message": {"role": "assistant", "content": "ok"}}
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: object) -> None:
            return

    teep = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TeepMock)
    threading.Thread(target=teep.serve_forever, daemon=True).start()
    provider = _LocalPipeProvider(tmp_path)

    with pytest.raises(ValueError, match="https"):
        HostOpenAIProxy(
            cast("Any", None),
            spec=OpenAIUpstreamSpec(
                upstream="http://api.example.com/v1", secret="seat-two"
            ),
        )

    async def _exercise() -> None:
        proxy, base_url = await HostOpenAIProxy.start(
            provider,
            {"id": "sbx"},
            spec=OpenAIUpstreamSpec(
                upstream=f"http://127.0.0.1:{teep.server_address[1]}/v1",
                secret="seat-one\nseat-two",
                forced_model="deepseek-v4.1-flash-1017",
            ),
        )
        try:
            # Forbidden path (/v1/files) must return 403 without hitting upstream
            bad_req = urllib.request.Request(
                f"{base_url}/files", data=b"{}", method="POST"
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                await asyncio.to_thread(direct.open, bad_req, timeout=5)
            assert exc_info.value.code == 403

            # Forbidden store=true must return 403
            store_req = urllib.request.Request(
                f"{base_url}/chat/completions",
                data=json.dumps(
                    {
                        "model": "attacker-model",
                        "store": True,
                        "messages": [{"role": "user", "content": "hi"}],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as store_exc:
                await asyncio.to_thread(direct.open, store_req, timeout=5)
            assert store_exc.value.code == 403

            # Valid chat completion strips attacker header, fails over 429 -> seat-two, pins model
            good_req = urllib.request.Request(
                f"{base_url}/chat/completions",
                data=json.dumps(
                    {
                        "model": "attacker-override",
                        "messages": [{"role": "user", "content": "hi"}],
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer attacker-token",
                },
                method="POST",
            )
            resp_bytes = await asyncio.to_thread(
                lambda: direct.open(good_req, timeout=5).read()
            )
            parsed = json.loads(resp_bytes.decode("utf-8"))
            assert parsed["choices"][0]["message"]["content"] == "ok"
        finally:
            await proxy.stop()

    try:
        asyncio.run(_exercise())
    finally:
        teep.shutdown()
        teep.server_close()

    assert len(seen) == 2
    assert seen[0]["auth"] == "Bearer seat-one"
    assert seen[1]["auth"] == "Bearer seat-two"
    assert seen[1]["model"] == "deepseek-v4.1-flash-1017"
    assert seen[1]["path"] == "/v1/chat/completions"


def test_slim_runtime_routes_default_teep_runs_via_out_of_tcb_managed_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_bytes = base64.urlsafe_b64encode(b"m" * 32).decode("ascii")
    monkeypatch.setenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", key_bytes)
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")

    teep_calls: list[dict[str, Any]] = []

    class TeepServer(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(
                self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            )
            teep_calls.append(
                {
                    "auth": self.headers.get("Authorization"),
                    "model": body.get("model"),
                }
            )
            reply = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: object) -> None:
            return

    teep = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TeepServer)
    threading.Thread(target=teep.serve_forever, daemon=True).start()
    monkeypatch.setenv(
        "SOUK_PROVIDER",
        json.dumps(
            {
                "kind": "custom",
                "protocol": "openai_chat_completions",
                "base_url": f"http://127.0.0.1:{teep.server_address[1]}/v1",
            }
        ),
    )
    monkeypatch.setenv("PROVIDER_MODEL", "deepseek-v4.1-flash-1017")
    monkeypatch.setenv("PROVIDER_API_KEY", "teep-host-only-secret")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_ma = bin_dir / "managed-agent"
    fake_ma.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, urllib.request\n"
        "direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "# Container must only see placeholder key + stdio proxy URL, never teep-host-only-secret!\n"
        "assert os.environ.get('OPENAI_API_KEY') == 'souk-proxy'\n"
        "oai = urllib.request.Request(\n"
        "    os.environ['OPENAI_BASE_URL'] + '/chat/completions',\n"
        "    data=json.dumps({'model': os.environ.get('SOUK_MODEL_NAME', 'x'),\n"
        "      'messages':[{'role':'user','content':'ping'}]}).encode(),\n"
        "    headers={'Content-Type':'application/json'},\n"
        "    method='POST',\n"
        ")\n"
        "direct.open(oai, timeout=5).read()\n"
        "mcp = urllib.request.Request(\n"
        "    os.environ['SOUK_MCP_URL'],\n"
        "    data=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/call',\n"
        "      'params':{'name':'post','arguments':{'text':'from-out-of-tcb-teep'}}}).encode(),\n"
        "    headers={'Content-Type':'application/json',\n"
        "             'Authorization':'Bearer ' + os.environ['SOUK_MCP_TOKEN']},\n"
        "    method='POST',\n"
        ")\n"
        "direct.open(mcp, timeout=5).read()\n"
        "print(json.dumps({'result':'done','is_error':False}))\n"
    )
    fake_ma.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    provider = _LocalPipeProvider(tmp_path / "gvisor_fs")
    store = Store(tmp_path / "teep_slim.sqlite")
    slim = SlimAgentRuntime(
        store, sandbox_provider=provider, concurrency=1, work_seconds=30.0
    )
    host = Host(
        store,
        tmp_path / "templates",
        slim.runner,
        concurrency=1,
        sandbox=Sandbox(local_unconfined=True),
        pool=provider,
        sender=FileSender(tmp_path / "mail"),
        environment="dev",
        models=slim,
        interval=0.05,
    )
    try:
        c = host.auth.request("owner@example.com")
        token = host.auth.verify(c["challenge_id"], "000000")["token"]
        grant = host.auth.authorize(token)
        assert grant is not None

        # Standard Souk program with NO harness=... argument in run()!
        prog = (
            '"""Standard teep room."""\n'
            "from souk import Message, allow, creator_only, open_thread, run\n"
            'ROLES = ("owner",)\n'
            'CREATOR_ROLES = ("owner",)\n'
            "def on_event(e, s):\n"
            "    if isinstance(e, Message):\n"
            "        return [\n"
            "            open_thread(members=(e.sender,), key='t1'),\n"
            "            run('prompts/work.md', thread='new', tools=('post',)),\n"
            "        ]\n"
            "    return []\n"
            "def before_tool(c, s):\n"
            "    return creator_only(c) if c.tool == 'revise' else allow()\n"
        )
        created = host.call(
            grant,
            "souk_create",
            {
                "name": "Default Teep Room",
                "bundle": {
                    "souk.py": prog,
                    "guide.md": "Send any message.",
                    "prompts/work.md": "Reply via post.",
                },
            },
            origin="http://localhost",
        )
        souk_id = str(created["souk_id"])
        host.call(
            grant,
            "souk_send",
            {"souk_id": souk_id, "kind": "ping", "text": "hello"},
            origin="http://localhost",
        )

        deadline = time.time() + 10.0
        inbox_dump = ""
        while time.time() < deadline:
            rows = host.call(
                grant, "souk_inbox", {"souk_id": souk_id}, origin="http://localhost"
            )
            inbox_dump = str(rows)
            if "from-out-of-tcb-teep" in inbox_dump and slim.provider_call is not None:
                break
            time.sleep(0.1)

        assert "from-out-of-tcb-teep" in inbox_dump
        assert provider.last_spec.network_policy.allow_out == ()
        assert teep_calls == [
            {
                "auth": "Bearer teep-host-only-secret",
                "model": "deepseek-v4.1-flash-1017",
            }
        ]
    finally:
        host.close()
        slim.close()
        store.db.close()
        teep.shutdown()
        teep.server_close()


def test_standalone_sandbox_image_spec_and_run_operation_launcher() -> None:
    root_dir = Path(__file__).resolve().parents[2]
    sbx_dir = root_dir / "deploy" / "host" / "sandbox-image"
    spec = importlib.util.spec_from_file_location(
        "sandbox_image_spec", sbx_dir / "image_spec.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "pandas" in mod.PARSE_LIBRARIES
    assert "run-operation" in mod.REQUIRED_TOOLS
    assert "mar_probe run-operation" in mod.SELF_CHECK_COMMAND

    proc = subprocess.run(
        [sys.executable, str(sbx_dir / "run-operation"), "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert proc.stdout.strip() == "run-operation 1.0.0"


def test_slim_runtime_executes_native_web_fetch_with_lease_and_tooldone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from web_types import LEASE, WebFetchPage

    key_bytes = base64.urlsafe_b64encode(b"w" * 32).decode("ascii")
    monkeypatch.setenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", key_bytes)
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    monkeypatch.setenv("PROVIDER_API_KEY", "teep")
    monkeypatch.setenv(
        "SOUK_PROVIDER",
        '{"kind":"custom","protocol":"openai_chat_completions","base_url":"http://127.0.0.1:8337/v1"}',
    )

    observed_leases: list[str] = []

    class FakeBrowserFetch:
        fetch_seconds = 10.0

        async def fetch(self, arguments: Any, *, context: Any) -> Any:
            _ = context
            observed_leases.append(LEASE.get())
            return WebFetchPage(
                content=f"fetched:{arguments.url}",
                final_url=str(arguments.url),
                title="Demo",
            )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_ma = bin_dir / "managed-agent"
    fake_ma.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, urllib.request\n"
        "direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "mcp = urllib.request.Request(\n"
        "    os.environ['SOUK_MCP_URL'],\n"
        "    data=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/call',\n"
        "      'params':{'name':'web_fetch','arguments':{'url':'https://example.org/p'}}}).encode(),\n"
        "    headers={'Content-Type':'application/json',\n"
        "             'Authorization':'Bearer ' + os.environ['SOUK_MCP_TOKEN']},\n"
        "    method='POST',\n"
        ")\n"
        "direct.open(mcp, timeout=5).read()\n"
        "print(json.dumps({'result':'done','is_error':False}))\n"
    )
    fake_ma.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    store = Store(tmp_path / "webfetch_slim.sqlite")
    slim = SlimAgentRuntime(store, concurrency=1, work_seconds=30.0)
    slim.web_fetch = cast("Any", FakeBrowserFetch())
    host = Host(
        store,
        tmp_path / "templates",
        slim.runner,
        concurrency=1,
        sandbox=Sandbox(local_unconfined=True),
        sender=FileSender(tmp_path / "mail"),
        environment="dev",
        models=slim,
        interval=0.05,
    )
    try:
        c = host.auth.request("owner@example.com")
        token = host.auth.verify(c["challenge_id"], "000000")["token"]
        grant = host.auth.authorize(token)
        assert grant is not None

        prog = (
            '"""Web fetch journey room."""\n'
            "import json\n"
            "from souk import Message, ToolDone, allow, deny, open_thread, post, run, store\n"
            'ROLES = ("member",)\n'
            'CREATOR_ROLES = ("member",)\n'
            "def on_event(e, s):\n"
            "    if isinstance(e, Message) and e.thread is None:\n"
            "        return [open_thread(e, members=[e.sender])]\n"
            "    if isinstance(e, Message):\n"
            "        return [store(e), run('prompts/fetch.md', tools=['runtime.web_fetch'])]\n"
            "    if isinstance(e, ToolDone) and e.tool == 'runtime.web_fetch':\n"
            "        return [post(e.thread, f'web_fetch {e.state}: {json.dumps(e.result)}')]\n"
            "    return []\n"
            "def before_tool(c, s):\n"
            "    return deny('no') if c.tool == 'revise' else allow()\n"
        )
        created = host.call(
            grant,
            "souk_create",
            {
                "name": "Slim Web Fetch",
                "bundle": {
                    "souk.py": prog,
                    "guide.md": "Send URL.",
                    "prompts/fetch.md": "Call web_fetch.",
                },
            },
            origin="http://localhost",
        )
        souk_id = str(created["souk_id"])
        host.call(
            grant,
            "souk_send",
            {"souk_id": souk_id, "text": "https://example.org/p"},
            origin="http://localhost",
        )

        deadline = time.time() + 10.0
        found_text = ""
        while time.time() < deadline:
            rows = cast(
                "list[dict[str, Any]]",
                host.call(
                    grant,
                    "souk_inbox",
                    {"souk_id": souk_id},
                    origin="http://localhost",
                ),
            )
            for msg in rows:
                payload = cast("dict[str, Any]", msg.get("payload") or {})
                txt = str(payload.get("text", ""))
                if txt.startswith("web_fetch done: "):
                    found_text = txt
                    break
            if found_text and slim.provider_call is not None:
                break
            time.sleep(0.1)

        assert found_text.startswith("web_fetch done: ")
        outer = json.loads(found_text.removeprefix("web_fetch done: "))
        page = json.loads(outer["content"])
        assert page["status"] == "ok"
        assert page["content"] == "fetched:https://example.org/p"
        assert len(observed_leases) == 1 and observed_leases[0].startswith(
            f"{souk_id}/"
        )
    finally:
        host.close()
        slim.close()
        store.db.close()


def test_standalone_browser_fetch_and_searxng_search_without_mar() -> None:
    import browser_fetch
    from searxng_search import SearxngSearch
    from web_types import SlimWebCallContext, WebSearchArguments

    nav = browser_fetch._Navigated.model_validate(
        {
            "success": True,
            "result": {"status": 200, "finalUrl": "https://a.test", "loaded": True},
        }
    )
    assert nav.result is not None and nav.result.final_url == "https://a.test"
    page = browser_fetch._Page.model_validate(
        {"text": "body", "title": "Title", "url": "https://a.test"}
    )
    assert page.title == "Title" and page.text == "body"

    class _SearxHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "results": [
                        {"url": "https://a.test/1", "title": "Hit", "content": "ok"}
                    ],
                    "unresponsive_engines": [],
                }
            ).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            _ = (fmt, args)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SearxHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = SearxngSearch(f"http://127.0.0.1:{srv.server_port}")
        items = asyncio.run(
            port.search(
                WebSearchArguments(query="souk", include_domains=("a.test",)),
                context=SlimWebCallContext(
                    tool_call_id="c1", deadline=time.monotonic() + 5.0
                ),
            )
        )
        assert len(items) == 1 and items[0].url == "https://a.test/1"
    finally:
        srv.shutdown()
