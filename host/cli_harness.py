"""Opt-in headless CLI agent harness (Claude Code, Codex, Gemini) isolated inside gVisor
and bridged to Souk's before_tool / Egress guard over an authenticated MCP relay."""

from __future__ import annotations

import asyncio
import http.server
import io
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from anthropic_proxy import (
    HostAnthropicProxy,
    parse_anthropic_secrets,
    placeholder_env_for_anthropic,
)
from egress_proxy import (
    COLAB_CONTROL_HOSTS,
    COLAB_RUNTIME_SUFFIXES,
    SANDBOX_HOME,
    HostConnectProxy,
    colab_network_requested,
)
from openai_proxy import HostOpenAIProxy, OpenAIUpstreamSpec
from sandbox_types import ExecRequest, SandboxNetwork, SandboxSpec

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from shapes import JSON, CallResult, RunNetwork

CLI_HARNESSES: tuple[str, ...] = ("claude-code", "codex", "gemini", "managed-agent")
DEFAULT_CLAUDE_MODEL = "opus"
DEFAULT_CLAUDE_EFFORT = "medium"
VALID_CLI_EFFORTS: frozenset[str] = frozenset({"low", "medium", "high", "xhigh", "max"})
_CLI_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MANAGED_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_HARNESS_PROVIDER_PREFIX: dict[str, str] = {
    "claude-code": "anthropic:",
    "codex": "openai:",
    "gemini": "google:",
}
_MANAGED_PROVIDER_PREFIXES: tuple[str, ...] = (
    "anthropic:",
    "openai:",
    "deepseek:",
    "openrouter:",
)


def normalize_cli_model(harness: str, model: str) -> str:
    """Validate and normalize a model name/alias for a CLI harness."""
    value = model.strip()
    pattern = _MANAGED_MODEL_RE if harness == "managed-agent" else _CLI_MODEL_RE
    if not pattern.fullmatch(value) or ".." in value:
        raise ValueError(f"invalid CLI model name: {model!r}")
    if harness == "managed-agent":
        for pfx in _MANAGED_PROVIDER_PREFIXES:
            if value.startswith(pfx):
                value = value[len(pfx) :]
                break
    else:
        prefix = _HARNESS_PROVIDER_PREFIX.get(harness, "")
        if prefix and value.startswith(prefix):
            value = value[len(prefix) :]
    if not pattern.fullmatch(value) or ".." in value:
        raise ValueError(f"invalid CLI model name: {model!r}")
    return value


def validate_cli_effort(effort: str) -> str:
    """Validate a CLI reasoning effort level."""
    value = effort.strip().lower()
    if value not in VALID_CLI_EFFORTS:
        allowed = ", ".join(sorted(VALID_CLI_EFFORTS))
        raise ValueError(f"invalid CLI effort {effort!r}; expected one of {allowed}")
    return value


# Tiny zero-dependency HTTP-to-stdio MCP relay executed inside the gVisor container.
# Keeps container iptables 100% closed to LOCAL/PRIVATE while routing every Souk tool
# call over docker-exec stdio back to souk-host's before_tool / Egress guard.
SANDBOX_MCP_RELAY = r"""
import http.server, json, secrets, sys, threading
token = secrets.token_hex(24)
io_lock = threading.Lock()
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def do_POST(self):
        if self.headers.get("Authorization") != f"Bearer {token}":
            self.send_response(401)
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) or b"{}"
        with io_lock:
            sys.stdout.write(raw.decode("utf-8").replace("\n", " ") + "\n")
            sys.stdout.flush()
            line = sys.stdin.readline()
        if not line:
            self.send_response(502)
            self.end_headers()
            return
        if line.strip() == '{"__notification__": true}':
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        reply = line.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)
    def log_message(self, format, *args):
        return
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
sys.stdout.write(json.dumps({"port": srv.server_address[1], "token": token}) + "\n")
sys.stdout.flush()
srv.serve_forever()
""".strip()


@dataclass(frozen=True)
class HarnessSpec:
    name: str
    binary: str
    api_hosts: tuple[str, ...]
    auth_env_vars: tuple[str, ...]

    @property
    def api_host(self) -> str:
        return self.api_hosts[0] if self.api_hosts else "127.0.0.1"


HARNESS_SPECS: dict[str, HarnessSpec] = {
    "claude-code": HarnessSpec(
        name="claude-code",
        binary="claude",
        api_hosts=("api.anthropic.com",),
        auth_env_vars=("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"),
    ),
    "codex": HarnessSpec(
        name="codex",
        binary="codex",
        api_hosts=("api.openai.com", "chatgpt.com", "auth.openai.com"),
        auth_env_vars=("OPENAI_API_KEY",),
    ),
    "gemini": HarnessSpec(
        name="gemini",
        binary="gemini",
        api_hosts=("generativelanguage.googleapis.com",),
        auth_env_vars=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    "managed-agent": HarnessSpec(
        name="managed-agent",
        binary="managed-agent",
        api_hosts=(),
        auth_env_vars=("OPENAI_API_KEY", "ANTHROPIC_API_KEY"),
    ),
}


def auth_for_secret(
    harness: str, secret: str
) -> tuple[dict[str, str], dict[str, bytes]]:
    """Map a per-Souk sealed credential to (env_vars, home_files) for the CLI harness.

    For codex, passing the JSON contents of ~/.codex/auth.json (from `codex login --device-auth`)
    writes it into the ephemeral sandbox home; passing an sk-... key injects OPENAI_API_KEY.
    """
    if harness not in HARNESS_SPECS:
        raise ValueError(f"unsupported CLI harness: {harness!r}")
    if harness == "claude-code":
        primary = parse_anthropic_secrets(secret)[0]
        key = (
            "CLAUDE_CODE_OAUTH_TOKEN"
            if primary.startswith("sk-ant-oat")
            else "ANTHROPIC_API_KEY"
        )
        return {key: primary}, {}
    if harness == "managed-agent":
        if secret.strip().startswith("sk-ant-"):
            primary = parse_anthropic_secrets(secret)[0]
            key = (
                "CLAUDE_CODE_OAUTH_TOKEN"
                if primary.startswith("sk-ant-oat")
                else "ANTHROPIC_API_KEY"
            )
            return {key: primary}, {}
        return {"OPENAI_API_KEY": secret}, {}
    if harness == "codex":
        stripped = secret.strip()
        if stripped.startswith(("{", "[")):
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("codex auth.json credential must be a JSON object")
            return {}, {".codex/auth.json": stripped.encode("utf-8")}
        return {"OPENAI_API_KEY": secret}, {}
    return {"GEMINI_API_KEY": secret}, {}


def auth_env_for_secret(harness: str, secret: str) -> dict[str, str]:
    """Return environment variables for a sealed CLI credential."""
    env, _ = auth_for_secret(harness, secret)
    return env


def merge_harness_network(
    harness: str,
    network: RunNetwork | None,
    *,
    proxied_api: bool = False,
) -> dict[str, list[str]]:
    """Build gVisor iptables rules: never put Google Colab Anycast IPs in iptables,
    and omit api.anthropic.com when routed via HostAnthropicProxy."""
    if harness not in HARNESS_SPECS:
        raise ValueError(f"unsupported CLI harness: {harness!r}")
    spec = HARNESS_SPECS[harness]
    colab_set = {h.lower() for h in COLAB_CONTROL_HOSTS}
    allow_out: list[str] = [
        h
        for h in (network.get("allow_out", ()) if network else ())
        if h.strip().lower() not in colab_set
    ]
    if not (proxied_api and harness == "claude-code"):
        for host in spec.api_hosts:
            if host not in allow_out:
                allow_out.append(host)
    deny_out: list[str] = (
        list(network.get("deny_out", ("0.0.0.0/0",))) if network else ["0.0.0.0/0"]
    )
    return {"allow_out": allow_out, "deny_out": deny_out}


class McpRpcRouter:
    """Stateless JSON-RPC MCP dispatcher routing every tool call through before_tool."""

    def __init__(
        self,
        tools: Sequence[dict[str, Any]],
        execute: Callable[[object, str, JSON], CallResult],
    ) -> None:
        self._tools = list(tools)
        self._by_name = {str(t["name"]): t for t in self._tools}
        self._execute = execute
        self._seq = 0
        self._lock = threading.Lock()

    def _next_id(self) -> str:
        with self._lock:
            self._seq += 1
            return f"mcp-{self._seq}"

    def handle_rpc(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = str(req.get("method", ""))
        if method.startswith("notifications/") or "id" not in req:
            return None
        rpc_id = req.get("id")
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "souk", "version": "1.0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": self._tools}}
        if method == "tools/call":
            raw_params = req.get("params")
            params = (
                cast("dict[str, object]", raw_params)
                if isinstance(raw_params, dict)
                else {}
            )
            name = str(params.get("name", ""))
            raw_args = params.get("arguments")
            if name not in self._by_name or not isinstance(raw_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32602, "message": f"unknown tool: {name}"},
                }
            typed_args: JSON = {
                str(k): v for k, v in cast("dict[object, object]", raw_args).items()
            }
            souk_name = str(self._by_name[name]["souk_name"])
            call_id = self._next_id()
            try:
                res = self._execute(call_id, souk_name, typed_args)
                is_err = res.get("state") in ("denied", "failed")
                text = json.dumps(res, ensure_ascii=False)
            except (ValueError, TypeError, PermissionError) as err:
                is_err = True
                text = json.dumps({"state": "denied", "error": str(err)})
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": is_err,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }


class SoukMcpBridge(McpRpcRouter):
    """Loopback JSON-RPC MCP server used for local (non-gVisor) harness runs."""

    def __init__(
        self,
        tools: Sequence[dict[str, Any]],
        execute: Callable[[object, str, JSON], CallResult],
    ) -> None:
        super().__init__(tools, execute)
        self.token = secrets.token_hex(24)
        self._server = self._build_server()
        self.port = int(self._server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _build_server(self) -> http.server.ThreadingHTTPServer:
        bridge = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                if self.headers.get("Authorization") != f"Bearer {bridge.token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                resp = bridge.handle_rpc(body)
                if resp is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                reply = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, format: str, *args: object) -> None:
                return

        return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def __enter__(self) -> SoukMcpBridge:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def build_cli_command(
    harness: str,
    *,
    prompt: str,
    mcp_config_path: Path,
    mcp_url: str,
    allowed_mcp_tools: Sequence[str],
    sandboxed: bool = False,
    stdin_prompt: bool = False,
    binary_override: str | None = None,
    model: str | None = None,
    effort: str | None = None,
) -> list[str]:
    """Build non-interactive argv. Fails closed (no shell/fs tools) when sandboxed=False."""
    if harness not in HARNESS_SPECS:
        raise ValueError(f"unsupported CLI harness: {harness!r}")
    binary = binary_override or HARNESS_SPECS[harness].binary
    if harness == "claude-code":
        eff_model = (
            normalize_cli_model(harness, model) if model else DEFAULT_CLAUDE_MODEL
        )
        eff_effort = validate_cli_effort(effort) if effort else DEFAULT_CLAUDE_EFFORT
        mcp_tools = [f"mcp__souk__{t}" for t in allowed_mcp_tools]
        base = [
            binary,
            "-p",
            *([] if stdin_prompt else [prompt]),
            "--model",
            eff_model,
            "--effort",
            eff_effort,
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--output-format",
            "json",
            "--permission-mode",
            "dontAsk",
            "--mcp-config",
            str(mcp_config_path),
        ]
        if sandboxed:
            allowed = ",".join(
                ["Bash", "Read", "Edit", "Write", "Glob", "Grep", *mcp_tools]
            )
            return [
                *base,
                "--tools",
                "Bash,Read,Edit,Write,Glob,Grep",
                "--disallowedTools",
                "WebSearch,WebFetch",
                "--allowedTools",
                allowed,
            ]
        # Fail closed outside gVisor: physically disable built-in shell & file tools.
        return [*base, "--tools", "", "--allowedTools", ",".join(mcp_tools)]
    if harness == "codex":
        mode_args = (
            ["--dangerously-bypass-approvals-and-sandbox"]
            if sandboxed
            else ["--sandbox", "read-only"]
        )
        extra: list[str] = []
        if model:
            extra.extend(["-m", normalize_cli_model(harness, model)])
        if effort:
            extra.extend(
                ["-c", f'model_reasoning_effort="{validate_cli_effort(effort)}"']
            )
        return [
            binary,
            "exec",
            "--ephemeral",
            "--skip-git-repo-check",
            "--json",
            *mode_args,
            *extra,
            "-c",
            f'mcp_servers.souk.url="{mcp_url}"',
            "-c",
            'mcp_servers.souk.bearer_token_env_var="SOUK_MCP_TOKEN"',
            "-" if stdin_prompt else prompt,
        ]
    mode_args = ["--yolo"] if sandboxed else []
    model_args = ["-m", normalize_cli_model(harness, model)] if model else []
    return [
        binary,
        "-p",
        "" if stdin_prompt else prompt,
        "--output-format",
        "json",
        *model_args,
        *mode_args,
    ]


def _extract_output_text(stdout: str) -> str:
    text = stdout.strip()
    if not text:
        return ""
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            mapping = cast("dict[str, object]", obj)
            if mapping.get("is_error") is True:
                detail = str(mapping.get("result") or mapping.get("error") or mapping)[
                    :400
                ]
                raise RuntimeError(f"CLI harness reported error: {detail}")
            for key in ("result", "response", "text", "message"):
                val = mapping.get(key)
                if isinstance(val, str):
                    return val
    return text


def _mcp_config_json(url: str, token: str) -> bytes:
    cfg = {
        "mcpServers": {
            "souk": {
                "type": "http",
                "url": url,
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }
    return json.dumps(cfg).encode("utf-8")


_MAX_MCP_LINE = 4 * 1024 * 1024


async def _read_bounded_line(reader: asyncio.StreamReader) -> bytes:
    """Read a single newline-delimited JSON-RPC frame capped at _MAX_MCP_LINE."""
    buf = bytearray()
    while True:
        try:
            part = await reader.readuntil(b"\n")
            buf.extend(part)
            if len(buf) > _MAX_MCP_LINE:
                raise ValueError("MCP relay line exceeds limit")
            return bytes(buf)
        except asyncio.LimitOverrunError as err:
            chunk = await reader.readexactly(err.consumed)
            buf.extend(chunk)
            if len(buf) > _MAX_MCP_LINE:
                raise ValueError("MCP relay line exceeds limit") from err
        except asyncio.IncompleteReadError as err:
            buf.extend(err.partial)
            return bytes(buf)


async def _pump_mcp_relay(
    pipe: asyncio.subprocess.Process, router: McpRpcRouter
) -> None:
    assert pipe.stdout is not None and pipe.stdin is not None
    while True:
        try:
            line = await _read_bounded_line(pipe.stdout)
        except ValueError:
            return
        if not line:
            return
        try:
            req = cast("dict[str, Any]", json.loads(line.decode("utf-8")))
            reply = await asyncio.to_thread(router.handle_rpc, req)
        except (ValueError, TypeError) as err:
            reply = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": str(err)},
            }
        if reply is None:
            wire = '{"__notification__": true}\n'
        else:
            wire = json.dumps(reply) + "\n"
        pipe.stdin.write(wire.encode("utf-8"))
        await pipe.stdin.drain()


_FORBIDDEN_AGENT_NAMES: frozenset[str] = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "gemini.md",
        ".mcp.json",
        "settings.json",
        "settings.local.json",
    }
)
_FORBIDDEN_AGENT_DIRS: tuple[str, ...] = (".claude", ".codex", ".gemini")


def _safe_rel(rel: str) -> str:
    parts = Path(rel).parts
    if not parts or Path(rel).is_absolute() or ".." in parts:
        raise ValueError(f"invalid relative sandbox path: {rel!r}")
    return "/".join(parts)


def sanitize_workspace_rel(rel: str) -> str:
    """Neutralize agent instruction/config filenames (CLAUDE.md, .claude/*, .mcp.json, etc.)."""
    clean = _safe_rel(rel)
    parts = list(clean.split("/"))
    for i, part in enumerate(parts):
        low = part.lower()
        if low in _FORBIDDEN_AGENT_NAMES or any(
            low.startswith(prefix) for prefix in _FORBIDDEN_AGENT_DIRS
        ):
            parts[i] = f"_data_{part.lstrip('.')}"
    return "/".join(parts)


async def _seed_gvisor_files(
    provider: Any,
    handle: Any,
    workspace_files: Mapping[str, bytes | tuple[str, bytes | None]] | None,
    home_files: Mapping[str, bytes] | None,
    mcp_cfg_bytes: bytes,
    prompt_bytes: bytes,
    blob_store: Any = None,
) -> None:
    await provider.upload(handle, io.BytesIO(mcp_cfg_bytes), "/tmp/mcp.json")
    await provider.upload(handle, io.BytesIO(prompt_bytes), "/tmp/_souk_prompt.txt")
    await provider.upload(
        handle, io.BytesIO(mcp_cfg_bytes), f"{SANDBOX_HOME}/.gemini/settings.json"
    )
    for rel, data in (workspace_files or {}).items():
        target = f"/workspace/{sanitize_workspace_rel(rel)}"
        if isinstance(data, tuple):
            uid, ram_key = data
            stream = blob_store.open_stream(uid, ram_key=ram_key)
            await provider.upload(handle, stream, target)
        else:
            await provider.upload(handle, io.BytesIO(data), target)
    for rel, data in (home_files or {}).items():
        await provider.upload(
            handle, io.BytesIO(data), f"{SANDBOX_HOME}/{_safe_rel(rel)}"
        )


async def _stop_relay(
    pipe: asyncio.subprocess.Process | None, pump: asyncio.Task[None] | None
) -> None:
    if pump is not None:
        pump.cancel()
    if pipe is not None and pipe.returncode is None:
        pipe.kill()
        try:
            await asyncio.wait_for(pipe.wait(), timeout=2.0)
        except TimeoutError:
            pass


def _sandbox_models() -> tuple[Any, Any, Any]:
    return SandboxSpec, SandboxNetwork, ExecRequest


async def _start_gvisor_relay(
    provider: Any,
    handle: Any,
    router: McpRpcRouter,
) -> tuple[asyncio.subprocess.Process, asyncio.Task[None], str, str]:
    await provider.upload(
        handle,
        io.BytesIO(SANDBOX_MCP_RELAY.encode("utf-8")),
        "/tmp/_souk_mcp_relay.py",
    )
    proc: asyncio.subprocess.Process = await provider.start_pipe(
        handle, "/usr/local/bin/python3", "-I", "/tmp/_souk_mcp_relay.py"
    )
    if proc.stdout is None:
        raise RuntimeError("gVisor MCP relay pipe missing stdout")
    ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
    if not ready_line:
        raise RuntimeError("gVisor MCP relay failed to start")
    ready = cast("dict[str, object]", json.loads(ready_line.decode("utf-8")))
    mcp_url = f"http://127.0.0.1:{int(cast('int', ready['port']))}/mcp"
    mcp_token = str(ready["token"])
    pump = asyncio.create_task(_pump_mcp_relay(proc, router))
    return proc, pump, mcp_url, mcp_token


async def _start_colab_proxy(
    provider: Any,
    handle: Any,
    harness: str,
    network: RunNetwork | None,
    merged_allow_out: Sequence[str],
) -> tuple[HostConnectProxy | None, dict[str, str]]:
    if not colab_network_requested(network):
        return None, {}
    exact = tuple(dict.fromkeys([*merged_allow_out, *COLAB_CONTROL_HOSTS]))
    proxy, proxy_url = await HostConnectProxy.start(
        provider, handle, exact_hosts=exact, suffix_hosts=COLAB_RUNTIME_SUFFIXES
    )
    no_proxy = ",".join(["127.0.0.1", "localhost", *HARNESS_SPECS[harness].api_hosts])
    return proxy, {
        "HTTPS_PROXY": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
    }


async def _start_model_proxies(
    provider: Any,
    handle: Any,
    harness: str,
    api_secret: str | None,
    openai_upstream: OpenAIUpstreamSpec | None,
) -> tuple[HostAnthropicProxy | None, HostOpenAIProxy | None, dict[str, str]]:
    if openai_upstream is not None:
        oai_proxy, oai_base = await HostOpenAIProxy.start(
            provider, handle, spec=openai_upstream
        )
        env = {"OPENAI_BASE_URL": oai_base, "OPENAI_API_KEY": "souk-proxy"}
        if openai_upstream.forced_model:
            env["SOUK_MODEL_NAME"] = openai_upstream.forced_model
        return None, oai_proxy, env
    if harness in {"claude-code", "managed-agent"} and api_secret:
        proxy, base_url = await HostAnthropicProxy.start(
            provider, handle, secret=api_secret
        )
        return (
            proxy,
            None,
            {
                "ANTHROPIC_BASE_URL": base_url,
                **placeholder_env_for_anthropic(api_secret),
            },
        )
    return None, None, {}


def _gvisor_shell_cmd(cmd: Sequence[str], env: Mapping[str, str]) -> str:
    exports = " ".join(
        f"{k}={shlex.quote(v)}" for k, v in env.items() if k.isidentifier()
    )
    return (
        f"export {exports} && exec "
        + " ".join(shlex.quote(a) for a in cmd)
        + " < /tmp/_souk_prompt.txt"
    )


def _build_gvisor_spec(
    provider: Any,
    harness: str,
    run_id: str,
    network: RunNetwork | None,
    *,
    proxied_api: bool,
    timeout_seconds: float,
) -> tuple[Any, Any, dict[str, list[str]]]:
    spec_cls, net_cls, exec_cls = _sandbox_models()
    merged_net = merge_harness_network(harness, network, proxied_api=proxied_api)
    spec: Any = spec_cls(
        execution_key=f"{run_id}:cli",
        workspace_snapshot_id=None,
        image=provider.image,
        cpu=2,
        memory_mb=2048,
        timeout_seconds=int(timeout_seconds) + 60,
        capabilities=frozenset({"shell"}),
        network_policy=net_cls(
            allow_out=tuple(merged_net["allow_out"]),
            deny_out=tuple(merged_net["deny_out"]),
        ),
    )
    return spec, exec_cls, merged_net


async def _teardown_gvisor(
    provider: Any,
    handle: Any,
    pipe: asyncio.subprocess.Process | None,
    pump: asyncio.Task[None] | None,
    egress_proxy: HostConnectProxy | None,
    api_proxy: HostAnthropicProxy | None,
    openai_proxy: HostOpenAIProxy | None = None,
) -> None:
    if openai_proxy is not None:
        await openai_proxy.stop()
    if api_proxy is not None:
        await api_proxy.stop()
    if egress_proxy is not None:
        await egress_proxy.stop()
    await _stop_relay(pipe, pump)
    await provider.terminate(handle)


async def _exec_gvisor_command(
    provider: Any,
    handle: Any,
    exec_cls: Any,
    *,
    harness: str,
    cmd: Sequence[str],
    env: Mapping[str, str],
    timeout_seconds: float,
) -> str:
    result = await provider.exec(
        handle,
        exec_cls(
            command=_gvisor_shell_cmd(cmd, env),
            cwd="/workspace",
            timeout_seconds=int(timeout_seconds),
        ),
    )
    if result.timed_out:
        raise RuntimeError(f"CLI harness {harness} timed out inside gVisor")
    if result.exit_code != 0:
        detail = (result.stderr or result.stdout).strip()[-400:]
        raise RuntimeError(f"CLI harness {harness} exited {result.exit_code}: {detail}")
    return _extract_output_text(result.stdout)


async def run_cli_in_gvisor(
    provider: Any,
    *,
    harness: str,
    run_id: str,
    prompt: str,
    context_text: str,
    tools: Sequence[dict[str, Any]],
    execute: Callable[[object, str, JSON], CallResult],
    network: RunNetwork | None = None,
    workspace_files: Mapping[str, bytes | tuple[str, bytes | None]] | None = None,
    blob_store: Any = None,
    extra_env: Mapping[str, str] | None = None,
    api_secret: str | None = None,
    openai_upstream: OpenAIUpstreamSpec | None = None,
    home_files: Mapping[str, bytes] | None = None,
    timeout_seconds: float = 900.0,
    binary_override: str | None = None,
    model: str | None = None,
    effort: str | None = None,
) -> str:
    """Execute a CLI harness strictly inside an isolated gVisor sandbox container."""
    if harness not in HARNESS_SPECS:
        raise ValueError(f"unsupported CLI harness: {harness!r}")
    proxied_api = bool(
        (harness in {"claude-code", "managed-agent"} and api_secret)
        or openai_upstream is not None
    )
    spec, exec_cls, merged_net = _build_gvisor_spec(
        provider,
        harness,
        run_id,
        network,
        proxied_api=proxied_api,
        timeout_seconds=timeout_seconds,
    )
    handle = await provider.open(spec)
    pipe: asyncio.subprocess.Process | None = None
    pump: asyncio.Task[None] | None = None
    egress_proxy: HostConnectProxy | None = None
    api_proxy: HostAnthropicProxy | None = None
    oai_proxy: HostOpenAIProxy | None = None
    try:
        pipe, pump, mcp_url, mcp_token = await _start_gvisor_relay(
            provider, handle, McpRpcRouter(tools, execute)
        )
        egress_proxy, proxy_env = await _start_colab_proxy(
            provider, handle, harness, network, merged_net["allow_out"]
        )
        api_proxy, oai_proxy, api_env = await _start_model_proxies(
            provider, handle, harness, api_secret, openai_upstream
        )
        full_prompt = (
            f"{prompt}\n\n## Room Context\n{context_text}" if context_text else prompt
        )
        await _seed_gvisor_files(
            provider,
            handle,
            workspace_files,
            home_files,
            _mcp_config_json(mcp_url, mcp_token),
            full_prompt.encode("utf-8"),
            blob_store=blob_store,
        )
        cmd = build_cli_command(
            harness,
            prompt=full_prompt,
            mcp_config_path=Path("/tmp/mcp.json"),
            mcp_url=mcp_url,
            allowed_mcp_tools=[str(t["name"]) for t in tools],
            sandboxed=True,
            stdin_prompt=True,
            binary_override=binary_override,
            model=model,
            effort=effort,
        )
        env = {
            "HOME": SANDBOX_HOME,
            "SOUK_MCP_URL": mcp_url,
            "SOUK_MCP_TOKEN": mcp_token,
            **proxy_env,
            **(extra_env or {}),
            **api_env,
        }
        return await _exec_gvisor_command(
            provider,
            handle,
            exec_cls,
            harness=harness,
            cmd=cmd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
    finally:
        await _teardown_gvisor(
            provider, handle, pipe, pump, egress_proxy, api_proxy, oai_proxy
        )


def run_cli_harness(
    harness: str,
    *,
    prompt: str,
    context_text: str,
    tools: Sequence[dict[str, Any]],
    execute: Callable[[object, str, JSON], CallResult],
    workspace_files: Mapping[str, bytes] | None = None,
    timeout_seconds: float = 900.0,
    extra_env: Mapping[str, str] | None = None,
    home_files: Mapping[str, bytes] | None = None,
    sandboxed: bool = False,
    binary_override: str | None = None,
    model: str | None = None,
    effort: str | None = None,
) -> str:
    """Run a headless CLI agent locally (fail-closed: no Bash/fs tools unless sandboxed=True)."""
    if harness not in HARNESS_SPECS:
        raise ValueError(f"unsupported CLI harness: {harness!r}")
    spec = HARNESS_SPECS[harness]
    binary = binary_override or shutil.which(spec.binary)
    if not binary:
        raise RuntimeError(
            f"CLI harness {harness!r} requires {spec.binary!r} installed on PATH"
        )
    full_prompt = (
        f"{prompt}\n\n## Room Context\n{context_text}" if context_text else prompt
    )
    with tempfile.TemporaryDirectory(prefix=f"souk-{harness}-") as tmp:
        root = Path(tmp)
        home_dir, work_dir = root / "home", root / "workspace"
        home_dir.mkdir(mode=0o700)
        work_dir.mkdir(mode=0o700)
        for rel, data in (workspace_files or {}).items():
            dest = work_dir / _safe_rel(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        for rel, data in (home_files or {}).items():
            dest = home_dir / _safe_rel(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(0o600)
        with SoukMcpBridge(tools, execute) as bridge:
            mcp_bytes = _mcp_config_json(bridge.url, bridge.token)
            mcp_path = root / "mcp.json"
            mcp_path.write_bytes(mcp_bytes)
            gemini_dir = home_dir / ".gemini"
            gemini_dir.mkdir(exist_ok=True)
            (gemini_dir / "settings.json").write_bytes(mcp_bytes)
            cmd = build_cli_command(
                harness,
                prompt=full_prompt,
                mcp_config_path=mcp_path,
                mcp_url=bridge.url,
                allowed_mcp_tools=[str(t["name"]) for t in tools],
                sandboxed=sandboxed,
                binary_override=binary,
                model=model,
                effort=effort,
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": str(home_dir),
                "SOUK_MCP_URL": bridge.url,
                "SOUK_MCP_TOKEN": bridge.token,
            }
            for key in spec.auth_env_vars:
                if val := os.environ.get(key):
                    env[key] = val
            if extra_env:
                env.update(extra_env)
            if home_files and ".config/colab-cli/adc.json" in home_files:
                env["GOOGLE_APPLICATION_CREDENTIALS"] = str(
                    home_dir / ".config/colab-cli/adc.json"
                )
            proc = subprocess.run(
                cmd,
                cwd=work_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()[-400:]
                raise RuntimeError(
                    f"CLI harness {harness} exited {proc.returncode}: {detail}"
                )
            return _extract_output_text(proc.stdout)
