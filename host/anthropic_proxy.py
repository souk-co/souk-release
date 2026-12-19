"""Host-side Anthropic Messages API proxy over gVisor start_pipe stdio.

Keeps operator Anthropic credentials (CLAUDE_CODE_OAUTH_TOKEN / ANTHROPIC_API_KEY)
strictly on the host and drops api.anthropic.com from container iptables entirely.
Only POST /v1/messages and POST /v1/messages/count_tokens are permitted; all other
endpoints (e.g. /v1/files, /v1/batches) and caller-supplied auth headers are blocked.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import struct
import threading
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Mapping

ALLOWED_ANTHROPIC_PATHS: frozenset[str] = frozenset(
    {"/v1/messages", "/v1/messages/count_tokens"}
)
_STRIP_REQ_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "host",
        "content-length",
        "transfer-encoding",
        "accept-encoding",
        "connection",
    }
)
_STRIP_RESP_HEADERS: frozenset[str] = frozenset(
    {"transfer-encoding", "connection", "content-encoding", "content-length"}
)

_HDR = struct.Struct("!BII")
_REQ = 1
_RESP_HEAD = 2
_RESP_CHUNK = 3
_RESP_END = 4
_MAX_BODY = 32 * 1024 * 1024
_MAX_FRAME = _MAX_BODY + 65536
_FORBIDDEN_BETA_SUBSTRINGS: tuple[str, ...] = (
    "mcp-client",
    "web-fetch",
    "web-search",
    "code-execution",
    "files-api",
    "computer-use",
)

# Pure-stdlib HTTP proxy inside gVisor forwarding ONLY allowed Messages API calls over stdio.
SANDBOX_ANTHROPIC_PROXY = r"""
import http.server, json, queue, struct, sys, threading
from urllib.parse import urlsplit

HDR = struct.Struct("!BII")
REQ, RESP_HEAD, RESP_CHUNK, RESP_END = 1, 2, 3, 4
ALLOWED = {"/v1/messages", "/v1/messages/count_tokens"}
MAX_BODY = 32 * 1024 * 1024

out_fd = sys.stdout.buffer
in_fd = sys.stdin.buffer
write_lock = threading.Lock()
state_lock = threading.Lock()
queues = {}
seq = 0

def send_frame(kind, rid, payload=b""):
    with write_lock:
        out_fd.write(HDR.pack(kind, rid, len(payload)) + payload)
        out_fd.flush()

def read_exact(n):
    buf = bytearray()
    while len(buf) < n:
        chunk = in_fd.read(n - len(buf))
        if not chunk:
            raise EOFError()
        buf.extend(chunk)
    return bytes(buf)

def pump():
    try:
        while True:
            kind, rid, length = HDR.unpack(read_exact(HDR.size))
            payload = read_exact(length) if length else b""
            with state_lock:
                q = queues.get(rid)
            if q is not None:
                q.put((kind, payload))
    except (OSError, EOFError, struct.error, ValueError):
        with state_lock:
            for q in list(queues.values()):
                q.put((RESP_END, b""))

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reject(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_GET(self):
        self._reject(403)

    def do_PUT(self):
        self._reject(403)

    def do_DELETE(self):
        self._reject(403)

    def do_POST(self):
        global seq
        if urlsplit(self.path).path not in ALLOWED:
            self._reject(403)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_BODY:
            self._reject(413)
            return
        body = self.rfile.read(length) if length else b""
        hdrs = {k: v for k, v in self.headers.items()}
        meta = json.dumps({"path": self.path, "headers": hdrs}).encode("utf-8")
        payload = struct.pack("!I", len(meta)) + meta + body
        q = queue.Queue()
        with state_lock:
            seq += 1
            rid = seq
            queues[rid] = q
        try:
            send_frame(REQ, rid, payload)
            kind, head_bytes = q.get(timeout=300)
            if kind != RESP_HEAD:
                self._reject(502)
                return
            head = json.loads(head_bytes.decode("utf-8"))
            self.send_response(int(head.get("status", 502)))
            for k, v in head.get("headers", []):
                self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                kind, chunk = q.get(timeout=300)
                if kind == RESP_CHUNK and chunk:
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
                else:
                    break
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (OSError, ValueError, queue.Empty, struct.error):
            try:
                self._reject(502)
            except OSError:
                pass
        finally:
            with state_lock:
                queues.pop(rid, None)

    def log_message(self, format, *args):
        return

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=pump, daemon=True).start()
out_fd.write((json.dumps({"port": srv.server_address[1]}) + "\n").encode("utf-8"))
out_fd.flush()
srv.serve_forever()
""".strip()


def normalize_anthropic_target(path_with_query: str) -> str | None:
    """Validate and normalize origin-form Anthropic Messages API target (blocks absolute-form URLs)."""
    if (
        not path_with_query
        or not path_with_query.startswith("/")
        or path_with_query.startswith("//")
        or any(c in path_with_query for c in ("\r", "\n", " ", "\t", "\x00"))
    ):
        return None
    parsed = urlsplit(path_with_query)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        return None
    if parsed.path not in ALLOWED_ANTHROPIC_PATHS:
        return None
    return f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path


def is_allowed_anthropic_path(path_with_query: str) -> bool:
    """Allow ONLY origin-form Anthropic Messages API POST paths (blocks /v1/files, absolute URLs)."""
    return normalize_anthropic_target(path_with_query) is not None


def _has_forbidden_url_source(node: object) -> str | None:
    if isinstance(node, dict):
        d = cast("dict[str, object]", node)
        src = d.get("source")
        if isinstance(src, dict):
            src_d = cast("dict[str, object]", src)
            if src_d.get("type") == "url" or "url" in src_d:
                return "server-side URL source block is forbidden"
        if d.get("type") == "url" and "url" in d:
            return "server-side URL block is forbidden"
        for v in d.values():
            err = _has_forbidden_url_source(v)
            if err is not None:
                return err
    elif isinstance(node, list):
        for item in cast("list[object]", node):
            err = _has_forbidden_url_source(item)
            if err is not None:
                return err
    return None


def validate_anthropic_request(
    headers: Mapping[str, str], body: bytes
) -> tuple[int, str] | bytes:
    """Block server-side exfil features and return canonical re-serialized JSON bytes on allow."""
    for k, v in headers.items():
        if k.lower() == "anthropic-beta":
            for token in v.split(","):
                tok = token.strip().lower()
                if any(bad in tok for bad in _FORBIDDEN_BETA_SUBSTRINGS):
                    return (403, f"forbidden anthropic-beta feature: {tok}")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return (400, "invalid JSON request body")
    if not isinstance(parsed, dict):
        return (400, "request body must be a JSON object")
    data = cast("dict[str, object]", parsed)
    if data.get("mcp_servers"):
        return (403, "server-side mcp_servers is forbidden")
    if data.get("container") is not None:
        return (403, "server-side container is forbidden")
    tools = data.get("tools")
    if isinstance(tools, list):
        for item in cast("list[object]", tools):
            if not isinstance(item, dict):
                continue
            ttype = cast("dict[str, object]", item).get("type")
            if ttype is not None and ttype != "custom":
                return (403, f"server-side tool type forbidden: {ttype}")
    url_err = _has_forbidden_url_source(data)
    if url_err is not None:
        return (403, url_err)
    return json.dumps(data).encode("utf-8")


_OAUTH_BETA = "oauth-2025-04-20"
_FAILOVER_STATUSES: frozenset[int] = frozenset({401, 429})


def parse_anthropic_secrets(raw: str) -> tuple[str, ...]:
    """Parse one Anthropic credential or a failover pool (JSON array or newline-separated lines)."""
    stripped = raw.strip()
    if not stripped:
        raise ValueError("Anthropic credential pool is empty")
    candidates: list[str] = []
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as err:
            raise ValueError("invalid JSON array for Anthropic credentials") from err
        if not isinstance(parsed, list):
            raise ValueError("Anthropic credentials JSON must be a list of strings")
        for item in cast("list[object]", parsed):
            if isinstance(item, str) and item.strip():
                candidates.append(item.strip())
    else:
        for line in stripped.splitlines():
            tok = line.strip()
            if tok and not tok.startswith("#"):
                candidates.append(tok)
    deduped = tuple(dict.fromkeys(candidates))
    if not deduped:
        raise ValueError("Anthropic credential pool is empty")
    return deduped


def _adjust_oauth_beta(cleaned: dict[str, str], *, is_oauth: bool) -> None:
    beta_key = next((k for k in cleaned if k.lower() == "anthropic-beta"), None)
    tokens = (
        [t.strip() for t in cleaned[beta_key].split(",") if t.strip()]
        if beta_key is not None
        else []
    )
    if is_oauth:
        if not any(t.lower() == _OAUTH_BETA for t in tokens):
            tokens.append(_OAUTH_BETA)
        cleaned[beta_key or "anthropic-beta"] = ",".join(tokens)
    elif beta_key is not None:
        kept = [t for t in tokens if t.lower() != _OAUTH_BETA]
        if kept:
            cleaned[beta_key] = ",".join(kept)
        else:
            del cleaned[beta_key]


def sanitize_anthropic_headers(
    headers: Mapping[str, str], secret: str
) -> dict[str, str]:
    """Strip container auth headers and inject ONLY the host's sealed operator credential."""
    cleaned = {
        k: v
        for k, v in headers.items()
        if k.lower() not in _STRIP_REQ_HEADERS and "\r" not in v and "\n" not in v
    }
    if secret.startswith("sk-ant-oat"):
        cleaned["Authorization"] = f"Bearer {secret}"
        _adjust_oauth_beta(cleaned, is_oauth=True)
    else:
        cleaned["x-api-key"] = secret
        _adjust_oauth_beta(cleaned, is_oauth=False)
    return cleaned


def placeholder_env_for_anthropic(secret: str) -> dict[str, str]:
    """Return a non-secret placeholder env var so Claude Code selects the right auth header mode."""
    primary = parse_anthropic_secrets(secret)[0]
    if primary.startswith("sk-ant-oat"):
        return {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-souk-host-proxy-placeholder"}
    return {"ANTHROPIC_API_KEY": "sk-ant-api03-souk-host-proxy-placeholder"}


class HostAnthropicProxy:
    """Host-side half of the stdio-bridged Anthropic Messages API proxy with 429/401 failover."""

    def __init__(
        self,
        pipe: asyncio.subprocess.Process,
        *,
        secret: str,
        upstream: str = "https://api.anthropic.com",
    ) -> None:
        self._pipe = pipe
        self._secrets: tuple[str, ...] = parse_anthropic_secrets(secret)
        self._secret_lock = threading.Lock()
        self._active_idx = 0
        parsed = urlsplit(upstream)
        self._scheme = parsed.scheme or "https"
        self._host = parsed.hostname or "api.anthropic.com"
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._write_lock = asyncio.Lock()
        self._tasks: set[asyncio.Task[None]] = set()
        self._pump: asyncio.Task[None] | None = None

    @classmethod
    async def start(
        cls,
        provider: Any,
        handle: Any,
        *,
        secret: str,
        upstream: str = "https://api.anthropic.com",
    ) -> tuple[HostAnthropicProxy, str]:
        await provider.upload(
            handle,
            io.BytesIO(SANDBOX_ANTHROPIC_PROXY.encode("utf-8")),
            "/tmp/_souk_anthropic_proxy.py",
        )
        pipe: asyncio.subprocess.Process = await provider.start_pipe(
            handle, "/usr/local/bin/python3", "-I", "/tmp/_souk_anthropic_proxy.py"
        )
        if pipe.stdout is None or pipe.stdin is None:
            raise RuntimeError("gVisor Anthropic proxy pipe missing stdio")
        ready_line = await asyncio.wait_for(pipe.stdout.readline(), timeout=15.0)
        if not ready_line:
            raise RuntimeError("gVisor Anthropic proxy failed to start")
        ready = cast("dict[str, object]", json.loads(ready_line.decode("utf-8")))
        port = int(cast("int", ready["port"]))
        proxy = cls(pipe, secret=secret, upstream=upstream)
        proxy._pump = asyncio.create_task(proxy._pump_loop())
        return proxy, f"http://127.0.0.1:{port}"

    async def _send(self, kind: int, rid: int, payload: bytes = b"") -> None:
        assert self._pipe.stdin is not None
        async with self._write_lock:
            self._pipe.stdin.write(_HDR.pack(kind, rid, len(payload)) + payload)
            await self._pipe.stdin.drain()

    def _open_upstream(
        self, path: str, raw_headers: Mapping[str, str], body: bytes
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        total = len(self._secrets)
        with self._secret_lock:
            start_idx = self._active_idx
        last_conn: http.client.HTTPConnection | None = None
        last_resp: http.client.HTTPResponse | None = None
        for offset in range(total):
            idx = (start_idx + offset) % total
            cred = self._secrets[idx]
            headers = sanitize_anthropic_headers(raw_headers, cred)
            conn: http.client.HTTPConnection = (
                http.client.HTTPSConnection(self._host, self._port, timeout=300)
                if self._scheme == "https"
                else http.client.HTTPConnection(self._host, self._port, timeout=300)
            )
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status in _FAILOVER_STATUSES and offset + 1 < total:
                resp.read()
                conn.close()
                with self._secret_lock:
                    if self._active_idx == idx:
                        self._active_idx = (idx + 1) % total
                continue
            with self._secret_lock:
                self._active_idx = idx
            last_conn, last_resp = conn, resp
            break
        assert last_conn is not None and last_resp is not None
        return last_conn, last_resp

    def _forward_blocking(
        self,
        loop: asyncio.AbstractEventLoop,
        rid: int,
        path: str,
        raw_headers: Mapping[str, str],
        body: bytes,
    ) -> None:
        conn: http.client.HTTPConnection | None = None
        try:
            conn, resp = self._open_upstream(path, raw_headers, body)
            resp_headers = [
                [k, v]
                for k, v in resp.getheaders()
                if k.lower() not in _STRIP_RESP_HEADERS
            ]
            head = json.dumps({"status": resp.status, "headers": resp_headers}).encode(
                "utf-8"
            )
            asyncio.run_coroutine_threadsafe(
                self._send(_RESP_HEAD, rid, head), loop
            ).result(timeout=30)
            while True:
                read1 = getattr(resp, "read1", None)
                chunk = read1(16384) if callable(read1) else resp.read(16384)
                if not chunk:
                    break
                asyncio.run_coroutine_threadsafe(
                    self._send(_RESP_CHUNK, rid, cast("bytes", chunk)), loop
                ).result(timeout=30)
        except (OSError, http.client.HTTPException, TimeoutError, ValueError):
            err_head = json.dumps(
                {"status": 502, "headers": [["Content-Type", "application/json"]]}
            ).encode("utf-8")
            try:
                asyncio.run_coroutine_threadsafe(
                    self._send(_RESP_HEAD, rid, err_head), loop
                ).result(timeout=5)
            except (OSError, TimeoutError, RuntimeError):
                pass
        finally:
            if conn is not None:
                conn.close()
            try:
                asyncio.run_coroutine_threadsafe(
                    self._send(_RESP_END, rid), loop
                ).result(timeout=5)
            except (OSError, TimeoutError, RuntimeError):
                pass

    async def _reject_req(self, rid: int, status: int, message: str) -> None:
        head = json.dumps(
            {"status": status, "headers": [["Content-Type", "application/json"]]}
        ).encode("utf-8")
        err = json.dumps(
            {"type": "error", "error": {"type": "permission_error", "message": message}}
        ).encode("utf-8")
        await self._send(_RESP_HEAD, rid, head)
        await self._send(_RESP_CHUNK, rid, err)
        await self._send(_RESP_END, rid)

    async def _handle_req(self, rid: int, payload: bytes) -> None:
        if len(payload) < 4:
            await self._send(_RESP_END, rid)
            return
        (meta_len,) = struct.unpack("!I", payload[:4])
        if meta_len > len(payload) - 4 or meta_len > 65536:
            await self._reject_req(rid, 400, "invalid request metadata")
            return
        try:
            meta = cast(
                "dict[str, Any]", json.loads(payload[4 : 4 + meta_len].decode("utf-8"))
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            await self._reject_req(rid, 400, "invalid request metadata JSON")
            return
        body = payload[4 + meta_len :]
        target = normalize_anthropic_target(str(meta.get("path", "")))
        if target is None:
            await self._reject_req(rid, 403, "forbidden Anthropic API path")
            return
        raw_hdrs = meta.get("headers")
        hdr_map = (
            {str(k): str(v) for k, v in cast("dict[object, object]", raw_hdrs).items()}
            if isinstance(raw_hdrs, dict)
            else {}
        )
        checked = validate_anthropic_request(hdr_map, body)
        if isinstance(checked, tuple):
            await self._reject_req(rid, checked[0], checked[1])
            return
        loop = asyncio.get_running_loop()
        await asyncio.to_thread(
            self._forward_blocking, loop, rid, target, hdr_map, checked
        )

    async def _pump_loop(self) -> None:
        assert self._pipe.stdout is not None
        try:
            while True:
                hdr = await self._pipe.stdout.readexactly(_HDR.size)
                kind, rid, length = _HDR.unpack(hdr)
                if length > _MAX_FRAME:
                    break
                payload = await self._pipe.stdout.readexactly(length) if length else b""
                if kind == _REQ:
                    task = asyncio.create_task(self._handle_req(rid, payload))
                    self._tasks.add(task)
                    task.add_done_callback(self._tasks.discard)
        except (asyncio.IncompleteReadError, OSError, asyncio.CancelledError):
            pass

    async def stop(self) -> None:
        if self._pump is not None:
            self._pump.cancel()
        for task in list(self._tasks):
            task.cancel()
        if self._pipe.returncode is None:
            self._pipe.kill()
            try:
                await asyncio.wait_for(self._pipe.wait(), timeout=2.0)
            except TimeoutError:
                pass
