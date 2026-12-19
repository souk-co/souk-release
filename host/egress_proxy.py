"""Domain-filtered HTTPS CONNECT proxy & Colab credential helper for gVisor runs.

Bridges HTTPS/WSS traffic for dynamic Google Colab runtime endpoints (`*.prod.r.colab.dev`)
over a `docker exec` stdio pipe so container iptables remain default-closed (`deny_out: 0.0.0.0/0`
with LOCAL/PRIVATE blocked) while allowing ONLY explicitly allowlisted public HTTPS hosts.
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Collection, Mapping

    from shapes import RunNetwork

    DialFn = Callable[
        [str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]
    ]

COLAB_KEY_NAME = "colab"
SANDBOX_HOME = "/tmp/_souk_home"
COLAB_CONTROL_HOSTS: tuple[str, ...] = (
    "colab.research.google.com",
    "colab.pa.googleapis.com",
    "oauth2.googleapis.com",
)
COLAB_RUNTIME_SUFFIXES: tuple[str, ...] = (".prod.r.colab.dev",)

_HEADER = struct.Struct("!BIH")
_OPEN = 1
_OPEN_OK = 2
_DATA = 3
_CLOSE = 4
_MAX_CHUNK = 32768
_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

# Pure-stdlib asyncio HTTP CONNECT proxy executed inside gVisor over start_pipe stdio.
SANDBOX_CONNECT_PROXY = r"""
import asyncio, json, os, struct, sys

HDR = struct.Struct("!BIH")
OPEN, OPEN_OK, DATA, CLOSE = 1, 2, 3, 4
MAX_CHUNK = 32768

async def main():
    loop = asyncio.get_running_loop()
    pin = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(pin), sys.stdin.buffer)
    out_fd = sys.stdout.buffer
    write_lock = asyncio.Lock()
    conns = {}
    pending = {}
    seq = 0

    async def send_frame(kind, cid, payload=b""):
        async with write_lock:
            out_fd.write(HDR.pack(kind, cid, len(payload)) + payload)
            out_fd.flush()

    async def read_exact(n):
        return await pin.readexactly(n)

    async def pump_from_host():
        try:
            while True:
                hdr = await read_exact(HDR.size)
                kind, cid, length = HDR.unpack(hdr)
                payload = await read_exact(length) if length else b""
                if kind == OPEN_OK:
                    fut = pending.pop(cid, None)
                    if fut and not fut.done():
                        fut.set_result(True)
                elif kind == DATA:
                    writer = conns.get(cid)
                    if writer is not None and not writer.is_closing():
                        writer.write(payload)
                        await writer.drain()
                elif kind == CLOSE:
                    fut = pending.pop(cid, None)
                    if fut is not None:
                        if not fut.done():
                            fut.set_result(False)
                    else:
                        writer = conns.pop(cid, None)
                        if writer is not None and not writer.is_closing():
                            writer.close()
        except (asyncio.IncompleteReadError, OSError):
            for fut in list(pending.values()):
                if not fut.done():
                    fut.set_result(False)
            for writer in list(conns.values()):
                if not writer.is_closing():
                    writer.close()

    async def handle_client(reader, writer):
        nonlocal seq
        cid = 0
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            first = raw.split(b"\r\n", 1)[0].decode("ascii", "replace")
            parts = first.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            target = parts[1].encode("ascii", "replace")
            seq += 1
            cid = seq
            fut = loop.create_future()
            pending[cid] = fut
            conns[cid] = writer
            await send_frame(OPEN, cid, target)
            allowed = await asyncio.wait_for(fut, timeout=20.0)
            if not allowed:
                conns.pop(cid, None)
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            while True:
                chunk = await reader.read(MAX_CHUNK)
                if not chunk:
                    break
                await send_frame(DATA, cid, chunk)
        except Exception:
            pass
        finally:
            pending.pop(cid, None)
            conns.pop(cid, None)
            if cid:
                try:
                    await send_frame(CLOSE, cid)
                except Exception:
                    pass
            if not writer.is_closing():
                writer.close()

    srv = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    out_fd.write((json.dumps({"port": port}) + "\n").encode("utf-8"))
    out_fd.flush()
    pump = asyncio.create_task(pump_from_host())
    async with srv:
        await pump

asyncio.run(main())
""".strip()


def colab_network_requested(network: RunNetwork | None) -> bool:
    """Return True when a run explicitly allows Google Colab control-plane egress."""
    if not network:
        return False
    allowed = {h.strip().lower() for h in network.get("allow_out", ())}
    return bool(allowed & {"colab.research.google.com", "colab.pa.googleapis.com"})


def _strip_colab_secrets(obj: Mapping[str, object]) -> dict[str, object]:
    """Build an access-token-only ADC dict (NEVER places refresh_token/client_secret in sandbox)."""
    out: dict[str, object] = {"type": "authorized_user"}
    token = obj.get("token") or obj.get("access_token")
    if isinstance(token, str) and token:
        out["token"] = token
    if isinstance(obj.get("expiry"), str) and obj["expiry"]:
        out["expiry"] = obj["expiry"]
    if isinstance(obj.get("scopes"), list):
        out["scopes"] = obj["scopes"]
    out["refresh_token"] = ""
    out["client_id"] = ""
    out["client_secret"] = ""
    return out


def _refresh_colab_token_host_side(obj: Mapping[str, object]) -> dict[str, object]:
    """Exchange a Colab OAuth refresh_token on the host for a short-lived access_token."""
    refresh = obj.get("refresh_token")
    cid = obj.get("client_id")
    csec = obj.get("client_secret")
    if not (
        isinstance(refresh, str)
        and refresh
        and isinstance(cid, str)
        and cid
        and isinstance(csec, str)
        and csec
    ):
        return _strip_colab_secrets(obj)
    token_uri = str(obj.get("token_uri") or "https://oauth2.googleapis.com/token")
    parsed_uri = urllib.parse.urlsplit(token_uri)
    if parsed_uri.scheme != "https" or parsed_uri.hostname != "oauth2.googleapis.com":
        raise ValueError("colab token_uri must use https://oauth2.googleapis.com")
    body = urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh,
            "client_id": cid,
            "client_secret": csec,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        token_uri,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        data = cast("dict[str, object]", json.loads(resp.read().decode("utf-8")))
    access = data.get("access_token")
    if not isinstance(access, str) or not access:
        raise ValueError("Google OAuth token refresh returned no access_token")
    raw_exp = data.get("expires_in", 3600)
    expires_in = int(cast(int, raw_exp)) if isinstance(raw_exp, (int, float)) else 3600
    expiry = (datetime.now(UTC) + timedelta(seconds=expires_in)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    minted = dict(obj)
    minted["token"] = access
    minted["expiry"] = expiry
    return _strip_colab_secrets(minted)


def colab_auth_for_secret(
    secret: str,
    *,
    home_dir: str = SANDBOX_HOME,
    refresh_host_side: bool = False,
) -> tuple[dict[str, str], dict[str, bytes]]:
    """Convert a sealed Colab OAuth / ADC JSON credential into sandbox env + home files.

    Never writes refresh_token or client_secret into the sandbox container. When
    refresh_host_side=True and a refresh_token is present, mints a short-lived
    access_token on the host so the long-lived refresh credential never enters gVisor.
    """
    raw = secret.strip()
    try:
        parsed = json.loads(raw)
    except ValueError as err:
        raise ValueError("colab credential must be a valid JSON object") from err
    if not isinstance(parsed, dict):
        raise ValueError("colab credential must be a JSON object")
    obj = cast("dict[str, object]", parsed)
    if not any(
        k in obj for k in ("refresh_token", "access_token", "token", "private_key")
    ):
        raise ValueError(
            "colab credential JSON must contain refresh_token, access_token, token, or private_key"
        )
    if refresh_host_side and obj.get("refresh_token"):
        try:
            adc = _refresh_colab_token_host_side(obj)
        except (urllib.error.URLError, OSError, ValueError):
            # Fall back to stripped access token if token is already valid or dummy in tests.
            adc = _strip_colab_secrets(obj)
    else:
        adc = _strip_colab_secrets(obj)
    adc_bytes = json.dumps(adc).encode("utf-8")
    return (
        {"GOOGLE_APPLICATION_CREDENTIALS": f"{home_dir}/.config/colab-cli/adc.json"},
        {
            ".config/colab-cli/adc.json": adc_bytes,
            ".config/colab-cli/token.json": adc_bytes,
        },
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_allowed_connect_target(
    host: str,
    port: int,
    exact_hosts: Collection[str],
    suffix_hosts: Collection[str],
) -> bool:
    """Strictly verify a CONNECT target against exact hosts and domain suffixes on port 443."""
    if port != 443:
        return False
    clean = host.strip().lower()
    if not clean or _is_ip_literal(clean) or not _HOST_RE.fullmatch(clean):
        return False
    exact = {h.strip().lower() for h in exact_hosts if h.strip()}
    if clean in exact:
        return True
    for raw_suffix in suffix_hosts:
        suffix = raw_suffix.strip().lower()
        if (
            suffix.startswith(".")
            and clean.endswith(suffix)
            and len(clean) > len(suffix)
        ):
            return True
    return False


def resolve_global_ip(host: str, port: int) -> str:
    """Resolve host and refuse any non-global address (blocks SSRF & DNS rebinding)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"no DNS records for {host}")
    validated: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        addr = ipaddress.ip_address(ip_str)
        if (
            not addr.is_global
            or addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            raise PermissionError(
                f"refused non-global destination IP for {host}: {ip_str}"
            )
        validated.append(ip_str)
    return validated[0]


async def _default_dial(
    host: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ip = await asyncio.to_thread(resolve_global_ip, host, port)
    return await asyncio.open_connection(ip, port)


def _parse_connect_target(raw: bytes) -> tuple[str, int] | None:
    text = raw.decode("ascii", "ignore").strip()
    if ":" not in text:
        return None
    host, _, port_str = text.rpartition(":")
    if not host or not port_str.isdigit():
        return None
    return host, int(port_str)


_MAX_FRAME = 256 * 1024
_MAX_CLIENT_HELLO = 16384 + 5


def extract_tls_client_hello_sni(data: bytes) -> tuple[str, str | None]:
    """Parse SNI host from a TLS ClientHello record: returns ('incomplete'|'invalid'|'ok', host)."""
    if len(data) < 5:
        return ("incomplete", None)
    if data[0] != 0x16 or data[1] != 0x03:
        return ("invalid", None)
    rec_len = int.from_bytes(data[3:5], "big")
    if rec_len < 42 or rec_len > 16384:
        return ("invalid", None)
    if len(data) < 5 + rec_len:
        return ("incomplete", None)
    rec = data[5 : 5 + rec_len]
    if rec[0] != 0x01:
        return ("invalid", None)
    hs_len = int.from_bytes(rec[1:4], "big")
    if 4 + hs_len > len(rec):
        return ("invalid", None)
    pos = 4 + 2 + 32  # handshake header + legacy_version + random
    end = 4 + hs_len
    if pos + 1 > end:
        return ("invalid", None)
    pos += 1 + rec[pos]  # session_id
    if pos + 2 > end:
        return ("invalid", None)
    pos += 2 + int.from_bytes(rec[pos : pos + 2], "big")  # cipher_suites
    if pos + 1 > end:
        return ("invalid", None)
    pos += 1 + rec[pos]  # compression_methods
    if pos + 2 > end:
        return ("invalid", None)
    ext_len = int.from_bytes(rec[pos : pos + 2], "big")
    pos += 2
    ext_end = pos + ext_len
    if ext_end > end:
        return ("invalid", None)
    while pos + 4 <= ext_end:
        etype = int.from_bytes(rec[pos : pos + 2], "big")
        elen = int.from_bytes(rec[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + elen > ext_end:
            return ("invalid", None)
        if etype == 0x0000 and elen >= 5:
            sni_list_len = int.from_bytes(rec[pos : pos + 2], "big")
            spos = pos + 2
            send = min(pos + 2 + sni_list_len, pos + elen)
            while spos + 3 <= send:
                ntype = rec[spos]
                nlen = int.from_bytes(rec[spos + 1 : spos + 3], "big")
                spos += 3
                if spos + nlen > send:
                    return ("invalid", None)
                if ntype == 0x00 and nlen > 0:
                    try:
                        host = rec[spos : spos + nlen].decode("ascii").strip().lower()
                    except UnicodeDecodeError:
                        return ("invalid", None)
                    return ("ok", host)
                spos += nlen
        pos += elen
    return ("invalid", None)


class HostConnectProxy:
    """Host-side half of the stdio-bridged domain- and SNI-pinned HTTPS CONNECT proxy."""

    def __init__(
        self,
        pipe: asyncio.subprocess.Process,
        *,
        exact_hosts: Collection[str],
        suffix_hosts: Collection[str],
        dial: DialFn | None = None,
    ) -> None:
        self._pipe = pipe
        self._exact = tuple(h.strip().lower() for h in exact_hosts if h.strip())
        self._suffixes = tuple(s.strip().lower() for s in suffix_hosts if s.strip())
        self._dial: DialFn = dial or _default_dial
        self._write_lock = asyncio.Lock()
        self._pending: dict[int, tuple[str, int, bytearray]] = {}
        self._dialing: dict[int, list[bytes]] = {}
        self._writers: dict[int, asyncio.StreamWriter] = {}
        self._readers: dict[int, asyncio.Task[None]] = {}
        self._open_tasks: set[asyncio.Task[None]] = set()
        self._pump: asyncio.Task[None] | None = None

    @classmethod
    async def start(
        cls,
        provider: Any,
        handle: Any,
        *,
        exact_hosts: Collection[str],
        suffix_hosts: Collection[str],
        dial: DialFn | None = None,
    ) -> tuple[HostConnectProxy, str]:
        await provider.upload(
            handle,
            io.BytesIO(SANDBOX_CONNECT_PROXY.encode("utf-8")),
            "/tmp/_souk_egress_proxy.py",
        )
        pipe: asyncio.subprocess.Process = await provider.start_pipe(
            handle, "/usr/local/bin/python3", "-I", "/tmp/_souk_egress_proxy.py"
        )
        if pipe.stdout is None or pipe.stdin is None:
            raise RuntimeError("gVisor egress proxy pipe missing stdio")
        ready_line = await asyncio.wait_for(pipe.stdout.readline(), timeout=15.0)
        if not ready_line:
            raise RuntimeError("gVisor egress proxy failed to start")
        ready = cast("dict[str, object]", json.loads(ready_line.decode("utf-8")))
        port = int(cast("int", ready["port"]))
        proxy = cls(pipe, exact_hosts=exact_hosts, suffix_hosts=suffix_hosts, dial=dial)
        proxy._pump = asyncio.create_task(proxy._pump_loop())
        return proxy, f"http://127.0.0.1:{port}"

    async def _send(self, kind: int, cid: int, payload: bytes = b"") -> None:
        assert self._pipe.stdin is not None
        async with self._write_lock:
            self._pipe.stdin.write(_HEADER.pack(kind, cid, len(payload)) + payload)
            await self._pipe.stdin.drain()

    async def _pump_upstream(self, cid: int, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                chunk = await reader.read(_MAX_CHUNK)
                if not chunk:
                    break
                await self._send(_DATA, cid, chunk)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            self._close_conn(cid)
            try:
                await self._send(_CLOSE, cid)
            except OSError:
                pass

    def _close_conn(self, cid: int) -> None:
        self._pending.pop(cid, None)
        self._dialing.pop(cid, None)
        writer = self._writers.pop(cid, None)
        if writer is not None and not writer.is_closing():
            writer.close()
        task = self._readers.pop(cid, None)
        if task is not None and task is not asyncio.current_task():
            task.cancel()

    async def _open_conn(self, cid: int, payload: bytes) -> None:
        parsed = _parse_connect_target(payload)
        if parsed is None:
            await self._send(_CLOSE, cid)
            return
        host, port = parsed
        if not is_allowed_connect_target(host, port, self._exact, self._suffixes):
            await self._send(_CLOSE, cid)
            return
        # Defer upstream dial until the TLS ClientHello proves SNI == CONNECT host.
        self._pending[cid] = (host.lower(), port, bytearray())
        await self._send(_OPEN_OK, cid)

    async def _dial_pinned(
        self, cid: int, host: str, port: int, initial: bytes
    ) -> None:
        try:
            reader, writer = await asyncio.wait_for(
                self._dial(host, port), timeout=15.0
            )
        except (OSError, PermissionError, TimeoutError):
            self._dialing.pop(cid, None)
            await self._send(_CLOSE, cid)
            return
        queued = self._dialing.pop(cid, None)
        if queued is None:
            writer.close()
            return
        self._writers[cid] = writer
        writer.write(initial)
        for extra in queued:
            writer.write(extra)
        try:
            await writer.drain()
        except OSError:
            self._close_conn(cid)
            await self._send(_CLOSE, cid)
            return
        self._readers[cid] = asyncio.create_task(self._pump_upstream(cid, reader))

    async def _handle_data(self, cid: int, payload: bytes) -> None:
        writer = self._writers.get(cid)
        if writer is not None:
            if not writer.is_closing():
                writer.write(payload)
                await writer.drain()
            return
        queued = self._dialing.get(cid)
        if queued is not None:
            queued.append(payload)
            return
        pending = self._pending.get(cid)
        if pending is None:
            return
        host, port, buf = pending
        buf.extend(payload)
        if len(buf) > _MAX_CLIENT_HELLO:
            self._pending.pop(cid, None)
            await self._send(_CLOSE, cid)
            return
        status, sni = extract_tls_client_hello_sni(bytes(buf))
        if status == "incomplete":
            return
        self._pending.pop(cid, None)
        if status != "ok" or sni != host:
            await self._send(_CLOSE, cid)
            return
        self._dialing[cid] = []
        task = asyncio.create_task(self._dial_pinned(cid, host, port, bytes(buf)))
        self._open_tasks.add(task)
        task.add_done_callback(self._open_tasks.discard)

    async def _pump_loop(self) -> None:
        assert self._pipe.stdout is not None
        try:
            while True:
                hdr = await self._pipe.stdout.readexactly(_HEADER.size)
                kind, cid, length = _HEADER.unpack(hdr)
                if length > _MAX_FRAME:
                    break
                payload = await self._pipe.stdout.readexactly(length) if length else b""
                if kind == _OPEN:
                    await self._open_conn(cid, payload)
                elif kind == _DATA:
                    await self._handle_data(cid, payload)
                elif kind == _CLOSE:
                    self._close_conn(cid)
        except (asyncio.IncompleteReadError, OSError, asyncio.CancelledError):
            pass

    async def stop(self) -> None:
        if self._pump is not None:
            self._pump.cancel()
        for task in list(self._open_tasks):
            task.cancel()
        self._pending.clear()
        self._dialing.clear()
        for cid in list(self._writers):
            self._close_conn(cid)
        if self._pipe.returncode is None:
            self._pipe.kill()
            try:
                await asyncio.wait_for(self._pipe.wait(), timeout=2.0)
            except TimeoutError:
                pass
