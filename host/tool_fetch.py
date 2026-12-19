"""HTTPS requests a program tool makes through fetch(); the host makes them, outside the sandbox.

A request goes only to a host both the tool's network and its run's allow_out (when the
run denies 0.0.0.0/0) name, over HTTPS on port 443, to public addresses. The connection
goes to the address that was checked, so DNS cannot move it afterwards.
"""

import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urljoin, urlsplit

from sandbox import OVERSIZED_FETCH

if TYPE_CHECKING:
    from shapes import FetchResponse

METHODS = ("GET", "POST")
REDIRECTS = 5
URL_LIMIT = 8 << 10
HEADER_LIMIT = 8 << 10
BODY_LIMIT = 64 << 10
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# The host frames the request itself; a tool setting these could smuggle a second one.
FRAMING = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "expect",
}
CREDENTIALS = {"authorization", "cookie"}
# Some edges answer 403 to a request with no User-Agent (IBKR's, 25 Nov): every request
# names one.
USER_AGENT = "souk"
# The headers a Souk's key may go in. A free choice could name one a listed server echoes
# back, in a redirect or a page, to the program.
AUTH_HEADERS = {"authorization", "x-api-key", "api-key", "x-goog-api-key"}
NAT64 = ipaddress.ip_network("64:ff9b::/96")
IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
TOO_LARGE = (
    f"a request is at most {URL_LIMIT >> 10} KiB of URL, {HEADER_LIMIT >> 10} KiB of"
    f" headers and {BODY_LIMIT >> 10} KiB of body"
)


class Refused(ValueError):
    """The request breaks the Souk's network rule; nothing was sent."""


def left(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def matches(host: str, rules: Iterable[str]) -> bool:
    """Exact host, or *.domain for its subdomains: the same rule the run's web tools use."""
    return any(
        host.endswith(rule[1:]) if rule.startswith("*.") else host == rule
        for rule in rules
    )


def resolve(host: str, port: int) -> list[str]:
    """IPv4 only: the host's containers have no IPv6 route, and an IPv6 address sorts first."""
    return sorted(
        {
            str(row[4][0])
            for row in socket.getaddrinfo(
                host, port, socket.AF_INET, socket.SOCK_STREAM
            )
        }
    )


def resolve_by(host: str, port: int, deadline: float) -> list[str]:
    """getaddrinfo has no timeout of its own: wait for it only until the deadline."""
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["addresses"] = resolve(host, port)
        except OSError as error:
            box["error"] = error

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(left(deadline))
    if worker.is_alive():
        raise TimeoutError
    if "error" in box:
        raise box["error"]
    return box["addresses"]


def sink(host: str) -> tuple[str, int] | None:
    """SOUK_ENV=preview sends X's API to the fake X at SOUK_X_SINK (host:port), never to X."""
    if host != "api.x.com" or os.environ.get("SOUK_ENV") != "preview":
        return None
    name, port = os.environ["SOUK_X_SINK"].rsplit(":", 1)
    return name, int(port)


def send(
    host: str,
    address: str,
    port: int,
    method: str,
    target: str,
    headers: Mapping[str, str],
    body: str | bytes | None,
    limit: int,
    deadline: float,
) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS exchange with the address already checked; reads at most limit + 1 bytes.
    A watchdog shuts the socket at the deadline, so no phase can trickle past it."""
    sunk = sink(host)

    class Pinned(http.client.HTTPConnection):
        def connect(self) -> None:
            raw = socket.create_connection(sunk or (address, port), left(deadline))
            self.sock = (
                raw
                if sunk
                else ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            )

    connection = Pinned(host, port, timeout=left(deadline))

    def stop() -> None:
        try:
            if connection.sock is not None:
                socket.socket.shutdown(connection.sock, socket.SHUT_RDWR)
        except OSError:
            pass

    watchdog = threading.Timer(left(deadline), stop)
    watchdog.daemon = True
    watchdog.start()
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        data = b""
        while len(data) <= limit:
            left(deadline)
            chunk = response.read1(1 << 16)
            if not chunk:
                break
            data += chunk
        left(deadline)
        return response.status, dict(response.getheaders()), data
    finally:
        watchdog.cancel()
        connection.close()


def public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        if ip.is_site_local or ip.is_multicast:
            return False
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ip = ip.sixtofour
        elif ip in NAT64 or ip in IPV4_COMPATIBLE:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def summary(request: object) -> dict[str, object]:
    """What the log keeps of a request: never its body or headers."""
    if not isinstance(request, dict):
        return {}
    req = cast("dict[object, object]", request)
    url, method, body = req.get("url"), req.get("method"), req.get("body")
    return dict(
        method=method if method in METHODS else None,
        url=url if isinstance(url, str) and len(url) <= URL_LIMIT else None,
        body_bytes=len(body.encode())
        if isinstance(body, str)
        else len(body)
        if isinstance(body, bytes)
        else 0,
    )


def checked(
    request: object, body_limit: int = BODY_LIMIT
) -> tuple[str, str, dict[str, str], str | bytes | None]:
    if request == OVERSIZED_FETCH:
        raise Refused(TOO_LARGE)
    if not isinstance(request, dict):
        raise Refused("fetch takes a URL")
    req = cast("dict[object, object]", request)
    url, method = req.get("url"), req.get("method")
    raw_headers, body = req.get("headers"), req.get("body")
    if (
        not isinstance(url, str)
        or not isinstance(method, str)
        or method not in METHODS
        or not isinstance(raw_headers, dict)
    ):
        raise Refused(
            "fetch takes a URL, method GET or POST, text headers and a text body"
        )
    header_map = cast("dict[object, object]", raw_headers)
    if not all(isinstance(v, str) for v in (*header_map, *header_map.values())) or not (
        body is None or isinstance(body, (str, bytes))
    ):
        raise Refused(
            "fetch takes a URL, method GET or POST, text headers and a text body"
        )
    headers = cast("dict[str, str]", header_map)
    if (
        len(url.encode()) > URL_LIMIT
        or sum(len(k.encode()) + len(v.encode()) + 4 for k, v in headers.items())
        > HEADER_LIMIT
        or (
            body is not None
            and len(body if isinstance(body, bytes) else body.encode()) > body_limit
        )
    ):
        raise Refused(TOO_LARGE)
    for name, value in headers.items():
        if not TOKEN.fullmatch(name) or any(c in value for c in "\r\n\0"):
            raise Refused("header names are tokens and values are one line")
        if name.lower() in FRAMING:
            raise Refused(f"fetch sets {name} itself")
    return url, method, dict(headers), body


def fetch(
    request: object,
    rules: "Mapping[str, Sequence[str]]",
    limit: int,
    deadline: float,
    secret: "tuple[str, str] | None" = None,
    body_limit: int = BODY_LIMIT,
    redirects: int = REDIRECTS,
) -> "FetchResponse":
    """Make one tool request by the deadline; each named list in rules must allow every
    host it reaches. secret, a (header, value) pair, is added here to the first request
    only, never to a redirect: the tool never sees it. A host kit may send a bytes body
    over a larger body_limit, and follow fewer redirects; a program's requests are JSON,
    so always text."""
    url, method, headers, body = checked(request, body_limit)
    if "user-agent" not in {k.lower() for k in headers}:
        headers = {"User-Agent": USER_AGENT, **headers}
    if secret and secret[0].lower() in {k.lower() for k in headers}:
        raise Refused(f"fetch sets {secret[0]} itself, from this Souk's key")
    previous = None
    named = ""
    for _ in range(redirects + 1):
        if len(url.encode()) > URL_LIMIT:
            raise Refused(TOO_LARGE)
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        if parts.scheme != "https" or not host:
            raise Refused(f"https URLs only, not {parts.scheme or 'none'}")
        try:
            port = parts.port
        except ValueError:
            port = -1
        if port not in (None, 443):
            raise Refused("port 443 only")
        # A redirect's target is the server's text, which can carry what it was sent: no
        # message names it.
        named = host if previous is None else "a redirect's host"
        for name, allowed in rules.items():
            if not matches(host, allowed):
                raise Refused(
                    f"{host} is not in {name}"
                    if previous is None
                    else "a redirect left the tool's listed hosts"
                )
        if previous is not None and host != previous:
            if body is not None:
                raise Refused(
                    "a redirect to another host would send the body there too"
                )
            headers = {k: v for k, v in headers.items() if k.lower() not in CREDENTIALS}
        try:
            addresses = resolve_by(host, 443, deadline)
        except TimeoutError:
            raise ValueError("fetch failed: over the call's time limit") from None
        except OSError:
            raise Refused(f"{named} does not resolve") from None
        if not addresses or not all(public(a) for a in addresses):
            raise Refused(f"{named} resolves to a private address")
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        sent = headers
        if secret and previous is None:
            sent = headers | {secret[0]: secret[1]}
        try:
            status, received, data = send(
                host, addresses[0], 443, method, target, sent, body, limit, deadline
            )
        except TimeoutError:
            raise ValueError("fetch failed: over the call's time limit") from None
        except (OSError, ValueError, http.client.HTTPException) as error:
            if time.monotonic() >= deadline:  # the watchdog shut the socket
                raise ValueError("fetch failed: over the call's time limit") from None
            raise ValueError(f"fetch failed: {named}: {type(error).__name__}") from None
        if len(data) > limit:
            raise ValueError(
                f"fetch failed: the response from {named} exceeds {limit >> 10} KiB"
            )
        lower = {k.lower(): v for k, v in received.items()}
        if status in (301, 302, 303, 307, 308) and lower.get("location"):
            url, previous = urljoin(url, lower["location"]), host
            if status not in (307, 308):
                method, body = "GET", None
            continue
        return {
            "status": status,
            "content_type": lower.get("content-type", ""),
            "text": data.decode(errors="replace"),
        }
    raise ValueError(
        f"fetch failed: {named} redirected"
        if not redirects
        else f"fetch failed: more than {redirects} redirects"
    )
