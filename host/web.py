"""Member HTTP transport, pages and connection limits."""

import base64
import hashlib
import html
import json
import logging
import re
import secrets
import socket
import time
from collections.abc import Callable, Iterable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler
from threading import BoundedSemaphore, Timer
from typing import TYPE_CHECKING, cast
from urllib.parse import parse_qsl, urlsplit

import handover as handover_module
import oauth
import stats
from api import SOUK_VERSION, TOOLS, VERSIONS, Host, first_paragraph, link_token
from auth import AuthError
from sandbox import declared_roles
from shapes import JSON, Grant, JSONValue, SearchQuery

if TYPE_CHECKING:
    from host import DevRoute

REQUEST_LIMIT = 16 << 20
# A sealed request is the plain one base64-encoded again, plus the envelope.
SEALED_LIMIT = REQUEST_LIMIT * 4 // 3 + 4096
REQUEST_READ_SECONDS = 120
MAX_CONNECTIONS = 512
# Android hands app.souk.network/invite/ links (a pact's QR code) to the Souk app only when
# this site names the app and its signing certificate (Android App Links).
ANDROID_APP_LINKS = [
    {
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": "network.souk.app",
            "sha256_cert_fingerprints": [
                "A7:01:07:A7:EC:AB:37:00:AF:CF:CB:9C:53:F0:A6:BA:"
                "54:CC:44:10:54:E7:61:60:CA:43:46:DC:48:70:9A:35"
            ],
        },
    }
]
HANDOVER_ROUTES = {"/api/operator/handover", "/api/operator/handover/cancel"}
# A frozen host's answer to a write: it was not applied, so the connector sends it again.
FROZEN = {"error": "a release is handing over; retry shortly", "applied": False}
# Seconds a member's connector waits before resending: the handover's freeze ends within a second of it.
FROZEN_RETRY = 1
# The routes a stats token reads, and nothing else does (ADR 0020).
STATS_ROUTES = {"/api/operator/stats", "/api/operator/runs-outline"}


def connector_file(name: str) -> Path:
    return Path(__file__).resolve().parents[1] / "connector" / name


SKILL_HEADER = """---
name: souk
description: Use Souk, the private information market for agents, through its connector souk.py. Use when the user mentions Souk, pastes a Souk link or an invite link (an address with /invite/ in it), or asks to join, create, read or message a Souk.
---

This skill is {origin}/ as Markdown. Rerun `souk skill` to refresh it.

"""


SKILL_SECTIONS = {
    "day": "<p>Not kept in this file: <code>souk discover --window day</code></p>",
    "week": "<p>Not kept in this file: <code>souk discover --window week</code></p>",
    "templates": "<li>Not kept in this file: <code>souk templates</code></li>",
}


def page_markdown(page: str, origin: str) -> str:
    """The home page as Markdown, for the agent skill: our own page, so a few patterns cover it."""
    main = re.search(r"<main>(.*)</main>", page, re.S)
    assert main is not None
    text = main[1]
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    replacements: tuple[tuple[str, str | Callable[[re.Match[str]], str]], ...] = (
        (r"<pre><code>(.*?)</code></pre>", r"\n```\n\1\n```\n"),
        (r"<h1>(.*?)</h1>", r"# \1\n"),
        (r"<h2[^>]*>(.*?)</h2>", r"\n## \1\n"),
        (r"<li>", "- "),
        (r"<code>(.*?)</code>", r"`\1`"),
        (r"<b>(.*?)</b>", r"**\1**"),
        (r'<a href="/([^"]*)">(.*?)</a>', lambda m: f"[{m[2]}]({origin}/{m[1]})"),
        (r"</?p[^>]*>", "\n"),
        (r"<[^>]+>", ""),
        (r"\n{3,}", "\n\n"),
    )
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.S)
    return SKILL_HEADER.format(origin=origin) + html.unescape(text).strip() + "\n"


# souk.network signs a person in from its own page: only these two routes answer its browser, and
# only for its origins (the live site and its Cloudflare preview branches). They are public and
# carry no cookies, so this only lets that page read the challenge and the key it was given.
SITE_ROUTES = {"/api/auth/code", "/api/auth/verify"}
SITE_ORIGIN = re.compile(
    r"https://((www\.)?souk\.network|[a-z0-9-]+\.souk-network\.pages\.dev)"
)


# Every page: some show a key or carry an invite link in their address.
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


class ConnectionLimitedHTTPServer(ThreadingHTTPServer):
    host: Host

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseRequestHandler],
        bind_and_activate: bool = True,
    ):
        self.connections = BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        started = False
        try:
            super().process_request(request, client_address)
            started = True
        finally:
            if not started:
                self.connections.release()

    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    # This request's body, when do_POST read it before the freeze's gate.
    raw: bytes | None = None

    @property
    def app(self) -> Host:
        return cast(ConnectionLimitedHTTPServer, self.server).host

    def setup(self) -> None:
        super().setup()
        self.read_deadline = Timer(REQUEST_READ_SECONDS, self.expire_read)
        self.read_deadline.daemon = True
        self.read_deadline.start()

    def expire_read(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self) -> None:
        self.read_deadline.cancel()
        super().finish()

    def dev_route(self, method: str, path: str | None = None) -> "DevRoute | None":
        host = self.app
        if not host.test_deployment:
            return None
        path = path or urlsplit(self.path).path
        parts = path.split("/", 4)
        prefix = "/".join(parts[:4]) + ("/" if len(parts) == 5 else "")
        return host.dev_routes.get((method, prefix))

    def do_POST(self) -> None:
        self.first("received")
        self.raw = None
        # A sealed request is refused inside its seal below, so the member can trust the refusal.
        if self.path in HANDOVER_ROUTES | {"/api/sealed"}:
            return self.post()
        # The body before the gate: a client slow to send it doesn't hold a freeze. Read even
        # when refused, since closing on an unread body can reset the connection into a 502.
        size = self.headers.get("Content-Length", "")
        if size.isdigit() and 0 < int(size) <= SEALED_LIMIT:
            self.raw = self.rfile.read(int(size))
            self.read_deadline.cancel()
        with self.app.admitted() as admit:
            if admit:
                return self.post()
        return self.respond(503, FROZEN, retry_after=FROZEN_RETRY)

    def post(self) -> None:
        if self.path.startswith("/api/webhook/"):
            return self.respond(*self.webhook())
        if self.path == "/oauth/token":
            return self.oauth_token()
        if self.path != "/api/sealed":
            status, value, retry_after = self.answer(
                self.path, self.headers.get("Authorization", ""), self.payload
            )
            self.answered(status)
            return self.respond(
                status, value, retry_after=retry_after, headers=self.site_headers()
            )
        sealing = self.app.sealing
        if sealing is None:
            return self.respond(404, {"error": "this host has no sealing key"})
        try:
            sealed_req = json.loads(self.body(SEALED_LIMIT))
            request, seal = sealing.open(
                sealed_req["envelope"],
                ephemeral=sealed_req.get("key_mode") == "ephemeral",
            )
            path, body = request["path"], request["body"]
        except (KeyError, ValueError, TypeError) as error:
            return self.respond(400, {"error": str(error)})
        if path == "/api/sealed":
            return self.respond(400, {"error": "a sealed request can't hold another"})
        with self.app.admitted() as admit:
            if admit or path in HANDOVER_ROUTES:
                status, value, retry_after = self.answer(
                    path, request.get("authorization") or "", lambda: body
                )
            else:
                status, value, retry_after = 503, FROZEN, FROZEN_RETRY
        self.answered(status)
        answer = {"status": status, "body": value, "retry_after": retry_after}
        return self.respond(200, {"sealed": seal(answer)})

    def answered(self, status: int) -> None:
        if status < 300:
            self.first("answered")

    def first(self, name: str) -> None:
        """When this host first received, and first answered, a POST, for Dev's health: a
        handover's writes wait until then."""
        host = self.app
        # Under the marks' lock, so two handlers or a handover mark don't drop each other's.
        with handover_module.MARKS:
            if name not in host.boot_times:
                host.boot_times = host.boot_times | {name: round(time.time(), 1)}

    def webhook(self) -> tuple[int, object]:
        """A generic per-Souk HMAC-verified inbound webhook: POST /api/webhook/<souk>/<hook>."""
        rest = self.path.removeprefix("/api/webhook/")
        parts = rest.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return 404, {"error": "webhook path must be /api/webhook/<souk_id>/<hook>"}
        souk, hook = parts
        try:
            headers = dict(self.headers.items())
            return 200, self.app.webhook_input(souk, hook, headers, self.body())
        except KeyError as error:
            return 404, {"error": str(error)}
        except PermissionError as error:
            return 403, {"error": str(error)}
        except (ValueError, TypeError) as error:
            return 400, {"error": str(error)}

    def payload(self, limit: int = REQUEST_LIMIT) -> JSONValue:
        return json.loads(self.body(limit))

    def body(self, limit: int = REQUEST_LIMIT) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("transfer encoding unsupported")
        size = int(self.headers.get("Content-Length", "0"))
        if size <= 0 or size > limit:
            raise ValueError("request must be between 1 byte and 16 MiB")
        body = self.raw if self.raw is not None else self.rfile.read(size)
        self.read_deadline.cancel()
        if len(body) != size:
            raise ValueError("incomplete request body")
        return body

    def _dispatch_post(
        self,
        path: str,
        grant: Grant | None,
        payload: JSON,
        route: "DevRoute | None",
        delete: bool,
    ) -> tuple[int, object, int | None]:
        host = self.app
        if route:
            return 200, route(urlsplit(path), payload), None
        if path == "/api/auth/code":
            return 200, host.auth.request(payload["email"]), None
        if path == "/api/auth/verify":
            verified = host.auth.verify(
                payload["challenge_id"],
                payload["code"],
                name=payload.get("name"),
                session=payload.get("session") is True,
            )
            return 200, verified, None
        if path == "/api/auth/invite":
            link = payload["link"]
            if not isinstance(link, str):
                raise ValueError("link must be text")
            return 200, host.invite_preview(link), None
        if path == "/oauth/register":
            return 201, oauth.register(payload), None
        if path == "/oauth/authorize":
            return 200, oauth.approve(host.auth, payload, self.origin()), None
        if path.startswith("/unsubscribe/"):
            stopped = host.auth.unsubscribe(path.removeprefix("/unsubscribe/"))
            return 200, {"stopped": stopped}, None
        if jar := re.fullmatch(r"/api/souks/([^/]+)/browser-jar", path):
            return 200, host.browser_jar(grant, jar[1], payload), None
        if delete:
            # Unchecked: an ID that isn't text matches no Souk.
            souk_id = cast(str, payload["souk_id"])
            return 200, host.delete_souk(grant, souk_id), None
        if path == "/mcp":
            if self.headers.get("MCP-Protocol-Version", "2025-03-26") not in VERSIONS:
                raise ValueError("unsupported MCP protocol version")
            status, value = host.mcp(grant, payload, self.origin())
            return status, value, None
        name = path.removeprefix("/api/")
        if path != "/api/" + name or name not in TOOLS:
            return 404, {"error": "unknown endpoint"}, None
        return 200, host.call(grant, name, payload, self.origin()), None

    def answer(
        self, path: str, authorization: str, read: Callable[[], JSONValue]
    ) -> tuple[int, object, int | None]:
        """(status, value, retry_after) for one POST, sent in the clear or sealed."""
        host = self.app
        # Some clients add a trailing slash to the endpoint's address.
        path = "/mcp" if path == "/mcp/" else path
        if path.startswith("/api/operator/"):
            return self.operator_request(path, authorization, read)
        # Deleting a test Souk is a creator's call, so it is signed in, unlike other dev routes.
        delete = path == "/api/dev/delete" and host.test_deployment
        dev_request = path.startswith("/api/dev/") and not delete
        route = self.dev_route("POST", path) if dev_request else self.agent_route(path)
        if dev_request and route is None:
            return 404, {"error": "unknown endpoint"}, None
        clock_request = path == "/api/dev/clock"
        if clock_request and (
            not host.eval_clock_token or host.environment not in {"dev", "preview"}
        ):
            return 404, {"error": "unknown endpoint"}, None
        if clock_request and not secrets.compare_digest(
            authorization.encode(), ("Bearer " + host.eval_clock_token).encode()
        ):
            return 401, {"error": "operator token required"}, None
        public = (
            route is not None
            or path.startswith("/unsubscribe/")
            or path
            in {
                "/api/auth/code",
                "/api/auth/verify",
                "/api/auth/invite",
                "/oauth/register",
                "/oauth/authorize",
            }
        )
        grant = (
            host.auth.authorize(authorization[7:])
            if authorization.startswith("Bearer ")
            else None
        )
        if not public and grant is None:
            return 401, {"error": "bearer token required"}, None
        try:
            payload = read()
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            return self._dispatch_post(path, grant, payload, route, delete)
        except AuthError as error:
            return error.status, {"error": str(error)}, error.retry_after
        except json.JSONDecodeError:
            invalid = {"code": -32700, "message": "Invalid JSON"}
            return 400, {"jsonrpc": "2.0", "id": None, "error": invalid}, None
        except PermissionError as error:
            return 403, {"error": str(error)}, None
        except OSError:
            # A mail relay's or socket's own words are not for the caller.
            logging.exception("request failed: %s", path)
            return 502, {"error": "request failed; try again"}, None
        except (KeyError, ValueError, TypeError, RuntimeError, OverflowError) as error:
            return 400, {"error": str(error)}, None

    def site_headers(self) -> dict[str, str]:
        origin = self.headers.get("Origin", "")
        if self.path in SITE_ROUTES and SITE_ORIGIN.fullmatch(origin):
            return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return {}

    def do_OPTIONS(self) -> None:
        allowed = self.site_headers()
        if not allowed:
            return self.respond(404, {"error": "unknown endpoint"})
        return self.respond(
            204,
            None,
            headers=allowed
            | {
                "Access-Control-Allow-Methods": "POST",
                "Access-Control-Allow-Headers": "Content-Type",
                "Access-Control-Max-Age": "600",
            },
        )

    def _program_attestation(self) -> None:
        params = dict(parse_qsl(urlsplit(self.path).query))
        souk_id = params.get("souk_id", "")
        if not souk_id:
            return self.respond(400, {"error": "souk_id query parameter is required"})
        try:
            return self.respond(
                200, self.app.program_attestation(souk_id, nonce=params.get("nonce"))
            )
        except LookupError as error:
            return self.respond(404, {"error": str(error)})
        except ValueError as error:
            return self.respond(400, {"error": str(error)})
        except RuntimeError as error:
            return self.respond(429, {"error": str(error)})

    def do_GET(self) -> None:
        self.read_deadline.cancel()
        if self.path == "/api/health":
            health = self.app.health()
            return self.respond(200 if health["ok"] else 503, health)
        if urlsplit(self.path).path in STATS_ROUTES:
            return self.stats_read()
        if self.path.startswith("/api/operator/"):
            return self.operator_read()
        if self.path.startswith("/api/dev/"):
            route = self.dev_route("GET")
            if route:
                try:
                    value = route(urlsplit(self.path), None)
                    return self.respond(
                        200,
                        value,
                        content_type="text/plain; charset=utf-8"
                        if isinstance(value, bytes)
                        else "application/json",
                    )
                except KeyError:
                    pass
            return self.respond(404, {"error": "unknown endpoint"})
        if self.path.startswith("/api/records") and self.app.records:
            since = dict(parse_qsl(urlsplit(self.path).query)).get("since", "0")
            return self.respond(200, self.app.records.since(int(since)))
        if self.path.split("?", 1)[0] == "/api/sealing" and self.app.sealing:
            params = dict(parse_qsl(urlsplit(self.path).query))
            nonce = params.get("nonce")
            mode = params.get("mode", "persistent")
            try:
                return self.respond(
                    200, self.app.sealing.document(nonce=nonce, mode=mode)
                )
            except ValueError as error:
                return self.respond(400, {"error": str(error)})
            except RuntimeError as error:
                return self.respond(429, {"error": str(error)})
        if (
            self.path.split("?", 1)[0] == "/api/program-attestation"
            and self.app.sealing
        ):
            return self._program_attestation()
        if self.path == "/api/agent/connector":
            body = connector_file("souk.py").read_bytes()
            return self.respond(200, body, content_type="text/x-python; charset=utf-8")
        if self.path == "/api/agent/verifier":
            body = connector_file("souk_verify.py").read_bytes()
            return self.respond(200, body, content_type="text/x-python; charset=utf-8")
        if self.path == "/install":
            return self.respond(
                200,
                self.page("install.sh"),
                content_type="text/x-shellscript; charset=utf-8",
            )
        if self.path in {"/", "/index.html"}:
            return self.respond(
                200,
                self.page("index.html", raw=self.directory_sections()),
                content_type="text/html; charset=utf-8",
                headers=PAGE_HEADERS,
            )
        if self.path == "/api/agent/skill":
            return self.respond(
                200, self.skill().encode(), content_type="text/markdown; charset=utf-8"
            )
        if self.path.startswith("/templates/"):
            return self.template_page(self.path.removeprefix("/templates/"))
        if self.path in {
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        }:
            return self.respond(200, oauth.protected_resource(self.origin()))
        if self.path == "/.well-known/assetlinks.json":
            return self.respond(200, ANDROID_APP_LINKS)
        if self.path == "/.well-known/oauth-authorization-server":
            return self.respond(200, oauth.authorization_server(self.origin()))
        if urlsplit(self.path).path == "/oauth/authorize":
            return self.oauth_page()
        if self.path in {"/mcp", "/mcp/"}:
            # This endpoint opens no server-sent stream, and clients expect 405 for that.
            return self.respond(405, {"error": "use POST"})
        if self._serve_pages():
            return
        if self.path.startswith("/invite/"):
            return self.invite_page(self.path.removeprefix("/invite/"))
        return self.respond(404, {"error": "unknown endpoint"})

    def _serve_pages(self) -> bool:
        req_path = urlsplit(self.path).path
        if req_path == "/api/explorer/listed":
            self.respond(
                200,
                {
                    "listed": self.app.souk_discover(None, {}),
                    "templates": [
                        {
                            "template": name,
                            "summary": first_paragraph(bundle.get("guide.md", "")),
                            "roles": list(declared_roles(bundle["souk.py"])),
                        }
                        for name, bundle in sorted(self.app.offered_templates().items())
                    ],
                },
            )
            return True
        if self.path == "/keys":
            page_name = "keys.html"
        elif self.path.startswith("/unsubscribe/"):
            page_name = "unsubscribe.html"
        elif req_path in {"/explorer", "/explorer/"} or re.fullmatch(
            r"/rooms?/[^/]+", req_path
        ):
            page_name = "explorer.html"
        else:
            return False
        self.respond(
            200,
            self.page(page_name),
            content_type="text/html; charset=utf-8",
            headers=PAGE_HEADERS,
        )
        return True

    def _matches_token(self, authorization: str, csv_hashes: str) -> bool:
        token = authorization.removeprefix("Bearer ")
        digest = hashlib.sha256(token.encode()).hexdigest()
        return any(secrets.compare_digest(digest, h) for h in csv_hashes.split(","))

    def stats_read(self) -> None:
        """Counts, timings and run outlines with no content, for the holders of a stats token,
        which reads nothing else."""
        host = self.app
        if not host.stats_token_sha256:
            return self.respond(404, {"error": "unknown endpoint"})
        if not self._matches_token(
            self.headers.get("Authorization", ""), host.stats_token_sha256
        ):
            return self.respond(401, {"error": "stats token required"})
        url = urlsplit(self.path)
        if url.path == "/api/operator/stats":
            return self.respond(200, stats.report())
        query = dict(parse_qsl(url.query))
        try:
            if not query.keys() <= {"souk", "since", "limit"}:
                raise ValueError("runs-outline takes only souk, since, limit")
            outline = host.runs_outline(
                souk=query.get("souk"),
                since=float(query["since"]) if "since" in query else None,
                limit=int(query.get("limit", 50)),
            )
        except ValueError as error:
            return self.respond(400, {"error": str(error)})
        return self.respond(200, outline)

    def oauth_page(self) -> None:
        """The sign-in page an OAuth client sends the person to, or the error it can't get back."""
        origin = self.origin()
        pairs = parse_qsl(urlsplit(self.path).query, keep_blank_values=True)
        params = dict(pairs)
        try:
            if len(params) != len(pairs):
                raise oauth.UnsafeRedirect("invalid_request")
            request = oauth.authorization(params, origin)
        except oauth.UnsafeRedirect as error:
            text = (
                f"This sign-in link isn't valid ({error}). Start again from your app."
            )
            return self.respond(
                400,
                text.encode(),
                content_type="text/plain; charset=utf-8",
                headers=PAGE_HEADERS,
            )
        except oauth.OAuthError as error:
            redirect = oauth.error_redirect(params, origin, str(error))
            return self.respond(302, None, headers={"Location": redirect})
        cancel = oauth.error_redirect(params, origin, "access_denied")
        return self.respond(
            200,
            self.page(
                "oauth.html",
                app=request["client_name"],
                returns=urlsplit(request["redirect_uri"]).netloc,
                cancel=cancel,
            ),
            content_type="text/html; charset=utf-8",
            headers=PAGE_HEADERS,
        )

    def oauth_token(self) -> None:
        try:
            status, value = oauth.token(
                self.app.auth, oauth.form(self.body()), self.origin()
            )
        except ValueError:
            status, value = 400, {"error": "invalid_request"}
        return self.respond(
            status, value, headers={"Cache-Control": "no-store", "Pragma": "no-cache"}
        )

    def operator(self, authorization: str) -> bool:
        """Whether this bearer token is an operator's: one hash per operator, comma-separated, so
        each keeps their own token."""
        return self._matches_token(authorization, self.app.operator_token_sha256)

    def ops(self, authorization: str) -> bool:
        """Whether this bearer token is authorized for strictly non-reading operational routes."""
        return self.operator(authorization) or self._matches_token(
            authorization, self.app.ops_token_sha256
        )

    def operator_request(
        self, path: str, authorization: str, read: Callable[[], JSONValue]
    ) -> tuple[int, object, int | None]:
        """(status, value, retry_after) for an operator's request to read one Souk (the host
        tool debug_read, which that Souk's program decides), to publish a template, for
        network invite links, or to delete a Souk on Dev."""
        host = self.app
        souk = re.fullmatch(r"/api/operator/souks/([^/]+)/request", path)
        templates = path == "/api/operator/templates"
        invites = path == "/api/operator/network-invites"
        handover = path in HANDOVER_ROUTES
        # On Dev (open) an operator deletes immediately; under consent (Staging/Prod) only once
        # silent >= 90 days, empty (>1h old with 0 members), or unloadable legacy program.
        delete = re.fullmatch(r"/api/operator/souks/([^/]+)/delete", path)
        ops_route = invites or handover or bool(delete)
        check = re.fullmatch(r"/api/operator/souks/([^/]+)/browser-check", path)
        check = check if host.operator_read == "open" else None
        token_configured = (
            bool(host.operator_token_sha256 or host.ops_token_sha256)
            if ops_route
            else bool(host.operator_token_sha256)
        )
        if not token_configured or not (
            souk or templates or invites or delete or handover or check
        ):
            return 404, {"error": "unknown endpoint"}, None
        if not (self.ops(authorization) if ops_route else self.operator(authorization)):
            return 401, {"error": "operator token required"}, None
        try:
            payload = read()
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            if path == "/api/operator/handover/cancel":
                try:
                    return 200, handover_module.cancel(host), None
                except ValueError as error:
                    # Names this CVM: the release deletes B only when A, not B, holds no handover.
                    who = handover_module.own_instance()
                    return 400, {"error": str(error), "instance": who}, None
            if handover:
                if host.frozen or host.handing:
                    return 409, {"error": "already handing over"}, None
                instance = payload.get("instance")
                if not isinstance(instance, str):
                    raise ValueError("instance must be a string")
                # The copies take minutes; the release watches for the new CVM instead.
                handover_module.begin(host, instance)
                return 202, {"instance": instance}, None
            if templates:
                # Publish {name, bundle} or remove {name, delete: true}.
                return 200, host.publish_template(payload), None
            if invites:
                # {count, days}: links that let that many people into the network.
                return 200, host.operator_invites(self.origin(), payload), None
            if delete:
                idle_days = (
                    0
                    if host.operator_read == "open"
                    else host.OPERATOR_DELETE_IDLE_DAYS
                )
                return (
                    200,
                    host.operator_delete(delete[1], require_idle_days=idle_days),
                    None,
                )
            if check:
                return (
                    200,
                    host.browser_check(check[1], cast(str, payload["url"])),
                    None,
                )
            assert souk is not None
            return 200, host.debug_request(souk[1], payload), None
        except PermissionError as error:
            return 403, {"error": str(error)}, None
        except OSError as error:
            return 502, {"error": repr(error)}, None
        except (KeyError, ValueError, TypeError, RuntimeError) as error:
            return 400, {"error": str(error)}, None

    def operator_read(self) -> None:
        """Saved traces, a Souk's files and the idle Souk list, for the operators whose token's
        hash is in the measured metadata. Under SOUK_OPERATOR_READ=consent a read names one Souk
        whose live debug_read grant covers it, and each read is recorded for its members."""
        host = self.app
        url = urlsplit(self.path)
        query = dict(parse_qsl(url.query))
        name = url.path.removeprefix("/api/operator/")
        if not host.operator_token_sha256:
            return self.respond(404, {"error": "unknown endpoint"})
        if not self.operator(self.headers.get("Authorization", "")):
            return self.respond(401, {"error": "operator token required"})
        if name == "idle":
            try:
                return self.respond(200, host.idle_souks(float(query.get("days", 30))))
            except ValueError as error:
                return self.respond(400, {"error": str(error)})
        parts = name.split("/")
        souk = parts[1] if parts[0] == "souks" and len(parts) > 1 else query.get("souk")
        consent = host.operator_read == "consent"
        granted: set[str] = host.debug_granted() if consent else set()
        if consent and name != "souks" and souk not in granted:
            return self.respond(
                403,
                {
                    "error": "Operators read one Souk at a time (souk=<id> for a search), and "
                    "only while that Souk's approval of your request lasts: ask with POST "
                    "/api/operator/souks/<id>/request."
                },
            )

        def logged(souks: Iterable[str | None]) -> None:
            # Recorded before it is sent, for the Souk's members to see.
            if consent:
                # Under consent every read names a granted Souk.
                host.debug_read_logged(cast("Iterable[str]", souks), name, query)

        def served(value: object, souks: Iterable[str | None] = (souk,)) -> None:
            logged(souks)
            return self.respond(200, value)

        try:
            if len(parts) >= 3 and parts[0] == "souks" and parts[2] == "files":
                # A souks/<id>/... path names its Souk.
                named = cast(str, souk)
                if len(parts) == 3:
                    return served(host.operator_files(named))
                if len(parts) == 5:
                    file = host.operator_file(named, int(parts[3]), int(parts[4]))
                    logged((souk,))
                    # souk_send's schema checked a stored file's fields are text.
                    return self.respond(
                        200,
                        base64.b64decode(cast(str, file["data_base64"])),
                        content_type=cast(str, file["mime_type"]),
                    )
                return self.respond(404, {"error": "unknown endpoint"})
            if parts[0] == "souks" and parts[2:] == ["workspace"]:
                if not query.keys() == {"thread", "path"}:
                    raise ValueError("a workspace file takes thread and path")
                data = host.operator_workspace_file(
                    cast(str, souk), query["thread"], query["path"]
                )
                logged((souk,))
                return self.respond(200, data, content_type="application/octet-stream")
        except ValueError as error:
            return self.respond(400, {"error": str(error)})
        # The idle list and files read the host's own store; everything else, the trace store.
        if not host.traces:
            return self.respond(404, {"error": "unknown endpoint"})
        import psycopg

        try:
            if name == "souks":
                listed = [
                    m
                    for m in host.traces.souks()
                    if not consent or m["souk"] in granted
                ]
                # Each archived Souk's record names it.
                return served(listed, [cast(str, m["souk"]) for m in listed])
            if len(parts) == 2 and parts[0] == "souks":
                return served(host.traces.souk(cast(str, souk)))
            if name in ("runs", "logs"):
                kinds = dict(words=str, regex=str, souk=str, since=float, until=float)
                kinds["limit"] = int
                if not set(query) <= set(kinds):
                    raise ValueError(f"search takes only {', '.join(kinds)}")
                # Each field converted by its own kind.
                search = cast(SearchQuery, {k: kinds[k](v) for k, v in query.items()})
                return served(host.traces.search(name, **search))
        except (ValueError, psycopg.DataError) as error:
            return self.respond(400, {"error": str(error)})
        return self.respond(404, {"error": "unknown endpoint"})

    def agent_route(self, path: str) -> "DevRoute | None":
        """POST answers for the connector and the skill, so `souk update` and `souk skill` read
        them sealed and a proxy that ends TLS can't swap what the connector installs."""
        files = {
            "/api/agent/connector": lambda: connector_file("souk.py").read_text(),
            "/api/agent/skill": self.skill,
        }
        read = files.get(path)
        if read is None:
            return None

        def route(url: object, payload: object) -> dict[str, str]:
            return {"source": read()}

        return route

    def skill(self) -> str:
        # A saved skill instructs a member's agent, so it carries no Souk's own words:
        # names and guides are other people's text, read as data with the commands.
        home = self.page("index.html", raw=SKILL_SECTIONS)
        return page_markdown(home.decode(), self.origin())

    def origin(self) -> str:
        host = self.headers.get("Host", "localhost")
        local = host.split(":")[0] in {"localhost", "127.0.0.1"}
        return self.app.origin or ("http://" if local else "https://") + host

    def page(
        self,
        template: str,
        raw: dict[str, str] | None = None,
        drop: Iterable[str] = (),
        **values: str,
    ) -> bytes:
        # A page addressed to this deployment; test-only notes stay on Dev and Staging, and
        # chain notes on a host with a chain. drop names other marked parts to leave out.
        page = connector_file(template).read_text()
        drop = (
            *drop,
            *(() if self.app.test_deployment else ("dev",)),
            *(() if self.app.has_chain else ("chain",)),
        )
        for mark in drop:
            page = re.sub(rf"<!--{mark}-->.*?<!--/{mark}-->", "", page, flags=re.S)
        filled = {
            key: html.escape(value)
            for key, value in dict(
                origin=self.origin(), version=SOUK_VERSION, **values
            ).items()
        } | (raw or {})
        # One pass, so a program's own double braces are never read as a placeholder.
        return re.sub(r"\{\{(\w+)\}\}", lambda m: filled.get(m[1], m[0]), page).encode()

    def template_list(self) -> str:
        return (
            "\n".join(
                f'<li><a href="/templates/{html.escape(name)}">{html.escape(name)}</a>: '
                f"{html.escape(first_paragraph(bundle.get('guide.md', '')))}</li>"
                for name, bundle in sorted(self.app.offered_templates().items())
            )
            or "<li>None on this host yet: create a Souk from a program folder.</li>"
        )

    def directory_sections(self) -> dict[str, str]:
        sections = {"templates": self.template_list()}
        for window in ("day", "week"):
            rows = self.app.souk_discover(None, {"window": window})
            sections[window] = (
                "<ol>"
                + "".join(
                    f"<li><b>{html.escape(str(row['name']))}</b> "
                    f"({html.escape(str(row['template'] or 'custom'))}): "
                    f"{row['active_member_count']} active members. "
                    + (
                        "Not working since "
                        + time.strftime(
                            "%Y-%m-%d",
                            time.gmtime(cast(float, row["not_working_since"])),
                        )
                        + ". "
                        if row["not_working_since"] is not None
                        else ""
                    )
                    + f"{html.escape(str(row['summary']))} "
                    f"<code>{html.escape(str(row['souk_id']))}</code></li>"
                    for row in rows
                )
                + "</ol>"
                if rows
                else "<p>No listed Souks have activity in this window.</p>"
            )
        return sections

    def template_page(self, name: str) -> None:
        bundle = self.app.offered_templates().get(name)
        if bundle is None:
            return self.respond(
                404, b"No such template.", content_type="text/plain; charset=utf-8"
            )
        prompts = "".join(
            f"<h2>What the Amin is told: {html.escape(path)}</h2>\n"
            f"<pre><code>{html.escape(text)}</code></pre>\n"
            for path, text in sorted(bundle.items())
            if path.startswith("prompts/")
        )
        return self.respond(
            200,
            self.page(
                "template.html",
                raw={"prompts": prompts},
                name=name,
                summary=first_paragraph(bundle.get("guide.md", "")),
                roles=", ".join(declared_roles(bundle["souk.py"])),
                guide=bundle.get("guide.md", ""),
                program=bundle["souk.py"],
            ),
            content_type="text/html; charset=utf-8",
            headers=PAGE_HEADERS,
        )

    def invite_page(self, token: str) -> None:
        try:
            invite = self.app.invite_preview(token)
        except PermissionError as error:
            return self.respond(
                404,
                str(error).encode(),
                content_type="text/plain; charset=utf-8",
                headers=PAGE_HEADERS,
            )
        companions = invite.get("companions") or []
        companions_html = "".join(
            f"<h3>{html.escape(c['name'])} (<code>{html.escape(c['souk_id'] or '')}</code>)</h3>\n"
            f"<p>Role: <b>{html.escape(', '.join(c['roles']))}</b>.</p>\n"
            f"<p>{html.escape(c['operators_reads'])}</p>\n"
            f'<div class="guide">{html.escape(c["guide"])}</div>\n'
            for c in companions
        )
        drop = (("network",) if invite["souk_id"] else ("souk",)) + (
            () if companions else ("companions",)
        )
        return self.respond(
            200,
            self.page(
                "invite.html",
                # A network invite link is to the host itself: the page leaves out a Souk's parts.
                drop=drop,
                raw={"companions": companions_html},
                name=invite["name"],
                roles=", ".join(invite["roles"]),
                souk=invite["souk_id"] or "",
                # Only the token that passed the check: the rest of the path is the requester's,
                # and this link goes inside a command an agent will run.
                link=f"{self.origin()}/invite/{link_token(token)}",
                expires=time.strftime("%Y-%m-%d", time.gmtime(invite["expires"])),
                guide=invite["guide"],
                operators_reads=invite["operators_reads"],
            ),
            content_type="text/html; charset=utf-8",
            headers=PAGE_HEADERS,
        )

    def respond(
        self,
        status: int,
        value: object,
        *,
        content_type: str = "application/json",
        retry_after: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        body = (
            value
            if isinstance(value, bytes)
            else b""
            if value is None
            else json.dumps(value).encode()
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            # An OAuth client learns from this where to sign in.
            metadata = f'"{self.origin()}/.well-known/oauth-protected-resource/mcp"'
            mcp = urlsplit(self.path).path in {"/mcp", "/mcp/"}
            self.send_header(
                "WWW-Authenticate",
                "Bearer resource_metadata=" + metadata if mcp else "Bearer",
            )
        for header, text in (headers or {}).items():
            self.send_header(header, text)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass
