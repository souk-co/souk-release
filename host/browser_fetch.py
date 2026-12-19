"""`web_fetch` through the attested browser's bridge (ADR 0003), as the runtime's web_fetch port.

`SOUK_WEB_FETCH` names the browser CVM (app_id, gateway, compose_hash, os_image_hash). Before a
fetch the host reads the CVM's evidence and, whenever its certificate is new, has the dstack
verifier check the quote: it must verify, name the pinned app, compose and OS, and bind the
certificate. The fetch then goes over TLS that trusts that certificate alone, to the gate in the
same CVM, which admits only listed host client certificates. A refused quote fails the fetch as
`auth`; nothing falls back to another vendor. Every bridge call names the run's lease (its Souk
and member, `runtime_session.LEASE`); the gate serves each lease from a reset browser (ADR 0036).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import ssl
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar, cast

import stats
from gvisor_sandbox import VERIFIER, check_quote, dstack_client_identity, fetch_json
from web_types import LEASE, WebFetchPage, WebProviderError, WebUsageEvidence

if TYPE_CHECKING:
    from typing import Protocol

    class httpx:
        class HTTPError(Exception): ...

        class TimeoutException(HTTPError): ...

        class AsyncClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None: ...
            async def __aenter__(self) -> httpx.AsyncClient: ...
            async def __aexit__(self, *args: Any) -> None: ...
            async def post(self, *args: Any, **kwargs: Any) -> Any: ...
            def stream(self, *args: Any, **kwargs: Any) -> Any: ...

    class WebCallContext(Protocol):
        tool_call_id: str

        def record_usage(self, usage: Any) -> None: ...

    class WebFetchArguments(Protocol):
        url: str
else:
    import httpx

PINNED = ("app_id", "gateway", "compose_hash", "os_image_hash")
# The bridge gives up this long before our deadline, so its 504 arrives instead of our own timeout.
MARGIN_MS = 500
TAB_WAIT_SECONDS = 30
# A jar call or the Dev session check, each step's deadline at the gate.
GATE_SECONDS = 60


class BrowserRefused(RuntimeError):
    """The browser CVM failed attestation; no page is fetched through it."""


@dataclass(frozen=True)
class _Load:
    status: int | None
    final_url: str

    @classmethod
    def model_validate(cls, obj: object) -> _Load:
        if not isinstance(obj, dict):
            raise ValueError("invalid load payload")
        raw = cast("dict[str, object]", obj)
        status = raw.get("status")
        if status is not None and (
            isinstance(status, bool) or not isinstance(status, int)
        ):
            raise ValueError("invalid status")
        final_url = raw.get("finalUrl")
        if not isinstance(final_url, str):
            raise ValueError("invalid finalUrl")
        return cls(status=status, final_url=final_url)


@dataclass(frozen=True)
class _Navigated:
    success: bool
    result: _Load

    @classmethod
    def model_validate(cls, obj: object) -> _Navigated:
        if not isinstance(obj, dict):
            raise ValueError("invalid navigated payload")
        raw = cast("dict[str, object]", obj)
        success = raw.get("success")
        if not isinstance(success, bool):
            raise ValueError("invalid success")
        return cls(success=success, result=_Load.model_validate(raw.get("result")))


@dataclass(frozen=True)
class _Page:
    text: str
    title: str | None = None
    url: str | None = None
    parsed: Any = None

    @classmethod
    def model_validate(cls, obj: object) -> _Page:
        if not isinstance(obj, dict):
            raise ValueError("invalid page payload")
        raw = cast("dict[str, object]", obj)
        if not set(raw) <= {"text", "title", "url", "json"}:
            raise ValueError("unexpected page fields")
        text = raw.get("text")
        title = raw.get("title")
        url = raw.get("url")
        if not isinstance(text, str):
            raise ValueError("invalid page text")
        if title is not None and not isinstance(title, str):
            raise ValueError("invalid page title")
        if url is not None and not isinstance(url, str):
            raise ValueError("invalid page url")
        return cls(text=text, title=title, url=url, parsed=raw.get("json"))


_Reply = TypeVar("_Reply", _Navigated, _Page)


def bridge_status(status: int, data: bytes | bytearray) -> None:
    """The bridge answers 504 when a command passes its deadline and 502 for main-frame network
    errors and Chromium error pages. The target's own status arrives inside a 200. A 502's error
    is kept, without URLs, for the failure status on /api/health."""
    if status == 504:
        raise WebProviderError("timeout")
    if status in (401, 403):
        raise WebProviderError("auth")
    if not 200 <= status < 300:
        error = WebProviderError("5xx")
        error.add_note(
            re.sub(r"\S+://\S+", "<url>", str(json.loads(data)["error"]))[:120]
        )
        raise error


# This host's client certificate for the browser CVM, public, served on /api/health so an operator
# can add it to the browser CVM's CLIENT_CERTS without reading container logs.
CLIENT_CERT: str | None = None
# The pinned app and when a fetch through it last succeeded, public on /api/health.
LAST_OK: dict[str, Any] | None = None
# The kind of the last failed fetch (timeout, network:<error>, attestation_refused, ...) and when,
# public on /api/health: it names no page, and container logs are never published.
LAST_FAILED: dict[str, Any] | None = None


class BrowserFetch:
    provider = "browser"

    def __init__(
        self,
        endpoint: Mapping[str, str],
        client: tuple[str, str],
        max_response_bytes: int,
        fetch_seconds: float,
    ) -> None:
        if set(endpoint) != set(PINNED):
            raise ValueError(f"SOUK_WEB_FETCH needs exactly {', '.join(PINNED)}")
        self.endpoint, self.max_bytes = endpoint, max_response_bytes
        self.fetch_seconds = fetch_seconds
        self.origin = f"{endpoint['app_id']}-3443s.{endpoint['gateway']}"
        self.evidence_url = f"https://{endpoint['app_id']}-9080.{endpoint['gateway']}/"
        self.directory = tempfile.mkdtemp(prefix="souk-browser-")
        for name, text in zip(("key.pem", "cert.pem"), client):
            with open(os.path.join(self.directory, name), "w") as f:
                f.write(text)
        self.certificate: str | None = None
        self.context: ssl.SSLContext | None = None
        self.fingerprint: str = ""
        self.verifying = asyncio.Lock()
        # The bridge drives one tab; concurrent fetches would read each other's page.
        self.tab = asyncio.Lock()

    @classmethod
    def from_environment(
        cls, max_response_bytes: int, fetch_seconds: float
    ) -> BrowserFetch:
        client = dstack_client_identity(named=True)
        # A browser CVM's CLIENT_CERTS must list this certificate.
        cert = base64.b64encode(client[1].encode()).decode()
        globals()["CLIENT_CERT"] = cert
        print(f"souk_browser_client cert={cert}", flush=True)
        return cls(
            json.loads(os.environ["SOUK_WEB_FETCH"]),
            client,
            max_response_bytes,
            fetch_seconds,
        )

    async def verified(self) -> tuple[ssl.SSLContext, str]:
        """The TLS context for the browser CVM's current certificate, checked against its quote
        whenever the certificate changes (a gate or CVM restart makes a new one)."""
        evidence = await asyncio.to_thread(fetch_json, self.evidence_url)
        async with self.verifying:
            if self.context is None or evidence["certificate"] != self.certificate:
                verdict = await asyncio.to_thread(
                    fetch_json,
                    VERIFIER,
                    {k: evidence[k] for k in ("quote", "event_log", "vm_config")},
                )
                try:
                    check_quote(
                        verdict,
                        evidence["certificate"],
                        self.endpoint,
                        BrowserRefused,
                        "browser CVM",
                    )
                except BrowserRefused as error:
                    logging.error("souk_browser_refused error=%r", error)
                    raise
                cert: str = evidence["certificate"]
                context = ssl.create_default_context(cadata=cert)
                context.load_cert_chain(
                    *(os.path.join(self.directory, n) for n in ("cert.pem", "key.pem"))
                )
                self.context, self.certificate = context, cert
                self.fingerprint = hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert(cert)
                ).hexdigest()
                logging.info(
                    "souk_browser_verified app_id=%s compose_hash=%s certificate=%s",
                    self.endpoint["app_id"],
                    self.endpoint["compose_hash"],
                    self.fingerprint,
                )
            return self.context, self.fingerprint

    def client(
        self, context: ssl.SSLContext | Any, timeout: float
    ) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=f"https://{self.origin}",
            verify=context,
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
        )

    async def gate(self, lease: str, *steps: tuple[str, dict[str, Any]]) -> list[Any]:
        """The gate's replies to each (path, payload) under `lease`, holding the tab: a jar
        change resets the browser, which would blank a fetch between its /navigate and /eval.
        A refusal comes back with the gate's status and words, which name no cookie value."""
        tls, _ = await self.verified()
        replies: list[Any] = []
        async with self.tab, self.client(tls, GATE_SECONDS + 5) as client:
            for path, payload in steps:
                body = {**payload, "lease": lease, "timeout_ms": GATE_SECONDS * 1000}
                try:
                    response = await client.post(path, json=body)
                except httpx.HTTPError as error:
                    raise RuntimeError(f"browser gate: {error!r}") from None
                if response.status_code != 200:
                    raise RuntimeError(
                        f"browser gate {response.status_code}: {response.text[:300]}"
                    )
                replies.append(response.json())
        return replies

    async def call(
        self,
        client: httpx.AsyncClient,
        path: str,
        payload: Mapping[str, Any],
        reply: type[_Reply],
        deadline: float,
        steps: list[str],
    ) -> _Reply:
        remaining = deadline - asyncio.get_running_loop().time()
        body = {**payload, "timeout_ms": int(remaining * 1000) - MARGIN_MS}
        async with client.stream("POST", path, json=body) as response:
            # The gate's time per step (its turn, each bridge command), for the fetch's log line.
            steps.append(f"{path}[{response.headers.get('server-timing')}]")
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data += chunk
                if len(data) > self.max_bytes:
                    raise WebProviderError("response_too_large")
        bridge_status(response.status_code, data)
        return reply.model_validate(json.loads(data))

    def _record_fetch(
        self,
        context: WebCallContext,
        status: str,
        started: float,
        tab_wait: int | None,
        steps: list[str],
        fingerprint: str | None,
    ) -> None:
        logging.info(
            "souk_browser_fetch status=%s duration_ms=%d tab_wait_ms=%s steps=%s certificate=%s",
            status,
            (time.monotonic() - started) * 1000,
            tab_wait,
            " ".join(steps),
            fingerprint,
        )
        stats.count("fetch", "ok" if status == "ok" else "failed")
        if status == "ok":
            globals()["LAST_OK"] = dict(app_id=self.endpoint["app_id"], at=time.time())
        else:
            globals()["LAST_FAILED"] = dict(status=status, at=time.time())
        # One receipt per fetch; its request id names the attested certificate that served it.
        context.record_usage(
            WebUsageEvidence(
                tool_call_id=context.tool_call_id,
                provider=self.provider,
                operation="fetch",
                billing_unit="successful_request",
                billing_units=0,
                billing_status="not_billed",
                upstream_request_id=fingerprint,
            )
        )

    async def fetch(
        self, arguments: WebFetchArguments, *, context: WebCallContext
    ) -> WebFetchPage:
        lease = LEASE.get()
        started, phase, fingerprint = time.monotonic(), "verify", None
        steps: list[str] = []
        tab_wait, status, waiting = None, "failed", started
        timer = asyncio.timeout(TAB_WAIT_SECONDS)
        try:
            tls, fingerprint = await self.verified()
            phase, waiting = "tab", time.monotonic()
            async with timer, self.tab:
                tab_wait = round((time.monotonic() - waiting) * 1000)
                deadline = asyncio.get_running_loop().time() + self.fetch_seconds
                timer.reschedule(deadline)
                phase = "navigate"
                async with self.client(tls, self.fetch_seconds) as client:
                    navigated = await self.call(
                        client,
                        "/navigate",
                        {"url": arguments.url, "lease": lease},
                        _Navigated,
                        deadline,
                        steps,
                    )
                    if not navigated.success:
                        raise WebProviderError("5xx")
                    target = navigated.result.status
                    if target in (404, 410):
                        raise WebProviderError(
                            "content_unavailable", target_status_code=target
                        )
                    if target is not None and not 200 <= target < 300:
                        raise WebProviderError("content_unavailable")
                    phase = "eval"
                    page = await self.call(
                        client, "/eval", {"lease": lease}, _Page, deadline, steps
                    )
            status = "ok"
            final_url = navigated.result.final_url
            if page.parsed is not None:
                return WebFetchPage(
                    content=json.dumps(page.parsed, ensure_ascii=False),
                    final_url=final_url,
                )
            if not page.text.strip():
                raise WebProviderError("content_unavailable")
            return WebFetchPage(
                content=page.text, title=page.title or None, final_url=final_url
            )
        except WebProviderError as error:
            suffix = (
                [phase] if error.kind == "timeout" else getattr(error, "__notes__", [])
            )
            status = ":".join([error.kind, *suffix])
            raise
        except BrowserRefused:
            status = "attestation_refused"
            raise WebProviderError("auth") from None
        except asyncio.CancelledError:
            status = f"cancelled:{phase}"
            raise
        except (TimeoutError, httpx.TimeoutException):
            status = f"deadline:{phase}" if timer.expired() else f"timeout:{phase}"
            if phase == "tab":
                status = "busy:tab"
                tab_wait = round((time.monotonic() - waiting) * 1000)
            raise WebProviderError("timeout") from None
        except (httpx.HTTPError, OSError) as error:
            status = f"network:{type(error).__name__}"
            raise WebProviderError("network") from None
        except (ValueError, KeyError):
            status = "invalid_response"
            raise WebProviderError("invalid_response") from None
        finally:
            self._record_fetch(context, status, started, tab_wait, steps, fingerprint)
