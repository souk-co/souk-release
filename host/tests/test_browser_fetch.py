"""web_fetch through the attested browser: refused unless its quote matches, then one receipt per page."""

import asyncio
import hashlib
import importlib.util
import json
import ssl
import urllib.error
from unittest.mock import AsyncMock

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("optional runtime checkout is absent", allow_module_level=True)

import browser_fetch
import httpx
import runtime_session
from browser_fetch import BrowserFetch
from gvisor_sandbox import client_identity
from managed_agent_runtime.contracts.web import WebFetchArguments
from managed_agent_runtime.services.web_research import WebResearchService
from managed_agent_runtime.web_tools_settings import WebToolsSettings
from runtime_session import LEASE, RuntimeSession

ENDPOINT = {
    "app_id": "ab" * 20,
    "gateway": "gw.example",
    "compose_hash": "cd" * 32,
    "os_image_hash": "ef" * 32,
}
# Self-signed certificates stand in for the gate's and the host's.
SERVER = client_identity(b"\x01" * 32)[1]
OTHER = client_identity(b"\x02" * 32)[1]
CLIENT = client_identity(b"\x03" * 32)
NAVIGATED = {
    "success": True,
    "result": {"status": 200, "finalUrl": "https://example.org/final", "loaded": True},
}
PAGE = {"text": "Full page", "title": "Page", "url": "https://example.org/final"}


def verdict(certificate, **app):
    binding = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest()
    return {
        "is_valid": True,
        "reason": None,
        "details": {
            "quote_verified": True,
            "event_log_verified": True,
            "os_image_hash_verified": True,
            "report_data": binding.ljust(128, "0"),
            "app_info": {k: v for k, v in ENDPOINT.items() if k != "gateway"} | app,
        },
    }


@pytest.fixture
def browser(monkeypatch):
    state = {
        "certificate": SERVER,
        "app": {},
        "verified": 0,
        "replies": [],
        "requests": [],
    }

    def fetch_json(url, body=None):
        if body is None:
            assert url == f"https://{ENDPOINT['app_id']}-9080.gw.example/"
            return {
                "quote": "q",
                "event_log": "e",
                "vm_config": "v",
                "certificate": state["certificate"],
            }
        state["verified"] += 1
        return verdict(state["certificate"], **state["app"])

    async def respond(request):
        state["requests"].append(request)
        reply = state["replies"].pop(0)
        return await reply() if callable(reply) else reply

    def client(self, context, timeout):
        state["context"] = context
        return httpx.AsyncClient(
            base_url=f"https://{self.origin}", transport=httpx.MockTransport(respond)
        )

    monkeypatch.setattr(browser_fetch, "fetch_json", fetch_json)
    monkeypatch.setattr(BrowserFetch, "client", client)
    monkeypatch.setenv("SOUK_WEB_FETCH", json.dumps(ENDPOINT))
    monkeypatch.setenv("SOUK_SANDBOX_PROVIDER", "e2b")
    monkeypatch.setattr(browser_fetch, "dstack_client_identity", lambda **_: CLIENT)
    monkeypatch.setattr(runtime_session, "settings_for", WebToolsSettings)
    session = RuntimeSession(provider=None)
    state.update(port=session.web_fetch, settings=session.settings)
    return state


async def fetch_as(browser, lease):
    service = WebResearchService(
        settings=browser["settings"], search_ports=(), fetch_ports=(browser["port"],)
    )
    usage = []
    token = LEASE.set(lease)
    try:
        delivery = await service.fetch(
            WebFetchArguments(url="https://example.org/a"),
            tool_call_id="call-1",
            record_usage=usage.append,
        )
    finally:
        LEASE.reset(token)
    return delivery.result, usage


def fetch(browser):
    return asyncio.run(fetch_as(browser, "souk-a/alice"))


def test_page_is_read_over_the_attested_certificate_with_one_receipt(browser):
    browser["replies"] += [
        httpx.Response(200, json=NAVIGATED),
        httpx.Response(200, json=PAGE),
    ]
    result, usage = fetch(browser)
    assert (result.status, result.content, result.title, result.final_url) == (
        "ok",
        "Full page",
        "Page",
        "https://example.org/final",
    )
    requests = browser["requests"]
    assert [(r.url.host, r.url.path) for r in requests] == [
        (f"{ENDPOINT['app_id']}-3443s.gw.example", "/navigate"),
        (f"{ENDPOINT['app_id']}-3443s.gw.example", "/eval"),
    ]
    assert json.loads(requests[0].content)["url"] == "https://example.org/a"
    assert [json.loads(r.content)["lease"] for r in requests] == ["souk-a/alice"] * 2
    assert all("authorization" not in r.headers for r in requests)
    # The TLS context trusts one certificate, the attested one (the live check shows which).
    assert browser["context"].cert_store_stats()["x509"] == 1
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(SERVER)).hexdigest()
    assert [(u.provider, u.upstream_request_id) for u in usage] == [
        ("browser", fingerprint)
    ]
    assert browser_fetch.LAST_OK["app_id"] == ENDPOINT["app_id"]


@pytest.mark.parametrize(
    "app",
    [{"compose_hash": "00" * 32}, {"app_id": "00" * 20}, {"os_image_hash": "00" * 32}],
)
def test_a_browser_whose_quote_names_another_cvm_is_refused(browser, app, caplog):
    caplog.set_level("INFO")
    browser["app"] = app
    result, usage = fetch(browser)
    assert result.status == "unavailable" and browser["requests"] == []
    assert usage[0].upstream_request_id is None
    assert "souk_browser_refused" in caplog.text
    assert "status=attestation_refused" in caplog.text
    assert browser_fetch.LAST_FAILED["status"] == "attestation_refused"


def test_a_quote_that_binds_another_certificate_is_refused(
    browser, monkeypatch, caplog
):
    real = browser_fetch.fetch_json

    def swapped(url, body=None):
        return verdict(OTHER) if body else real(url)

    monkeypatch.setattr(browser_fetch, "fetch_json", swapped)
    result, _ = fetch(browser)
    assert result.status == "unavailable" and browser["requests"] == []
    assert "does not bind" in caplog.text


def test_an_unreachable_browser_is_unavailable(browser, monkeypatch):
    def down(url, body=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(browser_fetch, "fetch_json", down)
    result, usage = fetch(browser)
    assert result.status == "unavailable" and len(usage) == 1
    assert browser_fetch.LAST_FAILED["status"] == "network:URLError"


def test_a_cancelled_fetch_names_its_step(browser, monkeypatch):
    async def run():
        verifying = asyncio.Event()

        async def slow_verifier():
            verifying.set()
            await asyncio.Future()

        monkeypatch.setattr(browser["port"], "verified", slow_verifier)
        task = asyncio.create_task(fetch_as(browser, "souk-a/alice"))
        await verifying.wait()
        locked_during_verification = browser["port"].tab.locked()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not locked_during_verification
        assert browser_fetch.LAST_FAILED["status"] == "cancelled:verify"

    asyncio.run(run())


def test_another_souk_gets_its_fetch_budget_after_the_tab_wait(browser, monkeypatch):
    async def run():
        loop = asyncio.get_running_loop()
        port = browser["port"]
        tls = await port.verified()
        monkeypatch.setattr(port, "verified", AsyncMock(return_value=tls))
        clock, offset = loop.time, 0
        monkeypatch.setattr(loop, "time", lambda: clock() + offset)
        navigating = asyncio.Event()

        async def hung_navigation():
            navigating.set()
            await asyncio.Future()

        browser["replies"] += [
            hung_navigation,
            httpx.Response(200, json=NAVIGATED),
            httpx.Response(200, json=PAGE),
        ]
        first = asyncio.create_task(fetch_as(browser, "souk-a/alice"))
        await navigating.wait()
        second = asyncio.create_task(fetch_as(browser, "souk-b/bob"))
        await asyncio.sleep(0)
        offset = 25.1
        (failed, _), (ok, _) = await asyncio.gather(first, second)
        assert failed.status == "unavailable" and ok.status == "ok"
        assert browser_fetch.LAST_FAILED["status"] == "deadline:navigate"
        second_navigation = json.loads(browser["requests"][1].content)
        assert second_navigation["lease"] == "souk-b/bob"
        assert 24_000 < second_navigation["timeout_ms"] <= 24_500

    asyncio.run(run())


def test_tab_wait_expires_as_busy(browser, monkeypatch):
    async def run():
        loop = asyncio.get_running_loop()
        port = browser["port"]
        tls = await port.verified()
        monkeypatch.setattr(port, "verified", AsyncMock(return_value=tls))
        clock, offset = loop.time, 0
        monkeypatch.setattr(loop, "time", lambda: clock() + offset)
        async with browser["port"].tab:
            waiting = asyncio.create_task(fetch_as(browser, "souk-b/bob"))
            await asyncio.sleep(0)
            offset = 30.1
            result, usage = await waiting
            assert result.status == "unavailable" and len(usage) == 1
            assert browser_fetch.LAST_FAILED["status"] == "busy:tab"
            assert not browser["requests"] and port.tab.locked()
        browser["replies"] += [
            httpx.Response(200, json=NAVIGATED),
            httpx.Response(200, json=PAGE),
        ]
        result, _ = await fetch_as(browser, "souk-b/bob")
        assert result.status == "ok"

    asyncio.run(run())


def test_a_new_certificate_is_verified_again(browser):
    for _ in range(2):
        browser["replies"] += [
            httpx.Response(200, json=NAVIGATED),
            httpx.Response(200, json=PAGE),
        ]
        fetch(browser)
    assert browser["verified"] == 1
    first = browser["context"]
    browser["certificate"] = OTHER
    browser["replies"] += [
        httpx.Response(200, json=NAVIGATED),
        httpx.Response(200, json=PAGE),
    ]
    fetch(browser)
    assert browser["verified"] == 2
    assert browser["context"] is not first


def test_a_refused_navigation_keeps_the_bridge_error_and_gate_timing(browser, caplog):
    caplog.set_level("INFO")
    timing = "turn;dur=3;desc=1, soukReset;dur=150;desc=1, total;dur=400;desc=1"
    browser["replies"] += [
        httpx.Response(
            502,
            json={"error": "net::ERR_PROXY_CONNECTION_FAILED at https://a.org/x"},
            headers={"Server-Timing": timing},
        )
    ]
    result, _ = fetch(browser)
    assert result.status == "unavailable"
    assert (
        browser_fetch.LAST_FAILED["status"]
        == "5xx:net::ERR_PROXY_CONNECTION_FAILED at <url>"
    )
    assert f"steps=/navigate[{timing}]" in caplog.text


@pytest.mark.parametrize(
    "replies, status",
    [
        (
            [
                httpx.Response(
                    200, json=NAVIGATED | {"result": {"status": 404, "finalUrl": "x"}}
                )
            ],
            "content_unavailable",
        ),
        ([httpx.Response(504, json={"error": "deadline"})], "unavailable"),
        ([httpx.Response(401, json={"error": "unauthorized"})], "unavailable"),
        (
            [
                httpx.Response(200, json=NAVIGATED),
                httpx.Response(200, json={"text": "  "}),
            ],
            "content_unavailable",
        ),
    ],
)
def test_bridge_and_target_failures(browser, replies, status):
    browser["replies"] += replies
    result, usage = fetch(browser)
    assert result.status == status and len(usage) == 1


def test_json_page_keeps_its_whole_body_and_final_url(browser):
    body = {"ip": "203.0.113.7", "long": "x" * 600}
    browser["replies"] += [
        httpx.Response(200, json=NAVIGATED),
        httpx.Response(200, json={"json": body, "text": json.dumps(body)[:500]}),
    ]
    result, _ = fetch(browser)
    assert (
        json.loads(result.content) == body
        and result.final_url == "https://example.org/final"
    )
