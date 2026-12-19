"""A member's browser jar over the HTTP API: set and listed through the attested gate's
/jar routes, under the member's or the Souk's lease, with no cookie value in any reply or log."""

import asyncio
import hashlib
import importlib.util
import json
import logging
import re
import time
from pathlib import Path

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("optional runtime checkout is absent", allow_module_level=True)

import browser_fetch
import httpx
from browser_fetch import BrowserFetch
from helpers import http_json, managed_host, serve_host
from souk_sdk import Joined, Member
from test_browser_fetch import CLIENT, ENDPOINT, SERVER, verdict
from test_host import BASE

VALUE = "jar-value-7f3a9c"
COOKIES = [
    {
        "name": "auth_token",
        "value": VALUE,
        "domain": ".x.com",
        "hostOnly": False,
        "httpOnly": True,
        "session": False,
        "expirationDate": time.time() + 86400,
    },
    {"name": "ct0", "value": VALUE, "domain": ".x.com", "session": True},
]


def gate(jars, calls):
    """The gate's /jar and page routes, as compose.brave.yml answers them."""

    def respond(request):
        body = json.loads(request.content)
        calls.append((request.url.path, body))
        lease = body["lease"]
        if request.url.path == "/jar/set":
            if not isinstance(body["cookies"], list):
                return httpx.Response(400, json={"error": "cookies must be a list"})
            jars[lease] = body["cookies"]
            return httpx.Response(200, json={"cookies": len(body["cookies"])})
        if request.url.path == "/jar/get":
            return httpx.Response(200, json={"cookies": jars.get(lease, [])})
        if request.url.path == "/navigate":
            result = {"status": 200, "finalUrl": "https://x.com/settings/account"}
            return httpx.Response(200, json={"success": True, "result": result})
        handle = "@joinsouk1" if jars.get(lease) else "Sign in"
        page = {"text": f"Account\n{handle}\n", "title": "X", "url": "https://x.com/"}
        return httpx.Response(200, json=page)

    return respond


@pytest.fixture
def served(tmp_path, monkeypatch):
    jars, calls = {}, []
    monkeypatch.setattr(
        browser_fetch,
        "fetch_json",
        lambda url, body=None: (
            verdict(SERVER)
            if body
            else {
                "quote": "q",
                "event_log": "e",
                "vm_config": "v",
                "certificate": SERVER,
            }
        ),
    )
    monkeypatch.setattr(
        BrowserFetch,
        "client",
        lambda self, context, timeout: httpx.AsyncClient(
            base_url=f"https://{self.origin}",
            transport=httpx.MockTransport(gate(jars, calls)),
        ),
    )
    port = BrowserFetch(dict(ENDPOINT), CLIENT, 100_000, 25)

    class Runtime:
        def browser(self, lease, *steps):
            return asyncio.run(port.gate(lease, *steps))

    with (
        managed_host(
            tmp_path,
            Path(__file__).resolve().parents[2] / "templates",
            db="host.sqlite3",
            models=Runtime(),
        ) as host,
        serve_host(host) as server,
    ):
        souk = host.call(
            "creator",
            "souk_create",
            {"bundle": {"souk.py": BASE, "guide.md": "Jars."}},
        )["souk_id"]
        other = host.call(
            "creator",
            "souk_create",
            {"bundle": {"souk.py": BASE, "guide.md": "Other."}},
        )["souk_id"]
        host.engines[souk].receive(Joined(Member("bob", ("member",)), souk=souk))
        tokens = {
            "creator": host.auth.issue("creator"),
            "bob": host.auth.issue("bob"),
            "outsider": host.auth.issue("outsider"),
            "bob-read": host.auth.issue("bob", access="read"),
            "bob-other": host.auth.issue("bob", souks=[other]),
        }
        host.operator_token_sha256 = hashlib.sha256(b"operator").hexdigest()

        def request(path, token, body=None):
            return http_json(
                server.server_port, path, body, tokens.get(token, token), timeout=5
            )

        yield host, souk, request, jars, calls


def test_a_member_sets_their_own_jar_and_lists_it_without_values(
    served, caplog, tmp_path
):
    _, souk, request, jars, calls = served
    caplog.set_level(logging.DEBUG)
    path = f"/api/souks/{souk}/browser-jar"
    assert request(path, "bob", {"scope": "member", "cookies": COOKIES}) == (
        200,
        {"lease": f"{souk}/bob", "cookies": 2},
    )
    assert jars == {f"{souk}/bob": COOKIES}
    status, listed = request(path, "bob", {"scope": "member"})
    assert status == 200
    assert listed == {
        "lease": f"{souk}/bob",
        "cookies": [
            {
                "name": "auth_token",
                "domain": ".x.com",
                "expires": COOKIES[0]["expirationDate"],
            },
            {"name": "ct0", "domain": ".x.com", "expires": None},
        ],
    }
    assert [p for p, _ in calls] == ["/jar/set", "/jar/get"]
    assert all(b["timeout_ms"] == browser_fetch.GATE_SECONDS * 1000 for _, b in calls)
    stored = b"".join(p.read_bytes() for p in tmp_path.glob("host.sqlite3*"))
    assert VALUE.encode() not in stored
    assert VALUE not in caplog.text


def test_the_souks_own_jar_is_for_whoever_may_set_its_keys(served):
    _, souk, request, jars, _ = served
    path = f"/api/souks/{souk}/browser-jar"
    status, body = request(path, "bob", {"scope": "souk", "cookies": COOKIES})
    assert status == 403, body
    assert request(path, "creator", {"scope": "souk", "cookies": COOKIES})[0] == 200
    assert list(jars) == [f"{souk}/"]
    assert request(path, "creator", {"scope": "souk"})[1]["lease"] == f"{souk}/"


@pytest.mark.parametrize(
    "token, method",
    [
        ("outsider", "POST"),
        ("bob-read", "POST"),
        ("bob-other", "POST"),
        ("bob-other", "list"),
    ],
)
def test_keys_that_dont_reach_the_souk_are_refused(served, token, method):
    _, souk, request, jars, _ = served
    path = f"/api/souks/{souk}/browser-jar"
    body = {"scope": "member", "cookies": COOKIES}
    status, reply = (
        request(path, token, body)
        if method == "POST"
        else request(path, token, {"scope": "member"})
    )
    assert status == 403, reply
    assert jars == {}
    assert request(path, "nobody", body)[0] == 401


def test_the_gates_refusal_and_a_bad_scope_come_back_as_400(served):
    _, souk, request, _, _ = served
    path = f"/api/souks/{souk}/browser-jar"
    status, refused = request(path, "bob", {"scope": "member", "cookies": {"a": 1}})
    assert status == 400
    assert re.fullmatch(
        r'browser gate 400: \{"error": ?"cookies must be a list"\}', refused["error"]
    )
    assert request(path, "bob", {"scope": "everyone", "cookies": []}) == (
        400,
        {"error": 'scope must be "member" or "souk"'},
    )


def test_an_operator_on_dev_reads_whose_session_the_souks_jar_holds(served):
    host, souk, request, _, calls = served
    path = f"/api/operator/souks/{souk}/browser-check"
    url = {"url": "https://x.com/settings/account"}
    assert request(path, "operator", url)[0] == 404
    host.operator_read = "open"
    assert request(path, "bob", url)[0] == 401
    assert request(path, "operator", url)[1]["handles"] == []
    request(
        f"/api/souks/{souk}/browser-jar",
        "creator",
        {"scope": "souk", "cookies": COOKIES},
    )
    assert request(path, "operator", url) == (
        200,
        {
            "status": 200,
            "final_url": "https://x.com/settings/account",
            "title": "X",
            "handles": ["@joinsouk1"],
        },
    )
    assert {b["lease"] for p, b in calls if p in ("/navigate", "/eval")} == {f"{souk}/"}
