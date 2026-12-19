"""OAuth sign-in for the remote MCP endpoint, and opt-in email when something waits."""

import base64
import hashlib
import http.client
import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from auth import NOTICES_PER_HOUR
from helpers import ORDERS, managed_host, serve_host
from mail import FileSender
from oauth import encode_client

ROOT = Path(__file__).resolve().parents[2]
CLAUDE = "https://claude.ai/api/mcp/auth_callback"
# A custom GPT's callback: on chatgpt.com, but its builder's.
GPT = "https://chatgpt.com/aip/g-abc123/oauth/callback"
VERIFIER = "v" * 50
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)


@pytest.fixture
def served(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    with (
        managed_host(
            tmp_path,
            ROOT / "templates",
            environment="dev",
            sender=FileSender(tmp_path / "mail"),
            interval=0.05,
        ) as host,
        serve_host(host, ("127.0.0.1", 0)) as server,
    ):
        yield host, server.server_port, tmp_path / "mail"


def request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    data = json.dumps(body).encode() if isinstance(body, dict) else body
    connection.request(method, path, data, headers or {})
    response = connection.getresponse()
    text = response.read()
    connection.close()
    return response.status, response.headers, text


def post(port, path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    status, _, text = request(port, "POST", path, body, headers)
    return status, json.loads(text) if text else None


def register(port, *uris, name="Claude"):
    return post(
        port, "/oauth/register", {"redirect_uris": list(uris), "client_name": name}
    )


def authorize_query(client_id, redirect_uri, **extra):
    return {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "st-1",
    } | extra


def approve(port, params, email="phone@example.com"):
    """Signs in on the authorization page's behalf: the code, then the approval."""
    challenge = post(port, "/api/auth/code", {"email": email})[1]["challenge_id"]
    status, answer = post(
        port,
        "/oauth/authorize",
        {"challenge_id": challenge, "code": "000000", "params": params},
    )
    assert status == 200, answer
    redirect = answer["redirect"]
    return redirect, {k: v[0] for k, v in parse_qs(urlsplit(redirect).query).items()}


def exchange(port, code, redirect_uri, client_id, verifier=VERIFIER):
    form = urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        }
    ).encode()
    status, headers, text = request(
        port,
        "POST",
        "/oauth/token",
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    return status, headers, json.loads(text)


def mcp(port, token, method, params=None):
    return post(
        port,
        "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        token,
    )


def test_an_app_signs_in_over_oauth_and_its_key_is_an_ordinary_one(served):
    host, port, _ = served
    base = f"http://127.0.0.1:{port}"
    metadata = f'resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'
    for path in ("/mcp", "/mcp/"):
        status, headers, _ = request(port, "POST", path, b"{}")
        assert status == 401 and metadata in headers["WWW-Authenticate"]
    for path in ("", "/mcp"):
        document = request(port, "GET", "/.well-known/oauth-protected-resource" + path)
        assert json.loads(document[2])["resource"] == base + "/mcp"
    resource = json.loads(
        request(port, "GET", "/.well-known/oauth-protected-resource")[2]
    )
    assert resource["resource"] == base + "/mcp"
    assert resource["authorization_servers"] == [base]
    (links,) = json.loads(request(port, "GET", "/.well-known/assetlinks.json")[2])
    assert links["target"]["package_name"] == "network.souk.app"
    server = json.loads(
        request(port, "GET", "/.well-known/oauth-authorization-server")[2]
    )
    assert (
        server["issuer"] == base
        and "S256" in server["code_challenge_methods_supported"]
    )
    assert server["authorization_response_iss_parameter_supported"] is True
    # What real clients send beside the redirect URIs is accepted and set aside.
    status, client = post(
        port,
        "/oauth/register",
        {
            "redirect_uris": [CLAUDE],
            "client_name": "Claude <b>",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
            "scope": "openid profile",
            "client_uri": "https://claude.ai",
            "logo_uri": "https://claude.ai/logo.png",
        },
    )
    assert status == 201 and client["token_endpoint_auth_method"] == "none"
    params = authorize_query(client["client_id"], CLAUDE, resource=base + "/mcp/")
    status, _, page = request(port, "GET", "/oauth/authorize?" + urlencode(params))
    assert status == 200 and b"Claude &lt;b&gt;" in page and b"claude.ai" in page
    redirect, answer = approve(port, params)
    assert redirect.startswith(CLAUDE + "?")
    assert answer["state"] == "st-1" and answer["iss"] == base
    status, headers, granted = exchange(
        port, answer["code"], CLAUDE, client["client_id"]
    )
    assert status == 200 and headers["Cache-Control"] == "no-store"
    token = granted["access_token"]
    assert granted["token_type"] == "Bearer" and granted["expires_in"] == 30 * 86400
    tools = mcp(port, token, "tools/list")[1]["result"]["tools"]
    assert "souk_list" in {tool["name"] for tool in tools}
    listed = mcp(port, token, "tools/call", {"name": "souk_list", "arguments": {}})
    assert listed[1]["result"]["content"][0]["text"] == "[]"
    assert (
        post(port, "/mcp/", {"jsonrpc": "2.0", "id": 2, "method": "ping"}, token)[0]
        == 200
    )
    # The key shows on the keys page under the app's name, and revoking it there ends it.
    keys_page = host.auth.authorize(
        host.auth.verify(
            host.auth.request("phone@example.com")["challenge_id"],
            "000000",
            session=True,
        )["token"]
    )
    [key] = host.call(keys_page, "souk_keys", {})
    assert key["name"] == "Claude <b>" and key["souks"] == "all"
    host.call(keys_page, "souk_key_revoke", {"key_id": key["key_id"]})
    assert mcp(port, token, "tools/list")[0] == 401


def test_codes_bind_to_their_verifier_client_and_redirect(served):
    _, port, _ = served
    client = register(port, CLAUDE)[1]["client_id"]
    params = authorize_query(client, CLAUDE)
    code = approve(port, params)[1]["code"]
    # A wrong verifier spends the code, so the right one can't use it after.
    assert exchange(port, code, CLAUDE, client, "w" * 50)[2] == {
        "error": "invalid_grant"
    }
    assert exchange(port, code, CLAUDE, client)[2] == {"error": "invalid_grant"}
    code = approve(port, params)[1]["code"]
    assert exchange(port, code, CLAUDE, client)[0] == 200
    assert exchange(port, code, CLAUDE, client)[2] == {"error": "invalid_grant"}
    other = "https://claude.com/api/mcp/auth_callback"
    both = register(port, CLAUDE, other)[1]["client_id"]
    code = approve(port, authorize_query(both, CLAUDE))[1]["code"]
    assert exchange(port, code, other, both)[2] == {"error": "invalid_grant"}


def test_redirects_outside_the_allowlist_never_happen(served):
    _, port, _ = served
    for uri in (
        "https://evil.example/cb",
        "https://claude.ai.evil.example/cb",
        "https://user@claude.ai/cb",
        "https://claude.ai/cb#frag",
        "http://claude.ai/cb",
        "https://claude.ai/cb",
        CLAUDE + "?x=1",
        GPT,
        "https://chatgpt.com/connector/oauth/a/b",
    ):
        assert register(port, uri) == (400, {"error": "invalid_redirect_uri"})
    client = register(port, CLAUDE)[1]["client_id"]
    for params in (
        authorize_query(client, "https://evil.example/cb"),
        authorize_query(client, GPT),
        authorize_query("c_forged", "https://evil.example/cb"),
        authorize_query(encode_client([GPT], "Mine"), GPT),
    ):
        status, headers, _ = request(
            port, "GET", "/oauth/authorize?" + urlencode(params)
        )
        assert status == 400 and "Location" not in headers
        refused = post(
            port,
            "/oauth/authorize",
            {"challenge_id": "x", "code": "000000", "params": params},
        )
        assert refused[0] == 400 and "redirect" not in refused[1]
    # A request the client can be told about goes back to it, with state and iss.
    bad = authorize_query(client, CLAUDE, code_challenge_method="plain")
    status, headers, _ = request(port, "GET", "/oauth/authorize?" + urlencode(bad))
    sent = parse_qs(urlsplit(headers["Location"]).query)
    assert status == 302 and headers["Location"].startswith(CLAUDE + "?")
    assert sent["error"] == ["invalid_request"] and sent["state"] == ["st-1"]
    assert sent["iss"] == [f"http://127.0.0.1:{port}"]
    elsewhere = authorize_query(client, CLAUDE, resource="https://other.example/mcp")
    location = request(port, "GET", "/oauth/authorize?" + urlencode(elsewhere))[1][
        "Location"
    ]
    assert parse_qs(urlsplit(location).query)["error"] == ["invalid_target"]


def test_every_registered_client_can_authorize(served):
    _, port, _ = served
    callbacks = [
        CLAUDE,
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/AbC_12-x",
        *(f"http://127.0.0.1:{p}/callback" for p in (1, 80, 5555, 65535)),
    ]
    for length in range(1, 41):
        name = "Claude Code é"[:length].strip() or "x" * length
        name = (name + "y" * length)[:length]
        for uri in callbacks:
            client = register(port, uri, name=name)[1]["client_id"]
            query = urlencode(authorize_query(client, uri))
            assert request(port, "GET", "/oauth/authorize?" + query)[0] == 200, name


def test_a_loopback_client_may_come_back_on_another_port(served):
    _, port, _ = served
    registered = "http://localhost:5555/callback"
    client = register(port, registered, "http://127.0.0.1:5555/callback")[1][
        "client_id"
    ]
    later = "http://127.0.0.1:61234/callback"
    redirect, answer = approve(port, authorize_query(client, later))
    assert redirect.startswith(later + "?")
    assert exchange(port, answer["code"], later, client)[0] == 200
    wrong_path = authorize_query(client, "http://localhost:61234/other")
    assert request(port, "GET", "/oauth/authorize?" + urlencode(wrong_path))[0] == 400


def test_an_oauth_token_cannot_make_a_key_and_scope_rules_apply(served):
    # The read-only and per-Souk refusals every key meets are proven in test_keys.py.
    host, port, _ = served
    client = register(port, CLAUDE)[1]["client_id"]
    code = approve(port, authorize_query(client, CLAUDE))[1]["code"]
    token = exchange(port, code, CLAUDE, client)[2]["access_token"]
    made = mcp(
        port,
        token,
        "tools/call",
        {"name": "souk_key_create", "arguments": {"name": "x"}},
    )[1]["result"]
    assert made["isError"] and "keys page" in made["content"][0]["text"]
    grant = host.auth.authorize(token)
    assert grant["access"] == "act" and grant["souks"] is None and not grant["session"]


def mails(directory):
    found = []
    for path in directory.glob("*.json"):
        try:
            found.append(json.loads(path.read_text()))
        except json.JSONDecodeError:
            pass  # The mail thread is still writing this one.
    return found


def wait_for(check, seconds=30.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return check()


def person_row(host, person):
    return host.store.db.execute(
        "SELECT notify, notify_waiting, notified_at FROM persons WHERE id=?", (person,)
    ).fetchone()


def notices(mailbox):
    return [m for m in mails(mailbox) if "text" in m]


@pytest.fixture
def waiting_souk(served):
    """A Souk with an opted-in member, keen, and one who isn't, quiet; ask() opens a card."""
    host, port, mailbox = served
    host.origin = "https://souk.test"
    # Reserved test addresses are never mailed, so the members use an ordinary domain.
    keen, quiet = (
        host.auth.verify(host.auth.request(email)["challenge_id"], "000000")["person"]
        for email in ("keen@souk.network", "quiet@souk.network")
    )
    assert host.call(keen, "souk_notify", {"email": True}) == {"email": True}
    creator = host.auth.verify(
        host.auth.request("creator@example.com")["challenge_id"], "000000"
    )["person"]
    souk = host.call(creator, "souk_create", ORDERS | {"name": "Secret Plans"})
    e = host.engines[souk["souk_id"]]
    with e.delivery_lock:
        for person in (keen, quiet):
            host.auth.join(e, person, ["buyer"], None)
    thread = e.open_thread([keen, quiet])
    cards = iter(range(100))

    def ask(question="Ship the zeppelin?"):
        e.guarded(
            thread,
            "ask",
            {"members": [keen, quiet], "question": question},
            call_id=f"card-{next(cards)}",
        )
        # The host's own visit marks keen as waiting before time moves on.
        assert wait_for(lambda: person_row(host, keen)["notify_waiting"] is not None)

    return host, port, mailbox, e, keen, quiet, ask


def test_an_opted_in_member_gets_one_plain_email_an_hour(waiting_souk):
    host, port, mailbox, e, keen, quiet, ask = waiting_souk
    ask()
    host.advance_clock(301)
    assert wait_for(lambda: notices(mailbox))
    [notice] = notices(mailbox)
    assert notice["to"] == "keen@souk.network"
    assert "Secret Plans" not in notice["text"] and "zeppelin" not in notice["text"]
    assert person_row(host, quiet)["notify_waiting"] is None
    link = notice["text"].split("https://souk.test", 2)[-1].split()[0]
    assert link.startswith("/unsubscribe/")
    # A second card minutes later waits for the hour to pass, then is mailed.
    host.advance_clock(120)
    ask("And the blimp?")
    host.advance_clock(301)
    assert len(notices(mailbox)) == 1
    host.advance_clock(3600)
    assert wait_for(lambda: len(notices(mailbox)) == 2)
    # Turning the emails off and on again keeps the first email's link working.
    host.call(keen, "souk_notify", {"email": False})
    host.call(keen, "souk_notify", {"email": True})
    # A mail scanner fetching the link changes nothing; pressing the button does.
    assert request(port, "GET", link)[0] == 200
    assert person_row(host, keen)["notify"]
    assert post(port, link, {}) == (200, {"stopped": True})
    assert post(port, link, {}) == (200, {"stopped": True})
    assert post(port, "/unsubscribe/nobody", {}) == (200, {"stopped": False})
    assert not person_row(host, keen)["notify"]


def test_reading_the_inbox_soon_sends_no_email(waiting_souk):
    host, _, mailbox, e, keen, _, ask = waiting_souk
    ask()
    host.advance_clock(60)
    host.call(keen, "souk_inbox", {"souk_id": e.souk})
    host.advance_clock(3600)
    row = person_row(host, keen)
    assert row["notify_waiting"] is None and row["notified_at"] is None
    assert notices(mailbox) == []


def test_a_member_skipped_at_the_mail_cap_is_mailed_later(waiting_souk):
    host, _, mailbox, _, keen, _, ask = waiting_souk
    host.auth.mailed["members"] = [(host.clock(), None)] * NOTICES_PER_HOUR
    ask()
    host.advance_clock(301)
    assert person_row(host, keen)["notify_waiting"] is not None
    assert notices(mailbox) == []
    host.advance_clock(3600)
    assert wait_for(lambda: len(notices(mailbox)) == 1)


def test_a_read_only_key_cannot_change_notices(served):
    host, _, _ = served
    signed = host.auth.verify(
        host.auth.request("reader@example.com")["challenge_id"], "000000"
    )
    key = host.auth.issue(signed["person"], access="read")
    with pytest.raises(PermissionError, match="read-only"):
        host.call(host.auth.authorize(key), "souk_notify", {"email": True})


def refresh_exchange(port, refresh_token, client_id, **extra):
    form = urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            **extra,
        }
    ).encode()
    status, headers, text = request(
        port,
        "POST",
        "/oauth/token",
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    return status, headers, json.loads(text)


def test_oauth_refresh_token_rotates_and_respects_key_revocation(served):
    host, port, _ = served
    base = f"http://127.0.0.1:{port}"
    server = json.loads(
        request(port, "GET", "/.well-known/oauth-authorization-server")[2]
    )
    assert "refresh_token" in server["grant_types_supported"]
    chatgpt = "https://chatgpt.com/connector_platform_oauth_redirect"
    client_id = register(port, chatgpt, name="ChatGPT")[1]["client_id"]
    other_id = register(port, CLAUDE, name="Claude")[1]["client_id"]
    code = approve(port, authorize_query(client_id, chatgpt))[1]["code"]
    status, _, granted = exchange(port, code, chatgpt, client_id)
    assert status == 200
    access1, rt1 = granted["access_token"], granted["refresh_token"]
    assert rt1.startswith("souk_rt_")
    # A refresh token is not a bearer API key.
    assert mcp(port, rt1, "tools/list")[0] == 401
    # Wrong client, wrong resource, or unknown client cannot spend it.
    assert refresh_exchange(port, rt1, other_id)[2] == {"error": "invalid_grant"}
    assert refresh_exchange(port, rt1, "c_forged")[2] == {"error": "invalid_client"}
    assert refresh_exchange(port, rt1, client_id, resource="https://other.example/mcp")[
        2
    ] == {"error": "invalid_target"}
    # Even after the 30-day access key expires, the 90-day refresh token mints a new pair.
    host.advance_clock(31 * 86400)
    assert mcp(port, access1, "tools/list")[0] == 401
    status, headers, rotated = refresh_exchange(
        port, rt1, client_id, resource=base + "/mcp"
    )
    assert status == 200 and headers["Cache-Control"] == "no-store"
    access2, rt2 = rotated["access_token"], rotated["refresh_token"]
    assert access2 != access1 and rt2 != rt1
    assert mcp(port, access2, "tools/list")[0] == 200
    # Replaying a spent refresh token fails.
    assert refresh_exchange(port, rt1, client_id)[2] == {"error": "invalid_grant"}
    # Revoking the active key ends its refresh token too.
    assert (
        mcp(port, access2, "tools/call", {"name": "souk_logout", "arguments": {}})[0]
        == 200
    )
    assert mcp(port, access2, "tools/list")[0] == 401
    assert refresh_exchange(port, rt2, client_id)[2] == {"error": "invalid_grant"}


def test_extra_oauth_callbacks_from_env(served, monkeypatch):
    _, port, _ = served
    partner = "https://partner.example/oauth/callback"
    assert register(port, partner) == (400, {"error": "invalid_redirect_uri"})
    monkeypatch.setenv(
        "SOUK_OAUTH_CALLBACKS",
        f" {partner} , http://insecure.example/cb , https://bad.example/cb?x=1 , https://bad.example/cb#f ",
    )
    for bad in (
        "http://insecure.example/cb",
        "https://bad.example/cb?x=1",
        "https://bad.example/cb#f",
    ):
        assert register(port, bad) == (400, {"error": "invalid_redirect_uri"})
    client_id = register(port, partner, name="Partner")[1]["client_id"]
    code = approve(port, authorize_query(client_id, partner))[1]["code"]
    status, _, granted = exchange(port, code, partner, client_id)
    assert status == 200 and mcp(port, granted["access_token"], "tools/list")[0] == 200
    monkeypatch.delenv("SOUK_OAUTH_CALLBACKS")
    assert (
        request(
            port,
            "GET",
            "/oauth/authorize?" + urlencode(authorize_query(client_id, partner)),
        )[0]
        == 400
    )
    assert refresh_exchange(port, granted["refresh_token"], client_id)[2] == {
        "error": "invalid_client"
    }


def test_souk_network_signs_a_person_in_from_its_own_page(served):
    _, port, _ = served
    site = {"Origin": "https://souk.network", "Content-Type": "application/json"}
    status, headers, _ = request(port, "OPTIONS", "/api/auth/code", None, site)
    assert status == 204
    assert headers["Access-Control-Allow-Origin"] == "https://souk.network"
    assert headers["Access-Control-Allow-Methods"] == "POST"
    status, headers, text = request(
        port, "POST", "/api/auth/code", {"email": "site@acme.co"}, site
    )
    assert (
        status == 200
        and headers["Access-Control-Allow-Origin"] == "https://souk.network"
    )
    challenge = json.loads(text)["challenge_id"]
    status, headers, text = request(
        port,
        "POST",
        "/api/auth/verify",
        {"challenge_id": challenge, "code": "000000"},
        site,
    )
    assert (
        status == 200
        and headers["Access-Control-Allow-Origin"] == "https://souk.network"
    )
    assert json.loads(text)["token"]
    # A preview branch of the site may too; nothing else, and no other route.
    preview = {"Origin": "https://redesign.souk-network.pages.dev"}
    assert request(port, "OPTIONS", "/api/auth/verify", None, preview)[0] == 204
    for origin in (
        "https://evil.example",
        "https://souk.network.evil.example",
        "http://souk.network",
    ):
        status, headers, _ = request(
            port, "OPTIONS", "/api/auth/code", None, {"Origin": origin}
        )
        assert status == 404 and "Access-Control-Allow-Origin" not in headers
    status, headers, _ = request(
        port,
        "POST",
        "/oauth/register",
        {"redirect_uris": [CLAUDE], "client_name": "x"},
        site,
    )
    assert "Access-Control-Allow-Origin" not in headers
