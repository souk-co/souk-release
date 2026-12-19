"""A Souk key that is an OAuth 2.0 grant: refreshed by the host, rotated, never shown."""

import base64
import json
import threading
import time
from urllib.parse import parse_qs, quote_plus

import pytest
import tool_keys
from souk_sdk import Member, Message
from test_program_calls_out import BUNDLE, host, quotes, settled  # noqa: F401

CLIENT_SECRET = "client-secret-0123456789"
REFRESHES = [f"refresh/{i}+abcdefgh=" for i in range(5)]
ACCESSES = [f"access-{i}-abcdefgh" for i in range(5)]
X_BUNDLE = {
    "souk.py": BUNDLE["souk.py"].replace(
        'network=["api.example.com"], auth="feed"', 'network=["api.x.com"], auth="x"'
    ),
    "guide.md": "Quotes.",
}
INVALID = json.dumps(
    {
        "error": "invalid_request",
        "error_description": "Value passed for the token was invalid.",
    }
)


def grant(**fields):
    return dict(
        token_url="https://api.x.com/2/oauth2/token",
        client_id="client-id",
        client_secret=CLIENT_SECRET,
        refresh_token=REFRESHES[0],
        **fields,
    )


@pytest.fixture
def x(monkeypatch):
    """A fake X: a token endpoint that rotates refresh tokens and spends each once, and an
    API that accepts only the newest access token."""
    import tool_fetch

    state = dict(
        refresh=REFRESHES[0], issued=0, live=None, refused=None, omit=(), echo=None
    )
    seen, gate = [], threading.Event()
    gate.set()

    def send(server, address, port, method, target, headers, body, limit, deadline):
        seen.append(
            dict(
                target=target,
                headers=headers,
                body=body,
                left=deadline - time.monotonic(),
            )
        )
        if target == "/2/oauth2/token":
            gate.wait(10)
            basic = base64.b64encode(f"client-id:{CLIENT_SECRET}".encode()).decode()
            assert headers["Authorization"] == "Basic " + basic
            sent = parse_qs(body)
            if state["refused"] or sent["refresh_token"] != [state["refresh"]]:
                return 400, {}, (state["refused"] or INVALID).encode()
            state["issued"] += 1
            n = state["issued"]
            state.update(refresh=REFRESHES[n], live=ACCESSES[n])
            reply = dict(
                access_token=ACCESSES[n], refresh_token=REFRESHES[n], expires_in=7200
            )
            reply = {k: v for k, v in reply.items() if k not in state["omit"]}
            return 200, {}, json.dumps(reply).encode()
        if headers.get("Authorization") != f"Bearer {state['live']}":
            return 401, {}, b'{"title":"Unauthorized"}'
        if state["echo"]:
            return 403, {}, f"you sent {headers['Authorization']}".encode()
        return 200, {}, b"42"

    monkeypatch.setattr(tool_fetch, "resolve", lambda server, port: ["93.184.216.34"])
    monkeypatch.setattr(tool_fetch, "send", send)
    return state, seen, gate


def souk_with(host, key):  # noqa: F811
    souk = host.call(
        "owner", "souk_create", {"bundle": X_BUNDLE, "tool_keys": {"x": key}}
    )["souk_id"]
    return souk, host.engines[souk]


def quote(e, souk):
    e.receive(Message(Member("owner"), "quote https://api.x.com/2/p", souk=souk))
    settled(e)
    return quotes(e)[-1]


def secrets_absent(host, e, souk, *responses):  # noqa: F811
    dump = "\n".join(host.store.db.iterdump())
    shown = json.dumps([e.rows("tool_journal"), list(e.store.events(souk)), responses])
    for secret in (CLIENT_SECRET, *REFRESHES, *ACCESSES):
        assert secret not in dump and secret not in shown


def test_an_expired_grant_is_refreshed_rotated_and_kept(host, x):  # noqa: F811
    state, seen, _ = x
    souk, e = souk_with(host, grant(access_token="stale", expires_at=time.time() - 1))
    assert quote(e, souk)["result"] == {"text": "42"}
    assert [s["target"] for s in seen] == ["/2/oauth2/token", "/2/p"]
    held = tool_keys.read(host.store, souk, "x")
    assert held["refresh_token"] == REFRESHES[1] and held["access_token"] == ACCESSES[1]
    assert held["expires_at"] > time.time() + 7000
    # Within its life the token is reused; no refresh.
    assert quote(e, souk)["result"] == {"text": "42"}
    assert [s["target"] for s in seen][2:] == ["/2/p"]
    # Two hours on, the host refreshes on its own with the rotated refresh token.
    tool_keys.put(host.store, souk, "x", held | {"expires_at": time.time() + 30})
    assert quote(e, souk)["result"] == {"text": "42"}
    assert state["issued"] == 2
    secrets_absent(host, e, souk)


def test_a_401_refreshes_once_and_sends_again(host, x):  # noqa: F811
    state, seen, _ = x
    souk, e = souk_with(
        host, grant(access_token="revoked-early", expires_at=time.time() + 3600)
    )
    assert quote(e, souk)["result"] == {"text": "42"}
    assert [s["target"] for s in seen] == ["/2/p", "/2/oauth2/token", "/2/p"]
    assert state["issued"] == 1
    secrets_absent(host, e, souk)


def test_concurrent_calls_spend_one_refresh(host, x):  # noqa: F811
    state, seen, gate = x
    souk, e = souk_with(host, grant())
    gate.clear()
    for i in range(4):
        e.receive(Message(Member("owner"), f"quote https://api.x.com/2/{i}", souk=souk))
    time.sleep(0.3)
    gate.set()
    settled(e)
    assert [c["state"] for c in quotes(e)] == ["done"] * 4
    assert state["issued"] == 1
    assert [s["target"] for s in seen].count("/2/oauth2/token") == 1


def test_a_revoked_grant_fails_the_call_with_the_providers_words(host, x):  # noqa: F811
    state, seen, _ = x
    state["refused"] = INVALID.replace("invalid.", f"invalid: {REFRESHES[0]}")
    souk, e = souk_with(host, grant())
    failed = quote(e, souk)
    assert failed["state"] == "failed"
    error = failed["result"]["error"]
    assert "refreshing the key x got HTTP 400" in error
    assert "Value passed for the token was invalid: <key>" in error
    assert [s["target"] for s in seen] == ["/2/oauth2/token"]
    assert tool_keys.read(host.store, souk, "x")["refresh_token"] == REFRESHES[0]
    secrets_absent(host, e, souk)


def test_a_grant_is_checked_sealed_and_replaced_by_a_fixed_key(host, x):  # noqa: F811
    with pytest.raises(ValueError, match="without refresh_token"):
        souk_with(host, grant() | {"refresh_token": ""})
    with pytest.raises(ValueError, match="must be https"):
        souk_with(host, grant() | {"token_url": "http://api.x.com/2/oauth2/token"})
    souk, e = souk_with(host, grant())
    replaced = host.call(
        "owner", "souk_revise", {"souk_id": souk, "tool_keys": {"x": "fixed-key"}}
    )
    assert tool_keys.read(host.store, souk, "x") == "fixed-key"
    assert not host.store.db.execute("SELECT * FROM tool_grants").fetchall()
    secrets_absent(host, e, souk, replaced)


def test_a_reply_without_expires_in_or_access_token_keeps_the_rotated_token(host, x):  # noqa: F811
    state, _, _ = x
    state["omit"] = ("expires_in",)
    souk, e = souk_with(host, grant())
    assert quote(e, souk)["result"] == {"text": "42"}
    state["omit"] = ("access_token",)
    tool_keys.put(
        host.store, souk, "x", tool_keys.read(host.store, souk, "x") | {"expires_at": 0}
    )
    assert quote(e, souk)["state"] == "failed"
    # The provider rotated to REFRESHES[2]; losing it would kill the grant.
    assert tool_keys.read(host.store, souk, "x")["refresh_token"] == REFRESHES[2]
    state["omit"] = ()
    assert quote(e, souk)["result"] == {"text": "42"}


def test_a_refresh_has_its_own_deadline(host, x):  # noqa: F811
    _, seen, _ = x
    souk, _ = souk_with(host, grant())
    request = dict(url="https://api.x.com/2/p", method="GET", headers={}, body=None)
    rules = {"x": ["api.x.com"]}
    tool_keys.fetch(
        host.store,
        souk,
        "x",
        "Authorization",
        request,
        rules,
        1 << 10,
        time.monotonic() + 0.5,
    )
    assert seen[0]["target"] == "/2/oauth2/token" and seen[0]["left"] > 20


def test_a_spent_refresh_token_cant_be_installed_again(host, x):  # noqa: F811
    souk, e = souk_with(host, grant())
    quote(e, souk)
    with pytest.raises(ValueError, match="already spent"):
        host.call(
            "owner", "souk_revise", {"souk_id": souk, "tool_keys": {"x": grant()}}
        )
    assert tool_keys.read(host.store, souk, "x")["refresh_token"] == REFRESHES[1]
    fresh = grant() | {"refresh_token": "refresh-fresh-from-the-provider"}
    host.call("owner", "souk_revise", {"souk_id": souk, "tool_keys": {"x": fresh}})
    assert (
        tool_keys.read(host.store, souk, "x")["refresh_token"] == fresh["refresh_token"]
    )


def test_every_form_of_a_secret_is_redacted(host, x):  # noqa: F811
    state, _, _ = x
    basic = base64.b64encode(f"client-id:{CLIENT_SECRET}".encode()).decode()
    state["refused"] = (
        f"bad {REFRESHES[0]} {quote_plus(REFRESHES[0])} {CLIENT_SECRET} Basic {basic}"
    )
    souk, e = souk_with(host, grant())
    error = quote(e, souk)["result"]["error"]
    assert "HTTP 400" in error and error.count("<key>") == 4
    state["refused"], state["echo"] = None, True
    echoed = quote(e, souk)
    assert echoed["result"] == {"text": "you sent Bearer <key>"}
    secrets_absent(host, e, souk)


def test_a_refresh_in_flight_doesnt_bring_back_a_deleted_key(host, x):  # noqa: F811
    _, _, gate = x
    souk, _ = souk_with(host, grant())
    gate.clear()
    done = []
    worker = threading.Thread(
        target=lambda: done.append(
            tool_keys.token(host.store, souk, "x", {"x": ["api.x.com"]})
        )
    )
    worker.start()
    time.sleep(0.2)
    host.store.delete(souk)
    gate.set()
    worker.join(10)
    assert done == [ACCESSES[1]] and tool_keys.read(host.store, souk, "x") is None
