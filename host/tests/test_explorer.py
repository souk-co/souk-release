"""Tests for the universal Souk Explorer pages, public listed API, and browser flows."""

import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from helpers import managed_host, sample_templates, serve_host
from mail import FileSender


def _post(origin: str, path: str, body: dict[str, object], token: str | None = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(
        origin + path,
        data=json.dumps(body).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except HTTPError as err:
        raise AssertionError(f"{path} -> {err.code}: {err.read().decode()}") from None


@pytest.mark.parametrize("env", ["dev", "production"])
def test_explorer_routes_and_csp(tmp_path, monkeypatch, env):
    monkeypatch.setenv("SOUK_ENV", env)
    with (
        managed_host(
            tmp_path,
            sample_templates(tmp_path),
            environment=env,
            sender=FileSender(tmp_path / "notices"),
        ) as host,
        serve_host(host) as server,
    ):
        origin = f"http://127.0.0.1:{server.server_port}"
        for path in ("/explorer", "/rooms/abc-123", "/room/abc-123"):
            with urlopen(origin + path, timeout=5) as resp:
                assert resp.status == 200
                assert resp.headers["Content-Type"].startswith("text/html")
                assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
                assert resp.headers["Referrer-Policy"] == "no-referrer"
                assert resp.headers["Cache-Control"] == "no-store"
                body = resp.read().decode()
                assert "Souk Explorer" in body
                assert "{{" not in body
                assert "<script src=" not in body
                assert "<link rel=" not in body
                assert ("000000" in body) == (env == "dev")

        # Home page links to Explorer without breaking markdown skill conversion
        with urlopen(origin + "/", timeout=5) as resp:
            home = resp.read().decode()
            assert 'href="/explorer"' in home
        with urlopen(origin + "/api/agent/skill", timeout=5) as resp:
            skill = resp.read().decode()
            assert f"{origin}/explorer" in skill


def test_explorer_listed_hides_unlisted_and_browser_flow_works(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    with (
        managed_host(
            tmp_path,
            sample_templates(tmp_path),
            environment="dev",
            sender=FileSender(tmp_path / "notices"),
        ) as host,
        serve_host(host) as server,
    ):
        origin = f"http://127.0.0.1:{server.server_port}"
        # 1. Sign in creator via email code (same flow explorer.html uses)
        _, challenge = _post(origin, "/api/auth/code", {"email": "alice@example.com"})
        _, auth = _post(
            origin,
            "/api/auth/verify",
            {
                "challenge_id": challenge["challenge_id"],
                "code": "000000",
                "session": False,
            },
        )
        alice_token = auth["token"]

        program_src = (
            '"""Simple verifiable room."""\n'
            "from souk import Invite, Message, admit, allow, creator_only, reply\n"
            'ROLES = ("owner", "member")\n'
            'CREATOR_ROLES = ("owner",)\n'
            "def on_event(e, s):\n"
            "    if isinstance(e, Invite):\n"
            '        return [admit(e.invitee, e.roles or ("member",))]\n'
            "    if isinstance(e, Message):\n"
            '        return [reply(e.sender, "ack:" + e.text)]\n'
            "    return []\n"
            "def before_tool(c, s):\n"
            '    if c.tool == "revise":\n'
            "        return creator_only(c)\n"
            "    return allow()\n"
        )
        bundle = {"souk.py": program_src, "guide.md": "Read rules before joining."}

        # Create one listed and one unlisted room
        _, listed_room = _post(
            origin,
            "/api/souk_create",
            {"name": "Public Room", "bundle": bundle, "listed": True},
            token=alice_token,
        )
        _, private_room = _post(
            origin,
            "/api/souk_create",
            {"name": "Secret Room", "bundle": bundle, "listed": False},
            token=alice_token,
        )

        # 2. Public /api/explorer/listed exposes only listed room and templates
        with urlopen(origin + "/api/explorer/listed", timeout=5) as resp:
            data = json.loads(resp.read().decode())
        listed_ids = {r["souk_id"] for r in data["listed"]}
        assert listed_room["souk_id"] in listed_ids
        assert private_room["souk_id"] not in listed_ids
        assert any(t["template"] == "sample" for t in data["templates"])

        # 3. Signed-in Explorer fetches program, mints invite link, and opens /invite/
        _, prog = _post(
            origin,
            "/api/souk_program",
            {"souk_id": private_room["souk_id"]},
            token=alice_token,
        )
        assert "souk.py" in prog["bundle"]
        assert "information_flow" in prog

        _, link_resp = _post(
            origin,
            "/api/souk_invite_link",
            {
                "souk_id": private_room["souk_id"],
                "roles": ["member"],
                "uses": 1,
                "days": 7,
            },
            token=alice_token,
        )
        assert link_resp["url"].startswith(origin + "/invite/")

        # /invite/ page renders browser accept widget AND keeps agent instructions
        with urlopen(link_resp["url"], timeout=5) as resp:
            invite_html = resp.read().decode()
            assert "Accept in browser" in invite_html
            assert "souk login" in invite_html
            assert "{{" not in invite_html

        # 4. Second user signs in and accepts invite link via browser API
        _, bob_c = _post(origin, "/api/auth/code", {"email": "bob@example.com"})
        _, bob_auth = _post(
            origin,
            "/api/auth/verify",
            {
                "challenge_id": bob_c["challenge_id"],
                "code": "000000",
                "session": False,
            },
        )
        bob_token = bob_auth["token"]
        _, joined = _post(
            origin,
            "/api/souk_invite_accept",
            {"link": link_resp["url"]},
            token=bob_token,
        )
        assert joined["souk_id"] == private_room["souk_id"]

        # 5. Bob sends a message via Interact API and sees ack in Inbox
        _, sent = _post(
            origin,
            "/api/souk_send",
            {
                "souk_id": private_room["souk_id"],
                "kind": "message",
                "text": "hello",
            },
            token=bob_token,
        )
        assert "event_id" in sent
        _, inbox = _post(
            origin,
            "/api/souk_inbox",
            {"souk_id": private_room["souk_id"]},
            token=bob_token,
        )
        assert any("ack:hello" in json.dumps(row) for row in inbox)
