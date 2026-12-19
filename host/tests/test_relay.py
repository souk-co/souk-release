"""Tests for paired invite links and opt-in Souk-to-Souk relay."""

import pytest
from api import Host
from helpers import ScriptedAgent
from mail import FileSender
from sandbox import Sandbox
from store import Store
from store_scope import watch

T0 = 1_794_000_000.0


def _clock(t=T0):
    now = [t]
    return now, lambda: now[0]


def _host(tmp_path, now_fn, runner_fn=None):
    store = Store(tmp_path / "souk.sqlite")
    problems = watch(store)
    host = Host(
        store,
        None,
        runner_fn or (lambda e: ScriptedAgent([])),
        sandbox=Sandbox(local_unconfined=True),
        sender=FileSender(tmp_path / "mail"),
        environment="dev",
        clock=now_fn,
        concurrency=0,
        interval=3600,
    )
    host.auth.test_code = True
    return host, store, problems


def _user(host, email):
    ch = host.auth.request(email)["challenge_id"]
    person = host.auth.prove(ch, "000000")
    return person, person


def _settle(host, now):
    for _ in range(8):
        for e in [e for e in list(host.engines.built.values()) if e]:
            e.advance(now[0])
            e.deliver()


_INVITE_ROOM_SRC = """
from souk import Invite, admit, allow, creator_only

ROLES = ("member",)
CREATOR_ROLES = ("member",)


def on_event(e, s):
    if isinstance(e, Invite):
        return [admit(e.invitee, e.roles or ("member",))]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        return creator_only(c)
    return allow()
"""


def test_paired_invite_links_preview_and_accept(tmp_path):
    now, now_fn = _clock()
    host, _, problems = _host(tmp_path, now_fn)
    try:
        alice, alice_tok = _user(host, "alice@example.com")
        bob, bob_tok = _user(host, "bob@example.com")
        carol, carol_tok = _user(host, "carol@example.com")
        bundle = {"souk.py": _INVITE_ROOM_SRC, "guide.md": "Open invite room."}
        primary_id = host.call(
            alice_tok,
            "souk_create",
            {"name": "Primary", "bundle": bundle, "listed": True},
        )["souk_id"]
        companion_id = host.call(
            alice_tok,
            "souk_create",
            {"name": "Companion", "bundle": bundle, "listed": True},
        )["souk_id"]

        link = host.call(
            alice_tok,
            "souk_invite_link",
            {
                "souk_id": primary_id,
                "roles": ["member"],
                "uses": 2,
                "also": [{"souk_id": companion_id, "roles": ["member"]}],
            },
            origin="https://souk.test",
        )
        preview = host.invite_preview(link["url"])
        assert preview["souk_id"] == primary_id
        assert len(preview["companions"]) == 1
        assert preview["companions"][0]["souk_id"] == companion_id

        # Bob joins both Primary and Companion in one call.
        joined = host.call(bob_tok, "souk_invite_accept", {"link": link["url"]})
        _settle(host, now)
        assert joined["joined"] and joined["companions"][0]["joined"]
        assert bob in host.engines[primary_id].rows("members")
        assert bob in host.engines[companion_id].rows("members")

        # Carol opts for only_primary=True and joins only Primary.
        only = host.call(
            carol_tok,
            "souk_invite_accept",
            {"link": link["url"], "only_primary": True},
        )
        _settle(host, now)
        assert only["joined"] and "companions" not in only
        assert carol in host.engines[primary_id].rows("members")
        assert carol not in host.engines[companion_id].rows("members")

        # Link is now exhausted (uses=2 spent).
        _, dave_tok = _user(host, "dave@example.com")
        with pytest.raises(PermissionError):
            host.call(dave_tok, "souk_invite_accept", {"link": link["url"]})
        assert not problems
    finally:
        host.close()


def test_relay_isolation_peers_hops_and_dedup(tmp_path):
    now, now_fn = _clock()
    host, _, problems = _host(tmp_path, now_fn)
    try:
        _, alice_tok = _user(host, "alice@example.com")
        ping_src = """
import souk_relay as relay
from souk import Decision, Message, allow, deny, reply
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "go":
        to, depth = e.text.split(":", 1)
        return [relay.send(to, "ping", "r1", {"v": 1}, depth=int(depth))]
    if relay.is_relay(e, "ping"):
        return [relay.reply(e, "ping", {"v": 2})]
    return []
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
"""
        plain_src = """
from souk import Decision, allow, deny
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    return []
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
"""
        s1 = host.call(
            alice_tok,
            "souk_create",
            {"name": "S1", "bundle": {"souk.py": ping_src, "guide.md": "g"}},
        )["souk_id"]
        s2 = host.call(
            alice_tok,
            "souk_create",
            {"name": "S2", "bundle": {"souk.py": ping_src, "guide.md": "g"}},
        )["souk_id"]
        s_plain = host.call(
            alice_tok,
            "souk_create",
            {"name": "Plain", "bundle": {"souk.py": plain_src, "guide.md": "g"}},
        )["souk_id"]

        # Relaying to non-relay Souk and missing Souk fail with the same opaque error.
        host.call(
            alice_tok,
            "souk_send",
            {"souk_id": s1, "kind": "go", "text": f"{s_plain}:0"},
        )
        host.call(
            alice_tok,
            "souk_send",
            {"souk_id": s1, "kind": "go", "text": "missing-souk:0"},
        )
        _settle(host, now)
        errs = [
            r["result"]["error"]
            for r in host.engines[s1].rows("tool_journal").values()
            if r["tool"] == "relay.send" and r["state"] == "failed"
        ]
        assert errs == [
            "target souk does not accept relays",
            "target souk does not accept relays",
        ]

        # Bidirectional ping-pong terminates cleanly at MAX_RELAY_HOPS without deadlock.
        host.call(
            alice_tok, "souk_send", {"souk_id": s1, "kind": "go", "text": f"{s2}:0"}
        )
        _settle(host, now)
        relays_s2 = [
            ev
            for ev in host.store.events(s2)
            if ev["kind"] == "Input" and ev["payload"]["kind"] == "relay"
        ]
        assert 1 <= len(relays_s2) <= 3
        assert "Relay:" in host.call(alice_tok, "souk_guide", {"souk_id": s1})
        assert not problems
    finally:
        host.close()
