"""Ending a Souk: souk_delete asks for the host tool delete, which the Souk's program decides
as it decides revise; a program that states no rule lets a member delete only a Souk nobody
else has ever joined. Deletion is permanent and leaves a public change record."""

import os
import time

import pytest
from api import Host
from helpers import managed_host
from records import Records, souk_ref
from souk_sdk import Joined, Member

HEAD = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def _creator(c):
    if c.origin == "member" and c.args.get("by") == c.args.get("creator"):
        return Decision("allow", {"rule": "governance"})
    return deny("Only this Souk's creator can act on it.")
def _program(c):
    if c.origin == "program":
        return Decision("allow", {"rule": "governance"})
    return deny("This Souk acts only by its own program's decision.")
def before_tool(c, s):
    if c.tool == "revise":
        return _creator(c)
"""
PLAIN = HEAD + "    return allow()\ndef on_event(e, s): return []\n"
PERMANENT = (
    HEAD
    + """    if c.tool == "delete":
        return deny("This Souk is permanent.")
    return allow()
def on_event(e, s): return []
"""
)
MAJORITY = (
    HEAD
    + """    if c.tool == "delete":
        return approve_by(sorted(s.snapshot["members"]))
    return allow()
def on_event(e, s): return []
"""
)
ITSELF = (
    HEAD
    + """    if c.tool == "delete":
        return _program(c)
    return allow()
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "finish":
        return [call("delete")]
    return []
"""
)


@pytest.fixture
def host(tmp_path):
    with managed_host(tmp_path, environment="prod") as h:
        h.records = h.store.records = Records(h.store, os.urandom(32))
        yield h


def made(host, source, members=()):
    bundle = {"souk.py": source, "guide.md": "A desk."}
    souk = host.create("owner", {"bundle": bundle, "listed": True})["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("owner", ("member",)), souk=souk))
    for person in members:
        e.receive(Joined(Member(person, ("member",)), souk=souk))
    return e


def gone(host, souk):
    """Gone from the store, the member's list, discovery and the guide."""
    assert souk not in host.store.instances() and souk not in host.engines
    assert souk not in [s["souk_id"] for s in host.call("owner", "souk_list", {})]
    assert souk not in [s["souk_id"] for s in host.call("x", "souk_discover", {})]
    with pytest.raises(PermissionError):
        host.call("owner", "souk_guide", {"souk_id": souk})
    return True


def test_the_only_member_deletes_on_any_host(host):
    e = made(host, PLAIN)
    link = host.call(
        "owner", "souk_invite_link", {"souk_id": e.souk, "roles": ["member"]}
    )
    # A record names the Souk (an operator's grant would): its deletion is recorded too.
    host.store.records.append("operator_read", {"souk": souk_ref(e.souk)})
    deleted = host.call("owner", "souk_delete", {"souk_id": e.souk})
    assert deleted["deleted"] is True and "permanently" in deleted["note"]
    assert gone(host, e.souk)
    with pytest.raises(PermissionError, match="its Souk was deleted"):
        host.invite_preview(link["url"])
    assert host.records.since()["records"][-1]["kind"] == "souk_deleted"


def test_with_no_rule_anyone_who_ever_joined_blocks_it(host):
    e = made(host, PLAIN, members=("bob",))
    with pytest.raises(PermissionError, match="no rule for ending a Souk others"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    # Gone from today's members, still in the Souk's history.
    host.store.db.execute("DELETE FROM members WHERE souk=? AND id='bob'", (e.souk,))
    with pytest.raises(PermissionError, match="no rule"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    assert e.souk in host.engines


def test_who_may_not_ask(host):
    e = made(host, PLAIN)
    with pytest.raises(PermissionError):
        host.call("stranger", "souk_delete", {"souk_id": e.souk})
    reader = dict(person="owner", id=None, souks=None, access="read", session=False)
    with pytest.raises(PermissionError, match="read-only"):
        host.call(reader | {"expires": None}, "souk_delete", {"souk_id": e.souk})
    narrow = dict(reader, access="act", souks=["other"], expires=None)
    with pytest.raises(PermissionError, match="doesn't cover"):
        host.call(narrow, "souk_delete", {"souk_id": e.souk})
    page = dict(reader, access="act", session=True, expires=None)
    with pytest.raises(PermissionError, match="only manages API keys"):
        host.call(page, "souk_delete", {"souk_id": e.souk})
    host.store.put(e.souk, "runs", "r1", {"state": "active", "thread": None})
    with pytest.raises(ValueError, match="active run"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    assert e.souk in host.engines


def test_a_permanent_souk_refuses_even_its_only_member(host):
    e = made(host, PERMANENT)
    with pytest.raises(PermissionError, match="This Souk is permanent."):
        host.call("owner", "souk_delete", {"souk_id": e.souk})


def test_members_approve_then_it_is_gone_and_a_refusal_keeps_it(host):
    e = made(host, MAJORITY, members=("bob",))
    asked = host.call("owner", "souk_delete", {"souk_id": e.souk})
    assert asked["approval"] == "pending"
    (q,) = [k for k, x in e.rows("questions").items() if "approve" in x["options"]]
    e.answer(q, "owner", "approve", at=20)
    e.answer(q, "bob", "reject", at=21)
    assert e.souk in host.engines
    host.call("owner", "souk_delete", {"souk_id": e.souk})
    (q,) = [
        k
        for k, x in e.rows("questions").items()
        if "approve" in x["options"] and not x["answers"]
    ]
    e.answer(q, "owner", "approve", at=30)
    e.answer(q, "bob", "approve", at=31)
    deadline = time.time() + 10
    while e.souk in host.engines and time.time() < deadline:
        time.sleep(0.05)
    assert gone(host, e.souk)


def test_a_program_ends_itself_and_the_amin_never_may(host):
    e = made(host, ITSELF, members=("bob",))
    denied = e.guarded(None, "delete", {}, call_id="d:agent", origin="agent")
    assert denied["state"] == "denied" and e.souk in host.engines
    with pytest.raises(PermissionError, match="its own program's decision"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    host.call("bob", "souk_send", {"souk_id": e.souk, "text": "", "kind": "finish"})
    deadline = time.time() + 10
    while e.souk in host.engines and time.time() < deadline:
        time.sleep(0.05)
    assert gone(host, e.souk)


@pytest.mark.parametrize(
    "rule, owner, bob",
    [
        ("_creator(c)", "deleted", "Only this Souk's creator can act on it."),
        ("_program(c)", "its own program's decision", "its own program"),
        ("approve_by(sorted(s.snapshot['members']))", "pending", "pending"),
        ("approve_by(sorted(s.snapshot['members']), needed=1)", "pending", "pending"),
    ],
)
def test_each_governance_rule_decides_delete_as_it_decides_revise(
    host, rule, owner, bob
):
    source = (
        HEAD.replace(
            'if c.tool == "revise":\n        return _creator(c)',
            f'if c.tool in ("revise", "delete"):\n        return {rule}',
        )
        + "    return allow()\ndef on_event(e, s): return []\n"
    )
    for person, expected in (("bob", bob), ("owner", owner)):
        e = made(host, source, members=("bob",))
        if expected in ("deleted", "pending"):
            result = host.call(person, "souk_delete", {"souk_id": e.souk})
            key = "deleted" if expected == "deleted" else "approval"
            assert key in result
        else:
            with pytest.raises(PermissionError, match=expected):
                host.call(person, "souk_delete", {"souk_id": e.souk})


def test_someone_who_joins_before_the_removal_stops_a_fallback_deletion(
    host, monkeypatch
):
    e = made(host, PLAIN)
    remove = Host.remove_souk

    def join_first(self, souk_id):
        # Bob accepts an invite in the moment between the decision and the removal.
        e.receive(Joined(Member("bob", ("member",)), souk=souk_id))
        return remove(self, souk_id)

    monkeypatch.setattr(Host, "remove_souk", join_first)
    with pytest.raises(PermissionError, match="no rule for ending a Souk others"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    assert e.souk in host.store.instances()
    assert not host.store.row("souks", e.souk, "ending")


CATCH_ALL = (
    HEAD
    + """    if c.origin == "member":
        return _creator(c)
    return allow()
def on_event(e, s): return []
"""
)


def test_a_rule_that_never_names_delete_gets_the_fallback(host):
    e = made(host, CATCH_ALL, members=("bob",))
    with pytest.raises(PermissionError, match="no rule for ending a Souk others"):
        host.call("owner", "souk_delete", {"souk_id": e.souk})
    alone = made(host, CATCH_ALL)
    assert host.call("owner", "souk_delete", {"souk_id": alone.souk})["deleted"]


def test_an_approval_during_a_run_waits_for_it_and_never_claims_too_early(host):
    e = made(host, MAJORITY, members=("bob",))
    host.call("owner", "souk_delete", {"souk_id": e.souk})
    (q,) = [k for k, x in e.rows("questions").items() if "approve" in x["options"]]
    host.store.put(e.souk, "runs", "r1", {"state": "active", "thread": None})
    e.answer(q, "owner", "approve", at=20)
    e.answer(q, "bob", "approve", at=21)
    time.sleep(2.5)
    assert e.souk in host.store.instances()
    (row,) = [r for r in e.rows("tool_journal").values() if r["tool"] == "delete"]
    assert row["result"] == {"ending": True}
    host.store.put(e.souk, "runs", "r1", {"state": "done", "thread": None})
    deadline = time.time() + 10
    while e.souk in host.engines and time.time() < deadline:
        time.sleep(0.05)
    assert gone(host, e.souk)


def test_dev_retires_only_a_failed_journeys_idle_souks(host):
    host.stopped.set()
    host.advancer.join()
    for person, email in (
        ("owner", f"journey-{'a' * 32}-owner@example.com"),
        ("buyer", f"journey-{'b' * 32}-buyer@example.com"),
        ("real", "real@example.com"),
    ):
        host.store.db.execute(
            "INSERT INTO persons (id, email) VALUES (?,?)", (person, email)
        )
    journey = made(host, PLAIN, members=("buyer",)).souk
    # A real person who joined and left still keeps it.
    joined = made(host, PLAIN, members=("real",))
    joined.leave(joined.rows("members")["real"], time.time())
    real = host.create("real", {"bundle": {"souk.py": PLAIN, "guide.md": "A desk."}})
    souks = {journey, joined.souk, real["souk_id"]}
    now = time.time()

    def retire(days, environment="dev"):
        host.clock, host.environment, host.retire_hour = (
            lambda: now + days * 86400,
            environment,
            None,
        )
        host.retire_journeys()

    retire(4, "prod")
    retire(2)
    assert souks <= host.store.instances().keys()
    retire(4)
    assert gone(host, journey)
    assert souks - {journey} <= host.store.instances().keys()
