"""Operators read a Souk's log, traces and files only under that Souk's debug_read grant, and its
members see each grant and each read."""

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from api import Host
from helpers import ScriptedAgent
from sandbox import Sandbox
from souk_sdk import Joined, Member
from store import Store
from tools import DEBUG_EVERY_MEMBER, DEBUG_OPEN, DEBUG_OWN_RULE, DEBUG_REFUSED

SOUKS = Path(__file__).resolve().parents[2] / "templates"
TOKEN = "operator-token"
PLAIN = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s): return []
def before_tool(c, s):
    if c.tool == "revise":
        return deny("Closed.")
    return allow()
"""
OPEN = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s): return []
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    if c.tool == "debug_read":
        return Decision("allow", {"rule": "governance"})
    return allow()
"""


@pytest.fixture
def served(tmp_path):
    from helpers import managed_host, serve_host

    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        host.operator_token_sha256 = hashlib.sha256(TOKEN.encode()).hexdigest()
        # Saved traces as the Postgres sink answers them: every Souk the host has.
        host.traces = SimpleNamespace(
            souks=lambda: [{"souk": s} for s in host.store.instances()],
            souk=lambda s: {"events": [s], "runs": []},
            search=lambda table, **query: {"rows": [query], "more": False},
        )
        with serve_host(host) as server:

            def http(path, body=None, token=TOKEN):
                data = None if body is None else json.dumps(body).encode()
                request = Request(f"http://127.0.0.1:{server.server_port}{path}", data)
                request.add_header("Authorization", "Bearer " + token)
                try:
                    with urlopen(request, timeout=10) as response:
                        raw = response.read()
                        kind = response.headers["Content-Type"]
                        return (
                            response.status,
                            json.loads(raw) if "json" in kind else raw,
                        )
                except HTTPError as error:
                    return error.code, json.loads(error.read())

            yield host, http


def a_souk(host, program, members=("alice", "bob")):
    souk = host.create("owner", {"bundle": {"souk.py": program, "guide.md": "A desk."}})
    e = host.engines[souk["souk_id"]]
    for person in members:
        e.receive(Joined(Member(person, ("member",)), souk=e.souk))
    return e


def test_a_plain_allow_asks_every_member_and_reads_wait_for_all(served):
    host, http = served
    e, other = a_souk(host, PLAIN), a_souk(host, PLAIN)
    data = base64.b64encode(b"the member's file").decode()
    file = dict(filename="notes.txt", mime_type="text/plain", data_base64=data)
    sent = host.call(
        "alice", "souk_send", dict(souk_id=e.souk, text="hi", files=[file])
    )
    files = f"/api/operator/souks/{e.souk}/files"
    assert http(files)[0] == 403
    assert http("/api/operator/souks") == (200, [])
    status, asked = http(
        f"/api/operator/souks/{e.souk}/request", {"question": "Why so slow?"}
    )
    assert status == 200 and asked["state"] == "pending"
    card = e.rows("questions")[asked["call_id"]]
    assert sorted(card["members"]) == ["alice", "bob", "owner"]
    assert card["until"] == asked["until"] > host.clock() + 3 * 86400 - 60
    assert "Why so slow?" in json.loads(card["prompt"])["text"]
    for person in ("alice", "owner"):
        host.call(
            person,
            "souk_answer",
            dict(souk_id=e.souk, question_id=card["id"], value="approve"),
        )
    assert http(files)[0] == 403
    host.call(
        "bob",
        "souk_answer",
        dict(souk_id=e.souk, question_id=card["id"], value="approve"),
    )
    status, listed = http(files)
    assert status == 200 and listed[0]["filename"] == "notes.txt"
    assert listed[0]["message_id"] == sent["event_id"] and listed[0]["bytes"] == 17
    assert http(f"{files}/{sent['event_id']}/0") == (200, b"the member's file")
    assert http(f"/api/operator/runs?souk={e.souk}")[0] == 200
    assert http("/api/operator/runs")[0] == 403
    assert http(f"/api/operator/souks/{other.souk}")[0] == 403
    assert http("/api/operator/souks") == (200, [{"souk": e.souk}])
    log = host.call("bob", "souk_debug", dict(souk_id=e.souk))
    (grant,) = log["grants"]
    assert grant["live"] and grant["question"] == "Why so slow?"
    assert sorted(grant["approved_by"]) == ["alice", "bob", "owner"]
    assert [r["route"] for r in log["reads"]] == [
        f"souks/{e.souk}/files",
        f"souks/{e.souk}/files/{sent['event_id']}/0",
        "runs",
        "souks",
    ]
    assert log["reads"][2]["query"] == {"souk": e.souk}
    with pytest.raises(PermissionError):
        host.call("stranger", "souk_debug", dict(souk_id=e.souk))
    # The grant lapses after its days.
    host.advance_clock(3 * 86400)
    assert http(files)[0] == 403
    assert not host.call("bob", "souk_debug", dict(souk_id=e.souk))["grants"][0]["live"]


def test_a_program_that_opens_itself_is_read_without_cards(served):
    host, http = served
    e = a_souk(host, OPEN)
    asked = http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 1})[
        1
    ]
    assert asked["state"] == "done" and not e.rows("questions")
    assert http(f"/api/operator/souks/{e.souk}")[0] == 200
    (grant,) = host.call("alice", "souk_debug", dict(souk_id=e.souk))["grants"]
    assert grant["approved_by"] == "program"
    # Only an operator's request, and within the host's bounds.
    assert (
        http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 15})[0]
        == 400
    )
    assert (
        http(f"/api/operator/souks/{e.souk}/request", {"question": "Q"}, "x")[0] == 401
    )
    done = e.guarded(
        None,
        "debug_read",
        dict(question="Q", days=1, until=host.clock() + 60),
        call_id="p",
    )
    assert done["state"] == "failed"


def test_workspace_files_are_read_only_under_a_grant(served):
    host, http = served
    e = a_souk(host, OPEN)
    thread = e.open_thread(["alice"])
    saved = {thread: {"notes.md": b"the Amin's notes"}}

    def workspace(thread, path=None):
        # The runtime runner's answer: sizes by path, or one file's bytes.
        files = saved.get(thread, {})
        if path is None:
            return {p: len(data) for p, data in files.items()}
        if path not in files:
            raise ValueError("no such file in this thread's workspace")
        return files[path]

    e.workspace = workspace
    listing = f"/api/operator/souks/{e.souk}/files"
    one = f"/api/operator/souks/{e.souk}/workspace?thread={thread}&path=notes.md"
    host.operator_read = "consent"
    assert http(listing)[0] == http(one)[0] == 403
    http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 1})
    assert http(listing) == (200, [dict(thread=thread, path="notes.md", bytes=16)])
    assert http(one) == (200, b"the Amin's notes")
    assert http(one.replace("notes.md", "other.md"))[0] == 400
    reads = host.call("alice", "souk_debug", dict(souk_id=e.souk))["reads"]
    assert reads[-1]["query"] == {"thread": thread, "path": "notes.md"}


def test_open_mode_reads_every_souk_and_records_nothing(served):
    host, http = served
    host.operator_read = "open"
    e = a_souk(host, PLAIN)
    assert http(f"/api/operator/souks/{e.souk}/files") == (200, [])
    assert http("/api/operator/runs")[0] == 200
    assert host.call("alice", "souk_debug", dict(souk_id=e.souk)) == dict(
        grants=[], reads=[]
    )


ASKS = PLAIN.replace(
    "return allow()",
    'return approve_by(["alice"]) if c.tool == "debug_read" else allow()',
)


@pytest.mark.parametrize(
    "program, sentence",
    [
        (OPEN, DEBUG_OPEN),
        (PLAIN, DEBUG_EVERY_MEMBER),
        (ASKS, DEBUG_OWN_RULE),
        (PLAIN.replace("return allow()", 'return deny("No.")'), DEBUG_REFUSED),
        (PLAIN.replace("return allow()", "return 1 / 0"), DEBUG_REFUSED),
    ],
)
def test_a_souks_rule_for_operators_shows_before_joining(served, program, sentence):
    host, _ = served
    e = a_souk(host, program)
    made = host.call(
        "owner", "souk_invite_link", dict(souk_id=e.souk, roles=["member"])
    )
    logged = len(e.store.events(e.souk))
    assert host.invite_preview(made["url"])["operators_reads"] == sentence
    assert sentence in host.call("alice", "souk_guide", dict(souk_id=e.souk))
    # Asking the program logs nothing and asks nobody.
    assert len(e.store.events(e.souk)) == logged and not e.rows("questions")


def test_operator_grants_and_reads_are_public_records_naming_the_souk_by_hash(served):
    from records import Records, souk_ref

    host, http = served
    host.store.records = Records(host.store, bytes(32))
    e = a_souk(host, OPEN)
    http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 1})
    assert http(f"/api/operator/souks/{e.souk}")[0] == 200
    published = host.store.records.since()["records"]
    assert [(r["kind"], r["body"]["souk"]) for r in published] == [
        ("operator_grant", souk_ref(e.souk)),
        ("operator_read", souk_ref(e.souk)),
    ]
    # Anyone who knows the id finds it; the records themselves never carry the id.
    assert e.souk not in json.dumps(published)


def test_open_reads_cant_be_switched_on_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_OPERATOR_READ", "open")
    with pytest.raises(ValueError, match="only on Dev"):
        Host(
            Store(tmp_path / "host.sqlite"),
            SOUKS,
            lambda e: ScriptedAgent([]),
            sandbox=Sandbox(local_unconfined=True),
            environment="prod",
        )


def a_file(text):
    data = base64.b64encode(text.encode()).decode()
    return dict(filename="f.txt", mime_type="text/plain", data_base64=data)


def approve(host, e, card, *people):
    for person in people:
        answer = dict(souk_id=e.souk, question_id=card, value="approve")
        host.call(person, "souk_answer", answer)


def test_a_member_who_joins_while_a_card_is_open_is_asked_too(served):
    host, http = served
    e = a_souk(host, PLAIN, members=("alice",))
    card = http(f"/api/operator/souks/{e.souk}/request", {"question": "Q"})[1][
        "call_id"
    ]
    e.receive(Joined(Member("carol", ("member",)), souk=e.souk))
    assert sorted(e.rows("questions")[card]["members"]) == ["alice", "carol", "owner"]
    files = [a_file("carol's")]
    sent = host.call("carol", "souk_send", dict(souk_id=e.souk, text="hi", files=files))
    file = f"/api/operator/souks/{e.souk}/files/{sent['event_id']}/0"
    approve(host, e, card, "alice", "owner")
    assert http(file)[0] == 403
    approve(host, e, card, "carol")
    assert http(file) == (200, b"carol's")
    (grant,) = host.call("carol", "souk_debug", dict(souk_id=e.souk))["grants"]
    assert sorted(grant["approved_by"]) == ["alice", "carol", "owner"]


def test_a_join_ends_a_grant_the_members_gave_before(served):
    host, http = served
    e = a_souk(host, PLAIN, members=("alice",))
    card = http(f"/api/operator/souks/{e.souk}/request", {"question": "Q"})[1][
        "call_id"
    ]
    approve(host, e, card, "alice", "owner")
    files = f"/api/operator/souks/{e.souk}/files"
    assert http(files)[0] == 200
    e.receive(Joined(Member("carol", ("member",)), souk=e.souk))
    assert http(files)[0] == 403
    (grant,) = host.call("carol", "souk_debug", dict(souk_id=e.souk))["grants"]
    assert not grant["live"]


NOTICED = "REVISION_NOTICE = 100\n"
CLOSED = NOTICED + PLAIN.replace(
    'return deny("Closed.")',
    'return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")',
)


def test_a_revision_to_open_reads_earlier_words_only_with_every_members_approval(
    served, monkeypatch
):
    host, http = served
    monkeypatch.setenv("SOUK_ENV", "prod")
    e = a_souk(host, CLOSED, members=("alice",))
    assert e.notice_engaged()
    link = host.call(
        "owner", "souk_invite_link", dict(souk_id=e.souk, roles=["member"])
    )
    files = [a_file("alice's")]
    sent = host.call("alice", "souk_send", dict(souk_id=e.souk, text="hi", files=files))
    bundle = {"souk.py": NOTICED + OPEN, "guide.md": "A desk."}
    done = host.call("owner", "souk_revise", {"souk_id": e.souk, "bundle": bundle})
    assert done["effective_at"] > host.clock()
    # Joined during the notice, so bob's words predate the revision too.
    e.receive(Joined(Member("bob", ("member",)), souk=e.souk))
    host.advance_clock(100)
    assert e.program()[0] == done["revision"]
    assert host.invite_preview(link["url"])["operators_reads"] == DEBUG_EVERY_MEMBER
    asked = http(f"/api/operator/souks/{e.souk}/request", {"question": "Q"})[1]
    assert asked["state"] == "pending"
    card = e.rows("questions")[asked["call_id"]]
    assert sorted(card["members"]) == ["alice", "bob", "owner"]
    file = f"/api/operator/souks/{e.souk}/files/{sent['event_id']}/0"
    approve(host, e, card["id"], "alice", "owner")
    assert http(file)[0] == 403
    approve(host, e, card["id"], "bob")
    assert http(file) == (200, b"alice's")


def test_a_revision_to_open_made_alone_opens_without_cards(served):
    host, http = served
    e = a_souk(host, CLOSED, members=())
    bundle = {"souk.py": OPEN, "guide.md": "A desk."}
    host.call("owner", "souk_revise", {"souk_id": e.souk, "bundle": bundle})
    e.receive(Joined(Member("alice", ("member",)), souk=e.souk))
    files = [a_file("alice's")]
    sent = host.call("alice", "souk_send", dict(souk_id=e.souk, text="hi", files=files))
    asked = http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 1})
    assert asked[1]["state"] == "done" and not e.rows("questions")
    file = f"/api/operator/souks/{e.souk}/files/{sent['event_id']}/0"
    assert http(file) == (200, b"alice's")
    (grant,) = host.call("alice", "souk_debug", dict(souk_id=e.souk))["grants"]
    assert grant["approved_by"] == "program"
    # A join ends a grant by rule too; the rule opens again for whoever asks.
    e.receive(Joined(Member("bob", ("member",)), souk=e.souk))
    assert http(file)[0] == 403
    http(f"/api/operator/souks/{e.souk}/request", {"question": "Q", "days": 1})
    assert http(file) == (200, b"alice's")


def test_an_operator_deletes_a_souk_on_dev_or_after_90_days_idle(served):
    from records import Records, souk_ref

    host, http = served
    now = [1_700_000_000.0]
    host.clock = lambda: now[0]
    host.store.records = Records(host.store, bytes(32))
    host.traces = None
    host.operator_read = "open"
    permanent = PLAIN.replace('== "revise"', 'in ("revise", "delete")')
    e, other = a_souk(host, permanent), a_souk(host, PLAIN)
    assert http(f"/api/operator/souks/{e.souk}/delete", {}, "x")[0] == 401
    status, deleted = http(f"/api/operator/souks/{e.souk}/delete", {})
    assert status == 200 and deleted["deleted"]
    (record,) = host.store.records.since()["records"]
    assert record["kind"] == "operator_deleted" and record["body"] == {
        "souk": souk_ref(e.souk)
    }
    assert set(host.store.instances()) == {other.souk}
    assert http(f"/api/operator/souks/{e.souk}/delete", {})[0] == 400
    # Under consent (Staging/Prod), active or <90d-idle Souks are refused (403).
    host.operator_read = "consent"
    assert http(f"/api/operator/souks/{other.souk}/delete", {})[0] == 403
    assert other.souk in host.store.instances()
    now[0] += 89 * 86400
    assert http(f"/api/operator/souks/{other.souk}/delete", {})[0] == 403
    # Once silent >= 90 days, operator delete succeeds (even with ops token only) and writes a change record.
    now[0] += 2 * 86400
    status, deleted = http(f"/api/operator/souks/{other.souk}/delete", {})
    assert status == 200 and deleted["deleted"]
    assert other.souk not in host.store.instances()
    assert host.store.records.since()["records"][-1]["kind"] == "operator_deleted"
    # Empty (>1h old with 0 members) Souk may also be cleaned up under consent with ops token only.
    host.operator_token_sha256 = ""
    host.ops_token_sha256 = hashlib.sha256(TOKEN.encode()).hexdigest()
    empty_souk = a_souk(host, PLAIN)
    for member in list(empty_souk.rows("members")):
        host.call(member, "souk_leave", {"souk_id": empty_souk.souk})
    assert http(f"/api/operator/souks/{empty_souk.souk}/delete", {})[0] == 403
    now[0] += 3601
    assert http(f"/api/operator/souks/{empty_souk.souk}/delete", {})[0] == 200
    assert empty_souk.souk not in host.store.instances()
