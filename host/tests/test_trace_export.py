"""Tests for program-governed, default-closed souk_export_traces / trace_export."""

import json
from pathlib import Path

import pytest
from helpers import ScriptedAgent, managed_host
from souk_sdk import Joined, Member

SOUKS = Path(__file__).resolve().parents[2] / "templates"


def _make_souk(host, program, members=(("alice", ("sponsor",)), ("bob", ("member",)))):
    created = host.create(
        "alice",
        {
            "bundle": {
                "souk.py": program,
                "guide.md": "Trace export test room.",
                "prompts/work.md": "Work with token sk-testsecret1234567890abcdef and alice@example.com.",
            }
        },
    )
    sid = created["souk_id"]
    e = host.engines[sid]
    for person, roles in members:
        e.receive(Joined(Member(person, roles), souk=sid))
    return e


def test_trace_export_fails_closed_even_under_catchall_allow_and_blocks_amin(tmp_path):
    program = """from souk import *
ROLES = ("sponsor", "member")
CREATOR_ROLES = ("sponsor",)
def on_event(e, s):
    if isinstance(e, Message):
        return [open_thread(members=(e.sender,), key="t1"), run("prompts/work.md", thread="new", tools=("record",))]
    return []
def before_tool(c, s):
    if c.tool == "revise":
        return deny("closed")
    return allow()
"""
    with managed_host(tmp_path, SOUKS, close=True, environment="dev") as host:
        e = _make_souk(host, program)
        host.call("alice", "souk_send", {"souk_id": e.souk, "text": "go"})
        assert e.run_next(
            ScriptedAgent(
                [("c1", "record", {"finding": "f", "state": "ok", "reason": "done"})]
            )
        )
        # Plain allow() MUST NOT open trace_export.
        with pytest.raises(PermissionError, match="does not explicitly allow"):
            host.call("alice", "souk_export_traces", {"souk_id": e.souk})
        # Outsiders cannot call souk_export_traces.
        with pytest.raises(PermissionError):
            host.call("stranger", "souk_export_traces", {"souk_id": e.souk})
        # Amin (origin="agent") is always denied trace_export.
        res = e.guarded(None, "trace_export", {}, call_id="r1:c9", origin="agent")
        assert res["state"] == "denied"


def test_machine_role_governed_trace_export_with_redaction_and_approval(tmp_path):
    program = """from souk import (
    Machine,
    admit,
    allow_trace_export,
    deny,
    open_thread,
    unanimous,
)
ROLES = ("sponsor", "member")
CREATOR_ROLES = ("sponsor",)
CONFIG = {"trace_mode": "sponsor"}

def trace_rule(c, s):
    if CONFIG["trace_mode"] == "unanimous":
        return unanimous(s)
    caller = c.args.get("by")
    member = s.member(caller) if isinstance(caller, str) else None
    return (
        allow_trace_export()
        if member is not None and "sponsor" in member.roles
        else deny("sponsor only")
    )

app = Machine(
    governance=lambda c, s: unanimous(s),
    trace_export=trace_rule,
)

@app.on_invite
def on_invite(e, s):
    return [admit(e.invitee, e.roles)]

@app.on_message(kind="run_it", thread=None)
def on_msg(e, s):
    return [
        open_thread(members=(e.sender,), key="job:1"),
        app.run("prompts/work.md", thread="new", tools=("record",)),
    ]

on_event, before_tool = app.bind()
"""
    with managed_host(tmp_path, SOUKS, close=True, environment="dev") as host:
        e = _make_souk(host, program)
        host.call(
            "alice", "souk_send", {"souk_id": e.souk, "kind": "run_it", "text": "go"}
        )
        assert e.run_next(
            ScriptedAgent(
                [
                    (
                        "c1",
                        "record",
                        {
                            "finding": "audit",
                            "state": "ok",
                            "reason": "Contact alice@example.com with sk-testsecret1234567890abcdef",
                        },
                    )
                ]
            )
        )
        # Member bob denied; sponsor alice allowed.
        with pytest.raises(PermissionError, match="sponsor only"):
            host.call("bob", "souk_export_traces", {"souk_id": e.souk})
        listed = host.call("alice", "souk_export_traces", {"souk_id": e.souk})
        assert listed["state"] == "done" and listed["redacted"] is True
        run_id = listed["runs"][0]["run"]

        # Read one run with redaction (default True).
        exported = host.call(
            "alice", "souk_export_traces", {"souk_id": e.souk, "run": run_id}
        )
        blob = json.dumps(exported)
        assert "sk-testsecret1234567890abcdef" not in blob
        assert "alice@example.com" not in blob
        assert "[TOKEN_1]" in blob and "[EMAIL_1]" in blob
        assert any(step.get("tool") == "record" for step in exported["steps"])

        # Unredacted export when caller explicitly requests redact=False.
        raw = host.call(
            "alice",
            "souk_export_traces",
            {"souk_id": e.souk, "run": run_id, "redact": False},
        )
        assert raw["redacted"] is False
        assert "alice@example.com" in json.dumps(raw)

        # Unanimous approval mode opens approval cards for all members.
        created2 = host.create(
            "alice",
            {
                "bundle": {
                    "souk.py": program,
                    "guide.md": "Approval export room.",
                    "prompts/work.md": "Work.",
                },
                "config": {"trace_mode": "unanimous"},
            },
        )
        sid2 = created2["souk_id"]
        e2 = host.engines[sid2]
        e2.receive(Joined(Member("alice", ("sponsor",)), souk=sid2))
        e2.receive(Joined(Member("bob", ("member",)), souk=sid2))
        pending = host.call("bob", "souk_export_traces", {"souk_id": sid2})
        assert pending["state"] == "pending"
        assert pending["call_id"] in e2.rows("questions")
