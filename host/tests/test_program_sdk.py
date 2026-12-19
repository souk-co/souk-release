"""Tests for the declarative, default-deny Program router in souk_sdk."""

import unittest

from sandbox import Sandbox

SAMPLE_PROGRAM = """
from souk import (
    Decision,
    Program,
    admit,
    allow,
    call,
    deny,
    modify,
    post,
    reply,
    run,
    store,
)

ROLES = ("buyer", "vendor", "organizer")
CREATOR_ROLES = ("organizer",)
REVISION_NOTICE = 86400

app = Program(
    revise=lambda c, s: (
        Decision("allow", {"rule": "governance"})
        if c.origin == "member" and c.args.get("by") == c.args.get("creator")
        else deny("Only this Souk's creator revises its program.")
    ),
    program_tools=("admit", "store", "reply", "post", "call", "run"),
)


@app.on_join_request
def on_join(e, s):
    return [admit(e.requester, ("buyer",))]


@app.on_invite
def on_invite(e, s):
    if "organizer" in e.sender.roles:
        return [admit(e.invitee, e.roles)]
    return [reply(e.sender, "organizers only")]


@app.on_message(thread=None, role="buyer", kind="order")
def on_order(e, s):
    return [store(e), reply(e.sender, "order:" + e.text)]


@app.on_message(in_thread=True)
def on_thread_message(e, s):
    return [store(e), post(e.thread, "heard:" + e.text)]


@app.on_tool_done("escrow.read", origin="program")
def on_escrow_read(e, s):
    return [post(e.thread, "read:" + str(e.result.get("ok")))]


@app.on_timer("deadline", in_thread=True)
def on_deadline(e, s):
    return [call("escrow.read", thread=e.thread)]


@app.on_tick("daily")
def on_daily(e, s):
    return [call("daily.ping")]


@app.on_run_finished("prompts/check.md", in_thread=True)
def on_done(e, s):
    return [post(e.thread, "finished")]


@app.on_run_interrupted(reason="run budget", in_thread=True)
def on_budget(e, s):
    return [post(e.thread, "budget")]


@app.fallback_event
def on_other(e, s):
    sender = getattr(e, "sender", None)
    return [reply(sender, "fallback")] if sender is not None else []


@app.guard("reply", origin="agent")
def guard_agent_reply(c, s):
    score = c.args.get("score")
    if isinstance(score, int) and 0 <= score <= 10:
        return modify(score=score)
    return deny("bounded integer score only")


on_event, before_tool = app.bind()
"""


class ProgramSdkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox(local_unconfined=True)

    def _ev(self, kind: str, payload: dict[str, object]) -> list[dict[str, object]]:
        base: dict[str, object] = {"souk": "s1", "thread": None, "at": 100.0, "id": 1}
        result = self.sb.evaluate(
            SAMPLE_PROGRAM, "on_event", {"kind": kind, "payload": base | payload}, {}
        )
        assert isinstance(result, list)
        return result

    def _guard(
        self, tool: str, origin: str = "agent", args: dict[str, object] | None = None
    ) -> dict[str, object]:
        result = self.sb.evaluate(
            SAMPLE_PROGRAM,
            "before_tool",
            {
                "tool": tool,
                "args": args or {},
                "origin": origin,
                "thread": None,
                "call_id": "c1",
            },
            {},
        )
        assert isinstance(result, dict)
        return result

    def test_validates_in_sandbox(self) -> None:
        self.assertIsNone(self.sb.evaluate(SAMPLE_PROGRAM, "validate", {}, {}))

    def test_event_routing(self) -> None:
        buyer = {"person": "p1", "roles": ["buyer"], "name": "Alice"}
        vendor = {"person": "p2", "roles": ["vendor"], "name": "Bob"}

        joined = self._ev("JoinRequest", {"requester": "p3"})
        self.assertEqual(joined[0]["kind"], "admit")

        ordered = self._ev("Message", {"sender": buyer, "text": "abc", "kind": "order"})
        self.assertEqual([a["kind"] for a in ordered], ["store", "reply"])
        self.assertEqual(ordered[1]["args"]["text"], "order:abc")

        # Non-matching role falls through to @app.fallback_event.
        vendor_msg = self._ev(
            "Message", {"sender": vendor, "text": "hi", "kind": "order"}
        )
        self.assertEqual(vendor_msg[0]["args"]["text"], "fallback")

        in_thread = self._ev("Message", {"sender": buyer, "text": "x", "thread": "t1"})
        self.assertEqual(in_thread[1]["args"]["text"], "heard:x")

        done = self._ev(
            "ToolDone",
            {
                "tool": "escrow.read",
                "args": {},
                "result": {"ok": True},
                "origin": "program",
                "state": "done",
                "thread": "t1",
            },
        )
        self.assertEqual(done[0]["args"]["text"], "read:True")

        timer = self._ev("Timer", {"name": "deadline", "thread": "t1"})
        self.assertEqual(timer[0]["kind"], "call")

        tick = self._ev("Tick", {"name": "daily"})
        self.assertEqual(tick[0]["args"]["tool"], "daily.ping")

        finished = self._ev(
            "RunFinished",
            {"run_id": "r1", "prompt": "prompts/check.md", "thread": "t1"},
        )
        self.assertEqual(finished[0]["args"]["text"], "finished")

        interrupted = self._ev(
            "RunInterrupted",
            {"run_id": "r1", "reason": "run budget", "thread": "t1"},
        )
        self.assertEqual(interrupted[0]["args"]["text"], "budget")

    def test_default_deny_and_origin_isolation(self) -> None:
        # Program-origin allowlisted tool passes.
        self.assertEqual(self._guard("store", origin="program")["kind"], "allow")
        # Agent-origin cannot invoke program-only tools (Default-Deny).
        self.assertEqual(self._guard("store", origin="agent")["kind"], "deny")
        self.assertEqual(self._guard("post", origin="agent")["kind"], "deny")
        # Unknown program tool is denied too.
        self.assertEqual(self._guard("unknown.tool", origin="program")["kind"], "deny")
        # Guarded agent tool enforces bounds.
        self.assertEqual(
            self._guard("reply", origin="agent", args={"score": 7})["kind"], "modify"
        )
        self.assertEqual(
            self._guard("reply", origin="agent", args={"score": 99})["kind"], "deny"
        )

    def test_governance_revise_rule(self) -> None:
        ok = self._guard("revise", origin="member", args={"by": "p1", "creator": "p1"})
        self.assertEqual(ok["kind"], "allow")
        self.assertEqual(ok["args"].get("rule"), "governance")
        nope = self._guard(
            "revise", origin="member", args={"by": "p2", "creator": "p1"}
        )
        self.assertEqual(nope["kind"], "deny")
