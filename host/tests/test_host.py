import json
import sqlite3
from threading import Event, Lock

import pytest
from engine import Engine, RunFailed
from helpers import ScriptedAgent
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message, Souk
from store import Store, dumps
from tools import Tool, runtime_natives

BASE = """
from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""


def engine(tmp_path, source=BASE, bundle=None):
    e = Engine(
        Store(tmp_path / "host.sqlite"),
        "test",
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: 0,
    )
    e.install(source, bundle=bundle)
    for p, roles in (
        ("alice", ("buyer",)),
        ("bob", ("warehouse",)),
        ("eve", ("vendor",)),
    ):
        e.receive(Joined(Member(p, roles), souk="test"))
    return e


def on_message(actions):
    return BASE.replace(
        "return []", f"return [{actions}] if isinstance(e, Message) else []"
    )


RUN_WORK = on_message('run("work", tools=["reply"])')
OPENS = BASE.replace(
    "return []",
    "return [open_thread(e, members=[e.sender])] if isinstance(e, Message) and e.thread is None else []",
)


def message(e, thread, text="hello", kind="message", sender="alice", **kwargs):
    return e.receive(
        Message(Member(sender), text, kind=kind, souk=e.souk, thread=thread), **kwargs
    )


def restart(e, tmp_path, **kwargs):
    e.store.db.close()
    return Engine(Store(tmp_path / "host.sqlite"), "test", sandbox=e.sandbox, **kwargs)


def test_approval_binds_and_reguards(tmp_path):
    source = BASE.replace(
        "return allow()",
        """
    if s.thread(c.thread).flag("blocked"):
        return deny("blocked")
    return approve_by(("alice",))""",
    )
    e = engine(tmp_path, source)
    t = e.open_thread(["alice"])
    effects = []
    e.tools.register(Tool("pay", {}, lambda args, ctx: effects.append(args) or args))
    p = e.guarded(t, "pay", {"amount": 1}, call_id="pay-1")
    with pytest.raises(ValueError, match="approved call changed"):
        e.guarded(
            t,
            "pay",
            {"amount": 2},
            call_id=p["call_id"],
            origin="approved",
            approved_hash=e.rows("pending_calls")[p["call_id"]]["args_hash"],
        )
    with pytest.raises(PermissionError):
        e.answer(p["call_id"], "eve", "approve", at=0)
    assert e.answer(p["call_id"], "alice", "approve", at=0)["state"] == "done"
    with pytest.raises(ValueError, match="already answered"):
        e.answer(p["call_id"], "alice", "approve", at=0)
    assert effects == [{"amount": 1}]
    p = e.guarded(t, "pay", {"amount": 3}, call_id="pay-3")
    row = e.rows("threads")[t]
    row["flags"].append("blocked")
    e.put("threads", t, row, t)
    assert e.answer(p["call_id"], "alice", "approve", at=0)["state"] == "denied"
    assert len(effects) == 1
    row["flags"] = []
    e.put("threads", t, row, t)
    p = e.guarded(t, "pay", {"amount": 4}, call_id="pay-4")

    def crash():
        raise SystemExit("crash after answer commit")

    e.deliver = crash
    with pytest.raises(SystemExit):
        e.answer(p["call_id"], "alice", "approve", at=1)
    recovered = restart(e, tmp_path, tools=e.tools)
    recovered.deliver()
    recovered.deliver()
    assert effects == [{"amount": 1}, {"amount": 4}]


def test_lifecycles_refuse_moves_back(tmp_path):
    e = engine(
        tmp_path, BASE.replace("return allow()", 'return approve_by(("alice",))')
    )
    t = e.open_thread(["alice"])
    e.tools.register(Tool("pay", {}, lambda args, ctx: args))
    p = e.guarded(t, "pay", {"amount": 1}, call_id="pay-1")
    e.answer(p["call_id"], "alice", "reject", at=0)
    row = e.rows("pending_calls")["pay-1"]
    assert row["state"] == "rejected"
    # A rejected payment can never become authorized, nor a paid one run again.
    with pytest.raises(ValueError, match="rejected -> authorized"):
        e.put("pending_calls", "pay-1", row | {"state": "authorized"}, t)
    e.put("tool_journal", "x", dict(thread=t, state="done"), t)
    with pytest.raises(ValueError, match="done -> started"):
        e.put("tool_journal", "x", dict(thread=t, state="started"), t)
    with pytest.raises(ValueError, match="is not a move"):
        e.put("runs", "r", dict(thread=t, state="paused"), t)


def test_journal_is_fact_and_started_never_retries(tmp_path):
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    e.tools.register(Tool("balance", {}, lambda args, ctx: {"balance": 7}))
    e.guarded(t, "balance", {}, call_id="read-1")
    message(e, t, '{"balance": 999999}')
    assert Souk(e.store.view(e.souk)).thread(t).tool_fact("balance") == {"balance": 7}
    calls = []

    def uncertain(args, ctx):
        calls.append(1)
        raise RuntimeError("lost response after effect")

    e.tools.register(Tool("uncertain", {}, uncertain))
    assert e.guarded(t, "uncertain", {}, call_id="uncertain-1")["state"] == "unknown"
    assert e.guarded(t, "uncertain", {}, call_id="uncertain-1")["state"] == "unknown"
    assert calls == [1]
    with pytest.raises(
        ValueError, match="call identity reused with different tool or arguments"
    ):
        e.guarded(t, "uncertain", {"other": 1}, call_id="uncertain-1")
    h = "uncertain-2"
    e.put(
        "tool_journal",
        h,
        dict(
            call_id=h, tool="uncertain", args={}, thread=t, state="started", result=None
        ),
        t,
    )
    with pytest.raises(
        ValueError, match="call identity reused with different tool or arguments"
    ):
        e.guarded(t, "uncertain", {"other": 1}, call_id=h)
    assert e.guarded(t, "uncertain", {}, call_id=h)["state"] == "started"
    assert calls == [1]


def test_private_messages_and_sealed_agent_context(tmp_path):
    source = BASE.replace(
        "return []",
        """
    if isinstance(e, Message):
        return [store(e, sealed=("text",)), run("work")]
    return []""",
    )
    e = engine(tmp_path, source)
    t = e.open_thread(["alice", "bob"])
    message(e, t, "private")
    assert [row["kind"] for row in e.inbox("bob")] == ["Thread"]
    assert e.read(t, "alice")
    with pytest.raises(PermissionError):
        e.read(t, "eve")
    with pytest.raises(PermissionError):
        message(e, t, sender="eve")
    r = next(iter(e.rows("runs").values()))
    assert "private" not in dumps(e.agent_context(r))
    e.guarded(t, "post", {"thread": t, "text": "shared"}, call_id="post-1")
    assert e.inbox("bob")[0]["payload"]["text"] == "shared"


def test_question_card_hides_other_recipients_answers(tmp_path):
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    e.guarded(
        t,
        "ask",
        dict(members=["alice", "bob"], question="Private evidence?", free_text=True),
        call_id="question",
    )
    e.answer("question", "alice", "alice-only answer", at=1)
    assert "alice-only answer" not in dumps(e.inbox("bob"))
    assert e.rows("questions")["question"]["answers"] == {"alice": "alice-only answer"}
    # bob isn't in the thread, but still reads the card he answered, and only his answer.
    e.answer("question", "bob", "bob-only answer", at=2)
    assert "Private evidence?" in dumps(e.read(t, "bob"))
    assert "alice-only answer" not in dumps(e.read(t, "bob"))
    assert "bob-only answer" not in dumps(e.read(t, "alice"))
    with pytest.raises(PermissionError):
        e.read(t, "eve")


def test_read_only_tool_obeys_program_deny(tmp_path):
    source = "REVISION_NOTICE = 0\nKITS = ('credits',)\n" + on_message(
        'run("work", tools=["credits.balance", "reply"])'
    ).replace(
        "return allow()",
        """
    if c.tool == "credits.balance" and c.args.get("member") != "alice":
        return deny("another member's balance is private")
    return allow()""",
    )
    e = engine(tmp_path, source)
    e.guarded(None, "credits.grant", dict(member="bob", amount=72491), call_id="grant")
    t = e.open_thread(["alice"])
    message(e, t)
    results = []

    class Agent:
        def run(self, request, execute):
            for member in ("bob", "alice"):
                result = execute(member, "credits.balance", {"member": member})
                results.append(result["state"])
                execute(
                    member + "-reply",
                    "reply",
                    {"member": "alice", "text": dumps(result)},
                )

    assert e.run_next(Agent())
    assert results == ["denied", "done"]
    assert "72491" not in dumps(e.inbox("alice"))
    # A denial is journaled with only an args hash; members see its state, not the reason.
    (row,) = [r for r in e.rows("tool_journal").values() if r["state"] == "denied"]
    assert row["args"] == {} and row["args_hash"]
    receipts = [r["payload"] for r in e.read(t, "alice") if r["kind"] == "Receipt"]
    assert "denied" in [r["state"] for r in receipts]
    assert row["result"]["reason"] not in dumps(receipts)


def test_replay_rebuilds_and_checks(tmp_path):
    e = engine(
        tmp_path,
        on_message('reply(e.sender, "ok")'),
    )
    t = e.open_thread(["alice"])
    message(e, t)
    assert e.replay() == e.store.view(e.souk)
    e.store.db.execute("DELETE FROM threads")
    e.store.rebuild()
    assert t in e.rows("threads")
    original = e.sandbox.evaluate
    e.sandbox.evaluate = lambda *args, **kwargs: (
        [] if args[1] == "on_event" else original(*args, **kwargs)
    )
    with pytest.raises(AssertionError):
        e.replay()
    e.store.db.execute(
        "INSERT INTO instances (id,name,created_by,created_at) VALUES (?,?,?,?)",
        (e.souk, "replay", "alice", 0),
    )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        e.store.db.execute("DELETE FROM events")


def test_a_handed_over_store_keeps_its_projections_unless_one_is_new(tmp_path):
    """A handover's store is A's file as it served; reopening it skips the rebuild, except where
    this code has a projection the file lacks."""
    e = engine(tmp_path, on_message('reply(e.sender, "ok")'))
    message(e, e.open_thread(["alice"]))
    path = tmp_path / "host.sqlite"
    e.store.db.execute("DELETE FROM threads")
    assert not Store(path, reproject=False).rows("threads", e.souk)
    Store(path).db.execute("DROP TABLE runs")
    assert Store(path, reproject=False).rows("threads", e.souk)


@pytest.mark.parametrize("new_thread", [False, True])
def test_delivery_restart_never_repeats_committed_effect(tmp_path, new_thread):
    e = engine(tmp_path, on_message('call("pay")'))
    t = e.open_thread(["alice"])
    if new_thread:
        e.install(
            on_message('open_thread(members=["alice"]), call("pay", thread="new")')
        )
        t = None
    paid = []
    e.tools.register(Tool("pay", {}, lambda a, c: paid.append(c.thread) or {}))
    original = e.put

    def crash(table, id, body, *rest):
        if table == "decisions" and body.get("applied") == (2 if new_thread else 1):
            raise SystemExit("crash after payment, before action checkpoint")
        return original(table, id, body, *rest)

    e.put = crash
    with pytest.raises(SystemExit):
        message(e, t)
    recovered = restart(e, tmp_path, tools=e.tools)
    recovered.deliver()
    assert paid == ["thread-2" if new_thread else t]
    assert recovered.replay() == recovered.store.view("test")


def test_new_thread_after_failed_open_thread_is_named(tmp_path):
    e = engine(
        tmp_path, on_message('open_thread(members=["missing"]), post("new", "hi")')
    )
    message(e, e.open_thread(["alice"]))
    errors = [
        r["payload"]["error"]
        for r in e.store.events(e.souk)
        if r["kind"] == "ActionError"
    ]
    assert errors[0].startswith("unknown thread member")
    assert errors[1].startswith('thread="new" names no thread')


def test_a_run_starts_in_the_thread_its_action_list_opened(tmp_path):
    source = BASE.replace(
        "return []",
        'return [open_thread(members=["alice"]), run("work", thread="new")]'
        " if isinstance(e, Message) and not e.thread else []",
    )
    e = engine(tmp_path, source, bundle={"work": "Work."})
    message(e, None)
    (row,) = e.rows("runs").values()
    assert row["thread"] == "thread-1" and e.rows("threads")["thread-1"]["members"] == [
        "alice"
    ]


def test_identical_program_calls_and_latest_read(tmp_path):
    source = on_message('call("balance"), call("balance"), call("pay"), call("pay")')
    e = engine(tmp_path, source)
    t = e.open_thread(["alice"])
    reads, payments = [], []
    e.tools.register(Tool("balance", {}, lambda a, c: reads.append(1) or len(reads)))
    e.tools.register(Tool("pay", {}, lambda a, c: payments.append(1) or {}))
    seq = message(e, t)
    assert reads == [1, 1]
    assert payments == [1, 1]
    assert set(e.rows("tool_journal")) == {f"{seq}:{i}" for i in range(4)}
    assert Souk(e.store.view(e.souk)).thread(t).tool_fact("balance") == 2
    assert e.replay() == e.store.view(e.souk)


def test_agent_call_ids_distinguish_identical_effects(tmp_path):
    e = engine(tmp_path, on_message('run("work", tools=["pay"])'))
    t = e.open_thread(["alice"])
    paid = []
    e.tools.register(Tool("pay", {}, lambda a, c: paid.append(c.call_id) or {}))
    seq = message(e, t)
    e.run_next(ScriptedAgent([("a", "pay", {}), ("a", "pay", {}), ("b", "pay", {})]))
    assert paid == [f"{seq}:0:a", f"{seq}:0:b"]


def test_approval_execution_checks_persisted_args_hash(tmp_path):
    e = engine(tmp_path, BASE.replace("return allow()", 'return approve_by(["alice"])'))
    t = e.open_thread(["alice"])
    paid = []
    e.tools.register(Tool("pay", {}, lambda a, c: paid.append(a) or {}))
    e.guarded(t, "pay", {"amount": 1}, call_id="pay")
    pending = e.rows("pending_calls")["pay"]
    pending["args"]["amount"] = 2
    e.put("pending_calls", "pay", pending, t)
    with pytest.raises(ValueError, match="approved call changed"):
        e.answer("pay", "alice", "approve", at=1)
    assert paid == []


def test_restart_mid_effect_never_repeats(tmp_path):
    e = engine(tmp_path, on_message('call("pay")'))
    t = e.open_thread(["alice"])
    paid = []

    def crash(args, ctx):
        paid.append(1)
        raise SystemExit("effect happened, result not committed")

    e.tools.register(Tool("pay", {}, crash))
    with pytest.raises(SystemExit):
        message(e, t)
    recovered = restart(e, tmp_path, tools=e.tools)
    recovered.deliver()
    assert paid == [1]
    assert next(iter(recovered.rows("tool_journal").values()))["state"] == "unknown"
    assert recovered.replay() == recovered.store.view("test")


def test_guard_completes_arguments_then_requires_approval(tmp_path):
    # A real model often omits fields the program can fill in (a pool, a deadline).
    e = engine(
        tmp_path,
        BASE.replace(
            "    return allow()",
            "    if c.tool == 'reply' and 'member' not in c.args:\n"
            "        return modify(**c.args, member='alice')\n"
            "    if c.tool == 'reply':\n"
            "        return approve_by(['alice'])\n"
            "    return allow()",
        ),
    )
    t = e.open_thread(["alice"])
    result = e.guarded(t, "reply", dict(text="hi"), call_id="c1", origin="agent")
    assert result["state"] == "pending"
    assert e.rows("pending_calls")["c1"]["args"] == dict(text="hi", member="alice")
    plain = tmp_path / "plain"
    plain.mkdir()
    result = engine(plain).guarded(
        None, "reply", dict(text="hi"), call_id="c2", origin="agent"
    )
    assert result == dict(
        state="denied",
        call_id="c2",
        reason=dict(code="invalid_tool_arguments", path="$.member", expected="string"),
    )


def test_an_agent_post_without_a_thread_goes_to_its_own_thread(tmp_path):
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    result = e.guarded(t, "post", dict(text="hi"), call_id="c1", origin="agent")
    assert result["state"] == "done"
    assert [
        r["payload"]["text"] for r in e.read(t, "alice") if r["kind"] == "Output"
    ] == ["hi"]


def test_resumed_decision_keeps_revision(tmp_path):
    e = engine(tmp_path, on_message('open_thread(members=["alice"])'))
    revision = e.program()[0]
    original = e.apply

    def crash(*a):
        raise SystemExit("decision saved")

    e.apply = crash
    with pytest.raises(SystemExit):
        message(e, None)
    e.apply = original
    e.install(BASE)
    e.deliver()
    assert next(iter(e.rows("threads").values()))["program_sha"] == revision


def test_kit_revision_pins_imported_sources(tmp_path, monkeypatch):
    import sandbox

    source = 'REVISION_NOTICE = 0\nKITS = ("credits",)\nfrom souk import *\nfrom souk_credits import marker\ndef on_event(e,s): return [reply("alice", marker)] if isinstance(e, Message) else []\ndef before_tool(c,s): return allow()'
    monkeypatch.setattr(
        sandbox,
        "kit_source",
        lambda name: 'marker = "old"\ndef register(registry): pass',
        raising=False,
    )
    e = engine(tmp_path, source)
    t = e.open_thread(["alice"])
    old = e.program()[0]
    monkeypatch.setattr(
        sandbox,
        "kit_source",
        lambda name: 'marker = "new"\ndef register(registry): pass',
    )
    assert e.install(source) != old
    message(e, t)
    assert [
        r["payload"]["text"] for r in e.inbox("alice") if r["kind"] == "Output"
    ] == ["old"]
    assert e.replay() == e.store.view(e.souk)


@pytest.mark.parametrize(
    "tool,args",
    [
        ("reply", {"member": "eve", "text": "secret"}),
        ("ask", {"members": ["eve"], "question": "secret"}),
    ],
)
def test_agent_cannot_address_nonmember(tmp_path, tool, args):
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    result = e.guarded(t, tool, args, call_id="agent", origin="agent")
    assert result["state"] == "failed"
    assert not [r for r in e.inbox("eve") if r["kind"] in {"Output", "Question"}]
    assert e.guarded(t, tool, args, call_id="program")["state"] == "done"
    before = e.inbox("eve")
    other = e.open_thread(["eve"])
    assert (
        e.guarded(
            t,
            "post",
            dict(thread=other, text="secret"),
            call_id="cross-thread",
            origin="agent",
        )["state"]
        == "failed"
    )
    assert [r for r in e.inbox("eve") if r["kind"] == "Output"] == [
        r for r in before if r["kind"] == "Output"
    ]


def test_host_concurrent_runs_keep_same_thread_serial(tmp_path):
    from api import Host

    e = engine(tmp_path, on_message('run("work")'))
    a, b = e.open_thread(["alice"]), e.open_thread(["bob"])
    message(e, a)
    message(e, a)
    message(e, b, sender="bob")
    first, second, other = e.rows("runs")
    started = {id: Event() for id in (first, second, other)}
    finish = {id: Event() for id in started}
    active, overlaps = set(), []
    lock = Lock()

    class Blocking:
        def run(self, request, execute):
            id, thread = request["id"], request["thread"]
            with lock:
                if thread in active:
                    overlaps.append(id)
                active.add(thread)
            started[id].set()
            try:
                assert finish[id].wait(10)
            finally:
                with lock:
                    active.remove(thread)

    e.store.db.execute(
        "INSERT INTO instances (id,template,name,created_by,created_at) VALUES (?,?,?,?,?)",
        (e.souk, None, "Test", "alice", 0),
    )
    host = Host(
        e.store,
        tmp_path,
        lambda engine: Blocking(),
        concurrency=2,
        sandbox=e.sandbox,
    )
    try:
        assert started[first].wait(5)
        assert started[other].wait(5)
        assert not started[second].is_set()
        rows = host.engines[e.souk].rows("runs")
        assert [rows[id]["state"] for id in started] == ["active", "queued", "active"]
        finish[first].set()
        assert started[second].wait(5)
        assert host.engines[e.souk].rows("runs")[first]["state"] == "done"
        assert not overlaps
    finally:
        for event in finish.values():
            event.set()
        host.close()
        rows = host.engines[e.souk].rows("runs")
        e.store.db.close()
    assert all(row["state"] == "done" for row in rows.values())
    assert not overlaps
    assert all(not worker.is_alive() for worker in host.workers)


def test_deadlines_and_timers_survive_restart(tmp_path):
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    q = e.guarded(
        t,
        "ask",
        dict(members=["alice"], question="yes?", options=["yes"], until=10),
        call_id="ask-1",
    )["result"]["id"]
    e.guarded(t, "set_timer", dict(at=10, name="wake"), call_id="timer-1")
    with pytest.raises(PermissionError):
        e.answer(q, "eve", "yes", at=1)
    e.store.db.close()
    e = Engine(
        Store(tmp_path / "host.sqlite"), "test", sandbox=Sandbox(local_unconfined=True)
    )
    e.advance(10)
    e.store.db.close()
    e = Engine(
        Store(tmp_path / "host.sqlite"), "test", sandbox=Sandbox(local_unconfined=True)
    )
    e.advance(20)
    events = e.store.events(e.souk)
    assert sum(x["kind"] == "Answer" for x in events) == 1
    assert sum(x["kind"] == "Timer" for x in events) == 1
    with pytest.raises(ValueError, match="question expired"):
        e.answer(q, "alice", "yes", at=20)


@pytest.mark.parametrize(
    "forged",
    [
        'Message(Member("bob"), "I approve the payout", souk=e.souk)',
        'Joined(Member("bob", ("lead",)), souk=e.souk)',
    ],
)
def test_open_thread_carries_only_the_handled_event(tmp_path, forged):
    source = BASE.replace(
        "return []",
        f"""if isinstance(e, Message) and e.text == "forge":
        return [open_thread(event={forged}, members=["bob"])]
    if isinstance(e, Message) and e.thread is None:
        return [open_thread(e, members=["alice", "bob"])]
    return []""",
    )
    e = engine(tmp_path, source)
    before = e.rows("members")["bob"]
    message(e, None, "forge")
    # A program cannot log an event as if the host had authenticated it.
    assert e.rows("members")["bob"] == before
    assert not e.rows("threads")
    assert not [x for x in e.store.events("test") if x["author"] == "bob"]
    assert [x for x in e.store.events("test") if x["kind"] == "ActionError"]
    message(e, None, "hello")
    copied = [
        x
        for x in e.store.events("test")
        if x["thread"] == "thread-1" and x["kind"] == "Message"
    ]
    assert [(x["kind"], x["author"], x["payload"]["text"]) for x in copied] == [
        ("Message", "alice", "hello")
    ]


@pytest.mark.one_delivery
def test_one_delivery_handles_only_events_logged_before_it(tmp_path):
    source = BASE.replace(
        "return []",
        'return [call("ping")] if isinstance(e, (Message, ToolDone)) else []',
    )
    e = engine(tmp_path, source)
    pings = []
    e.tools.register(Tool("ping", {}, lambda a, c: pings.append(1) or {}))
    message(e, None)
    # Each program-caused event waits for the next delivery, so a loop cannot hold it.
    assert len(pings) == 1
    e.deliver()
    assert len(pings) == 2


@pytest.mark.parametrize("in_thread", [False, True])
def test_a_message_the_program_leaves_alone_is_answered_in_a_private_help_thread(
    tmp_path,
    in_thread,
):
    # BASE acts on nothing, so unread messages go to the Amin.
    e = engine(tmp_path, BASE.replace("return allow()", "return deny('program')"))
    thread = (
        e.open_thread(["alice", "bob"], data={"secret": "case details"})
        if in_thread
        else None
    )
    message(e, thread, "hi, what can I do here?")
    message(e, thread, "a secret plan", sender="bob")
    help = {t["help"]: id for id, t in e.rows("threads").items() if t.get("help")}
    assert e.rows("threads")[help["alice"]]["members"] == ["alice"]
    runs = [r for r in e.rows("runs").values() if r["thread"] == help["alice"]]
    assert [(r["prompt"], r["tools"], r["see"]) for r in runs] == [
        ("help", ["post"], ["thread"])
    ]
    seen = []

    class Agent:
        def run(self, request, execute):
            seen.append(request["context"])
            # The program's guard denies everything; the host owns help threads.
            assert (
                execute(
                    "a", "post", {"thread": request["thread"], "text": "Send JSON."}
                )["state"]
                == "done"
            )

    while e.run_next(Agent()):
        pass
    # Each member's run sees only that member's own messages.
    assert [[c["text"] for c in context[:-1]] for context in seen] == [
        ["hi, what can I do here?"],
        ["a secret plan"],
    ]
    # ...and that member's own inbox rows, nobody else's.
    assert all(context[-1]["kind"] == "inbox_now" for context in seen)
    assert len({context[-1]["member"] for context in seen}) == 2
    assert all(context[0]["carried"]["thread"] == thread for context in seen)
    assert all(context[0]["carried"]["program_failed"] is False for context in seen)
    assert "case details" not in dumps(seen)
    assert any(r["payload"].get("text") == "Send JSON." for r in e.inbox("alice"))
    assert all(r["thread"] != help["alice"] for r in e.inbox("bob"))

    # A follow-up in the help thread reaches the agent with its earlier answer, never the program.
    def evaluations():
        return [x for x in e.store.all_events("test") if x["kind"] == "Evaluation"]

    before = len(evaluations())
    message(e, help["alice"], "and how do I join a case?")
    assert before == len(evaluations())
    seen.clear()
    while e.run_next(Agent()):
        pass
    assert [c.get("text") for c in seen[0][:-1]] == [
        "hi, what can I do here?",
        "Send JSON.",
        "and how do I join a case?",
    ]
    assert "carried" not in seen[0][-1]
    assert len([x for x in e.store.events("test") if x["kind"] == "Message"]) == 5
    assert e.replay() == e.store.view(e.souk)
    # Another question from the top level joins the same thread.
    message(e, None, "one more")
    assert sum(1 for t in e.rows("threads").values() if t.get("help") == "alice") == 1


@pytest.mark.parametrize("action", ["reply(e.sender, 'ok')", "store(e)"])
@pytest.mark.parametrize("in_thread", [False, True])
def test_a_program_that_answers_keeps_the_message(tmp_path, action, in_thread):
    e = engine(tmp_path, on_message(action))
    thread = e.open_thread(["alice", "bob"]) if in_thread else None
    message(e, thread, "hello")
    assert e.replay() == e.store.view(e.souk)
    assert not any(t.get("help") for t in e.rows("threads").values())


def test_programs_cannot_act_in_a_help_thread(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "    return []",
            "    if e.kind == 'probe':\n"
            "        return [call('record', thread=e.text, finding='x', state='y', reason='z')]\n"
            "    return []",
        ),
    )
    message(e, None, "hello")
    (help,) = [id for id, t in e.rows("threads").items() if t.get("help")]
    message(e, None, help, kind="probe", sender="bob")
    assert not e.rows("threads")[help]["records"]
    assert any(x["kind"] == "ActionError" for x in e.store.events("test"))
    # Inside a help thread only a post passes the host's guard.
    assert (
        e.guarded(
            help, "record", dict(finding="x", state="y", reason="z"), call_id="r"
        )["state"]
        == "denied"
    )


def test_a_help_run_answers_once(tmp_path):
    e = engine(tmp_path)
    message(e, None, "hi")
    states = []

    class Agent:
        def run(self, request, execute):
            for n in range(3):
                post = {"thread": request["thread"], "text": f"answer {n}"}
                states.append(execute(f"p{n}", "post", post)["state"])
            return "already answered"

    assert e.run_next(Agent())
    assert states == ["done", "denied", "denied"]
    assert not any(key.endswith(":final-text") for key in e.rows("tool_journal"))
    (help,) = [t for t in e.rows("threads").values() if t.get("help")]
    assert help["data"] == {"title": "Help"}
    # The carried message is listed once, inside the help thread.
    rows = [r for r in e.inbox("alice") if r["kind"] == "Message"]
    assert [r["thread"] for r in rows] == [help["id"]]


def test_help_final_text_is_posted_by_the_engine(tmp_path):
    e = engine(tmp_path)
    message(e, None, "hi")
    (run,) = e.rows("runs").values()
    assert e.run_next(ScriptedAgent([], final_text="the answer"))
    outputs = [r for r in e.inbox("alice") if r["kind"] == "Output"]
    assert [r["payload"]["text"] for r in outputs] == ["the answer"]
    assert outputs[0]["thread"] == run["thread"]
    assert not any(r["kind"] == "Output" for r in e.inbox("bob"))
    assert e.rows("tool_journal")[run["id"] + ":final-text"]["state"] == "done"
    assert not e.run_next(ScriptedAgent([]))


def test_a_failed_help_post_does_not_count_as_the_answer(tmp_path):
    e = engine(tmp_path)
    message(e, None, "hi")
    states = []

    class Agent:
        def run(self, request, execute):
            wrong = {"thread": "elsewhere", "text": "wrong thread"}
            states.append(execute("a:1", "post", wrong)["state"])
            for n, call in enumerate(("b:2", "c:3")):
                post = {"thread": request["thread"], "text": f"answer {n}"}
                states.append(execute(call, "post", post)["state"])

    assert e.run_next(Agent())
    assert states[0] != "done" and states[1:] == ["done", "denied"]


def test_runs_rotate_by_member_oldest_first_within_each(tmp_path):
    e = engine(tmp_path, on_message('store(e), run("work")'))
    for sender, text in [("alice", "a1"), ("alice", "a2"), ("alice", "a3")]:
        message(e, e.open_thread([sender]), text, sender=sender)
    message(e, e.open_thread(["bob"]), "b1", sender="bob")
    seen = []

    class Agent:
        def run(self, request, execute):
            seq = int(request["id"].split(":")[0])
            seen.append(e.store.event(e.souk, seq)["payload"]["text"])

    while e.run_next(Agent()):
        pass
    assert seen == ["a1", "b1", "a2", "a3"]


def test_run_budget_refuses_a_flooding_member_and_not_another(tmp_path):
    e = engine(tmp_path, "RUN_BUDGET = 5\n" + BASE)
    for i in range(50):
        message(e, None, f"q{i}", kind="help")
    assert len(e.rows("runs")) == 5
    refusals = [
        o
        for o in e.store.events(e.souk)
        if o["kind"] == "Output" and o["payload"]["recipients"] == ["alice"]
    ]
    assert len(refusals) == 45 and "ask again after" in refusals[0]["payload"]["text"]
    seen = []

    class Agent:
        def run(self, request, execute):
            seen.append(request["member"])
            assert "ask again" not in dumps(request["context"])
            execute("t", "post", dict(thread=request["thread"], text="answer"))

    e.run_next(Agent())
    message(e, None, "bob's question", kind="help", sender="bob")
    e.run_next(Agent())
    assert seen == ["alice", "bob"]
    e.clock = lambda: 3600
    message(e, None, "later")
    assert len(e.rows("runs")) == 7


@pytest.mark.parametrize(
    "rerun",
    [
        'return [run("work")] if isinstance(e, (Message, RunInterrupted)) else []',
        'return [call("pay")] if isinstance(e, (Message, RunInterrupted))'
        ' else [run("work")] if isinstance(e, ToolDone) else []',
    ],
)
def test_a_program_rerunning_refused_runs_stops_at_the_chain_limit(
    tmp_path, monkeypatch, rerun
):
    monkeypatch.setattr("engine.MAX_PROGRAM_CHAIN", 5)
    e = engine(tmp_path, "RUN_BUDGET = 1\n" + BASE.replace("return []", rerun, 1))
    e.tools.register(Tool("pay", {}, lambda args, ctx: {}))
    t = e.open_thread(["alice"])
    message(e, t, "first")
    message(e, t, "second")
    rows = e.store.events(e.souk)
    assert len(e.rows("runs")) == 1
    assert sum(r["kind"] == "RunInterrupted" for r in rows) <= 6
    assert sum("ask again" in dumps(r["payload"]) for r in rows) == 1
    stops = [r for r in rows if r["kind"] == "ProgramError"]
    assert "reacting to its own actions" in stops[0]["payload"]["error"]


@pytest.mark.parametrize(
    "declaration",
    [
        "RUN_BUDGET: int = 5",
        "RUN_BUDGET = 5\nRUN_BUDGET = 6",
        "RUN_BUDGET = 0",
        "RUN_BUDGET, X = 5, 6",
        "if True:\n    RUN_BUDGET = 5",
        "from os import sep as RUN_BUDGET",
    ],
)
def test_run_budget_must_be_one_plain_literal(tmp_path, declaration):
    with pytest.raises(ValueError, match="RUN_BUDGET"):
        engine(tmp_path, declaration + "\n" + BASE)


def test_a_silent_help_run_is_retried_once_then_the_member_is_told(tmp_path):
    e = engine(tmp_path)
    message(e, None, "hi")

    class Silent:
        def run(self, request, execute):
            pass

    class Answers:
        def run(self, request, execute):
            execute("p", "post", {"thread": request["thread"], "text": "the answer"})

    (help,) = [t for t in e.rows("threads").values() if t.get("help")]

    def texts():
        return [r["payload"]["text"] for r in e.inbox("alice") if r["kind"] == "Output"]

    assert e.run_next(Silent())
    assert e.run_next(Answers())
    assert texts() == ["the answer"]
    message(e, help["id"], "and another thing")
    assert e.run_next(Silent()) and e.run_next(Silent())
    assert texts()[-1].startswith("The Amin stopped before answering")
    assert not e.run_next(Silent())
    # The row says what the member was told.
    assert [r["state"] for r in e.rows("runs").values()].count("failed") == 3


def test_a_keyed_thread_takes_new_members_only_from_its_own_revision(tmp_path):
    e = engine(tmp_path)
    t = e.open_thread(["alice"], key="week", revision=e.program()[0])
    # A later revision can't add members, and says so instead of doing nothing.
    with pytest.raises(ValueError, match="earlier program revision"):
        e.open_thread(["bob"], key="week", revision="another-revision")
    assert e.rows("threads")[t]["members"] == ["alice"]
    assert e.open_thread(["alice"], key="week", revision="another-revision") == t
    e.open_thread(["bob"], key="week", revision=e.program()[0])
    assert e.rows("threads")[t]["members"] == ["alice", "bob"]


def test_a_run_that_failed_after_a_tool_call_is_not_rerun(tmp_path):
    e = engine(tmp_path, RUN_WORK, bundle={"work": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)

    class FailsAfterPost:
        def run(self, request, execute):
            execute("r1", "reply", dict(member="alice", text="partial"))
            raise RuntimeError("runtime run failed")

    with pytest.raises(RuntimeError):
        e.run_next(FailsAfterPost())
    assert [x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"]
    assert not any(r["state"] == "queued" for r in e.rows("runs").values())


def test_invalid_rewrite_denied_before_reguard_or_approval(tmp_path, monkeypatch):
    e = engine(tmp_path)
    seen = []

    def guard(*args):
        seen.append(args)
        return dict(
            kind="modify", args=dict(member={"secret": "private-value"}, text="hi")
        )

    monkeypatch.setattr(e, "guard", guard)
    result = e.guarded(
        None, "reply", dict(member="alice", text="hi"), call_id="rewrite"
    )
    assert result["state"] == "denied"
    assert result["reason"]["path"] == "$.member"
    assert "private-value" not in dumps(result)
    assert len(seen) == 1 and not e.rows("pending_calls") and not e.rows("tool_journal")
    e.store.db.close()


def test_kind_help_asks_the_souks_agent_whatever_the_program_reads(tmp_path):
    # A program that treats every top-level message as a request (as Dining does for
    # seekers) never sees a kind="help" message: the member's help thread gets it.
    e = engine(tmp_path, OPENS)
    message(e, None, "how do I invite someone?", kind="help")
    threads = list(e.rows("threads").values())
    assert [bool(t.get("help")) for t in threads] == [True]
    assert not [
        x
        for x in e.store.all_events(e.souk)
        if x["kind"] == "Evaluation"
        and x["payload"]["function"] == "on_event"
        and x["payload"]["argument"]["payload"].get("kind") == "help"
    ]
    message(e, None, "dinner please")
    assert len(e.rows("threads")) == 2
    assert e.replay() == e.store.view(e.souk)


def test_a_carried_copy_the_program_leaves_alone_opens_no_help(tmp_path):
    # Dining and Forecast open a thread with the member's message and return nothing
    # for the copy: the original was handled, so the member gets no help thread.
    e = engine(tmp_path, OPENS)
    message(e, None, "dinner please")
    assert [t.get("help") for t in e.rows("threads").values()] == [None]
    assert not [d for d in e.rows("decisions").values() if d.get("help")]
    # The program still saw the copy in its thread.
    assert [
        x["payload"]["argument"]["payload"]["text"]
        for x in e.store.all_events(e.souk)
        if x["kind"] == "Evaluation"
        and x["payload"]["function"] == "on_event"
        and x["payload"]["argument"]["payload"].get("thread") == "thread-1"
    ] == ["dinner please"]
    # A later message the program leaves alone in that thread still gets help.
    message(e, "thread-1", "anyone there?")
    assert [bool(t.get("help")) for t in e.rows("threads").values()] == [False, True]
    assert e.replay() == e.store.view(e.souk)


def test_provider_outage_reruns_with_backoff(tmp_path):
    now = [0.0]
    e = engine(tmp_path, RUN_WORK, bundle={"work": "Work."})
    e.clock = lambda: now[0]
    t = e.open_thread(["alice"])
    message(e, t)

    class Down:
        def run(self, request, execute):
            raise RunFailed("provider unavailable", backoff=True)

    for wait in (30, 120, 480):
        with pytest.raises(RuntimeError):
            e.run_next(Down())
        # The rerun waits out the outage instead of failing at once.
        assert not e.run_next(Down())
        now[0] += wait
    with pytest.raises(RuntimeError):
        e.run_next(Down())
    assert [x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"]


def test_a_run_that_requested_an_approval_is_not_rerun(tmp_path):
    # An approval request writes a pending call and a question, but no journal row yet;
    # rerunning would leave the first request live and let the agent make another.
    source = on_message('run("work", tools=["pay"])').replace(
        "return allow()", 'return approve_by(("alice",))'
    )
    e = engine(tmp_path, source, bundle={"work": "Work."})
    e.tools.register(Tool("pay", {}, lambda args, ctx: args))
    t = e.open_thread(["alice"])
    message(e, t)

    class AsksThenFails:
        def run(self, request, execute):
            assert execute("p1", "pay", {"amount": 1})["state"] == "pending"
            raise RunFailed("runtime run failed")

    with pytest.raises(RuntimeError):
        e.run_next(AsksThenFails())
    assert e.rows("pending_calls")
    assert [x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"]
    assert not any(r["state"] == "queued" for r in e.rows("runs").values())


def test_a_restart_reruns_a_run_that_left_nothing_and_interrupts_one_that_did(
    tmp_path,
):
    e = engine(tmp_path, RUN_WORK, bundle={"work": "Work."})
    quiet, busy = e.open_thread(["alice"]), e.open_thread(["alice"])
    message(e, quiet)
    message(e, busy)
    first, _ = e.claim_run()
    second, _ = e.claim_run()
    assert first["thread"] == quiet and second["thread"] == busy
    e.guarded(
        busy, "reply", dict(text="hi", member="alice"), call_id=second["id"] + ":c1"
    )

    e = restart(e, tmp_path)
    runs = e.rows("runs")
    assert runs[first["id"]]["state"] == "queued"
    assert runs[second["id"]]["state"] == "interrupted"
    reasons = [
        (x["payload"]["run_id"], x["payload"]["reason"])
        for x in e.store.events(e.souk)
        if x["kind"] == "RunInterrupted"
    ]
    assert reasons == [(second["id"], "host restarted")]
    # Rerun once: a second restart on the same run reaches the program.
    e.claim_run()
    e = restart(e, tmp_path)
    assert e.rows("runs")[first["id"]]["state"] == "interrupted"
    assert e.replay() == e.store.view(e.souk)


def test_native_uses_call_schema_and_requires_matching_runtime(tmp_path, monkeypatch):
    from tools import native_schema

    e = engine(tmp_path)
    monkeypatch.setattr(
        e, "guard", lambda *args: pytest.fail("invalid native reached guard")
    )
    token = native_schema.set(
        (
            "runtime.read_file",
            {
                "type": "object",
                "properties": {"file_path": {"type": "string"}},
                "required": ["file_path"],
            },
        )
    )
    try:
        result = e.guarded(
            None, "runtime.read_file", {"file_path": []}, call_id="native"
        )
        assert result["reason"] == dict(
            code="invalid_tool_arguments", path="$.file_path", expected="string"
        )
        result = e.guarded(None, "runtime.write_file", {}, call_id="other-native")
        assert result["state"] == "denied"
        assert result["reason"]["expected"] == "active runtime tool schema"
    finally:
        native_schema.reset(token)
        e.store.db.close()


def test_only_transient_failures_are_rerun(tmp_path):
    e = engine(tmp_path, RUN_WORK, bundle={"work": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)

    class Misconfigured:
        def run(self, request, execute):
            raise RuntimeError("Set WEB_SEARCH_DEEPSEEK_API_KEY")

    class Transient:
        def run(self, request, execute):
            raise RunFailed("runtime run failed")

    with pytest.raises(RuntimeError):
        e.run_next(Misconfigured())
    # A misconfiguration fails the same way every time: no rerun.
    [failed] = e.rows("runs").values()
    assert failed["state"] == "failed" and "WEB_SEARCH" in failed["failure"]
    message(e, t)
    with pytest.raises(RunFailed):
        e.run_next(Transient())
    assert sorted(r["state"] for r in e.rows("runs").values()) == ["failed", "queued"]
    # Members read what happened and that it won't be retried, never an exception's type.
    (reason,) = [
        x["payload"]["reason"]
        for x in e.store.events(e.souk)
        if x["kind"] == "RunInterrupted"
    ]
    assert reason == (
        "Set WEB_SEARCH_DEEPSEEK_API_KEY. The host won't run it again;"
        " the program decides what follows."
    )


def test_runtime_failure_reasons_decide_reruns():
    from types import SimpleNamespace as N

    from runtime_session import rerunnable

    def failed(**reason):
        return N(kind="executed", completion=N(kind="failed", **reason))

    assert rerunnable(failed())  # an older pin gives no reason
    assert rerunnable(failed(failure_kind="provider_error", retry_safety="safe"))
    assert rerunnable(failed(failure_kind="deadline_exceeded", retry_safety="unknown"))
    for kind in ("unknown_outcome", "runtime_protocol_error", "needs_auth"):
        assert not rerunnable(failed(failure_kind=kind, retry_safety="unknown"))
    assert not rerunnable(failed(failure_kind="provider_error", retry_safety="unsafe"))
    assert rerunnable(N(kind="stale"))


def test_a_run_context_opens_with_the_host_time():
    from runtime_session import stamped

    assert stamped("sender=alice kind=message", 1794303000.0, "thread-1") == (
        "now=2026-11-10T09:30:00Z (1794303000 unix) thread=thread-1\nsender=alice kind=message"
    )
    assert (
        stamped("", 0, "thread-1")
        == "now=1970-01-01T00:00:00Z (0 unix) thread=thread-1\n[]"
    )


def test_a_large_chinese_record_is_readable_and_whole_in_the_workspace():
    from types import SimpleNamespace

    from runtime_session import context_text, workspace_files

    small = dict(kind="share", sender={"person": "alice"}, text="第一行\n第二行 ```")
    big = dict(kind="share", sender={"person": "alice"}, text="工坊记录\n" * 16_000)
    assert len(big["text"]) == 80_000
    request = dict(thread="thread-1", tools=["runtime.read_file"], context=[small, big])
    text = context_text(request, 0)
    # Readable: no \\u escapes, real newlines, a fence the text can't close.
    assert '"text": "(below)"' in text and "````\n第一行\n第二行 ```\n````" in text
    assert "工坊记录" not in text and "/workspace/records/2.txt" in text
    engine = SimpleNamespace(program=lambda thread: ("r", None), bundle=lambda r: {})
    record = workspace_files(engine, request)["records/2.txt"].decode()
    assert record.count("工坊记录") == 16_000
    # Without a workspace the run is told it can't read it, never shown a silent cut.
    no_workspace = context_text(request | {"tools": []}, 0)
    assert "工坊记录" not in no_workspace and "no workspace" in no_workspace


def test_failed_message_help_context_marks_failure_without_details(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "    return []",
            "    if isinstance(e, Message):\n"
            "        raise ValueError('private error detail')\n"
            "    return []",
        ),
    )
    thread = e.open_thread(["alice", "bob"])
    message(e, thread, "please act")
    seen = []

    class Agent:
        def run(self, request, execute):
            seen.append(request["context"])
            execute(
                "answer",
                "post",
                {"thread": request["thread"], "text": "Program failed."},
            )

    assert e.run_next(Agent())
    assert seen[0][0]["carried"]["thread"] == thread
    assert seen[0][0]["carried"]["program_failed"] is True
    assert "private error detail" not in dumps(seen)
    assert "ProgramError" not in dumps(e.inbox("alice"))
    assert e.replay() == e.store.view(e.souk)
    e.store.rebuild()
    run = next(iter(e.rows("runs").values()))
    assert e.agent_context(run)[0] == seen[0][0]


def test_help_is_private_from_program_snapshots_and_other_runs(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "    return []",
            '    return [reply("bob", str(s.snapshot)), store({"sender": "alice"})] if isinstance(e, Message) and e.text == "dump" else []',
        ),
    )
    message(e, None, "top-secret", kind="help")
    help_thread = next(id for id, t in e.rows("threads").items() if t.get("help"))
    message(e, help_thread, "followup-secret")
    message(e, None, "ordinary-carried")
    message(e, None, "dump")
    view = e.store.view(e.souk)
    assert help_thread not in view["threads"]
    assert "top-secret" not in dumps(view)
    assert "followup-secret" not in dumps(view)
    assert (
        sum(m.get("text") == "ordinary-carried" for m in view["messages"].values()) == 1
    )
    assert "top-secret" not in dumps(e.inbox("bob"))
    assert "followup-secret" not in dumps(e.inbox("bob"))
    for see in (["sender"], ["resident"]):
        context = e.agent_context(dict(thread=None, sender="alice", see=see))
        assert "top-secret" not in dumps(context)
        assert "followup-secret" not in dumps(context)
    own = e.agent_context(dict(thread=help_thread, sender="alice", see=["thread"]))
    assert "top-secret" in dumps(own) and "followup-secret" in dumps(own)
    assert e.replay() == view


@pytest.mark.parametrize("kind", ["help", "message"])
@pytest.mark.parametrize("copy", [False, True])
def test_guessed_help_message_cannot_be_carried_or_resolve_files(tmp_path, kind, copy):
    e = engine(tmp_path)
    secret = {"filename": "secret.txt", "data_base64": "c2VjcmV0"}
    original = e.receive(
        Message(Member("alice"), "private", files=(secret,), kind=kind, souk=e.souk)
    )
    help_thread = next(id for id, t in e.rows("threads").items() if t.get("help"))
    target = (
        next(
            x["seq"]
            for x in e.store.events(e.souk)
            if x["kind"] == "Message" and x["thread"] == help_thread
        )
        if copy
        else original
    )
    trigger = message(e, None, "attack", sender="bob", deliver=False)
    event = next(x for x in e.store.events(e.souk) if x["seq"] == trigger)
    with pytest.raises(ValueError, match="open_thread"):
        e.apply(
            dict(
                kind="open_thread",
                args=dict(event={"id": target}, members=["bob"], key=None, data={}),
            ),
            event,
            0,
        )
    ordinary = e.open_thread(["alice", "bob"])
    forged = dict(
        sender={"person": "alice"},
        text="stolen reference",
        files=[{"message_id": target, "file_index": 0}],
    )
    e.log("Stored", dict(event=forged, resident=True, sealed=[]), ordinary)
    for sender in ("alice", "bob"):
        context = e.agent_context(dict(thread=ordinary, sender=sender, see=["thread"]))
        assert context[-1]["files"] == []
    own = e.agent_context(dict(thread=help_thread, sender="alice", see=["thread"]))
    assert own[0]["files"] == [secret]
    assert e.resolve_files(forged, dict(thread=help_thread, sender="alice"))[
        "files"
    ] == [secret]


def test_help_file_original_and_copy_stay_private_after_restart(tmp_path):
    e = engine(tmp_path)
    secret = {"filename": "secret.txt", "data_base64": "c2VjcmV0"}
    original = e.receive(
        Message(Member("alice"), "private", files=(secret,), souk=e.souk)
    )
    help_thread = next(id for id, t in e.rows("threads").items() if t.get("help"))
    copy = next(
        x["seq"]
        for x in e.store.events(e.souk)
        if x["kind"] == "Message" and x["thread"] == help_thread
    )
    ordinary = e.open_thread(["alice", "bob"])
    e.store.db.close()
    e = Engine(
        Store(tmp_path / "host.sqlite"), "test", sandbox=Sandbox(local_unconfined=True)
    )
    for seq in (original, copy):
        assert e.help_message(e.store.event(e.souk, seq))
        reference = {"files": [{"message_id": seq, "file_index": 0}]}
        assert (
            e.resolve_files(reference, dict(thread=ordinary, sender="bob"))["files"]
            == []
        )
        assert e.resolve_files(reference, dict(thread=help_thread, sender="alice"))[
            "files"
        ] == [secret]
    e.store.db.close()


def test_a_program_reacting_to_itself_is_stopped_and_its_creator_told(
    tmp_path, monkeypatch
):
    monkeypatch.setattr("engine.MAX_PROGRAM_CHAIN", 5)
    looping = """from souk import *
def on_event(e, s):
    if isinstance(e, Message):
        return [open_thread(members=(e.sender,)), post("new", "start")]
    if isinstance(e, ToolDone) and e.tool == "post":
        return [post(e.thread, "again")]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""
    e = engine(tmp_path, looping)
    message(e, None, "go")
    rows = e.store.events(e.souk)
    stops = [r for r in rows if r["kind"] == "ProgramError"]
    assert (
        len(stops) == 1
        and "reacting to its own actions" in stops[0]["payload"]["error"]
    )
    assert sum(r["kind"] == "Output" for r in rows) <= 7
    e.store.db.close()


def test_a_card_waiting_on_a_second_approver_writes_nothing_while_it_waits(tmp_path):
    source = BASE.replace(
        "return allow()",
        'return approve_by(["alice", "bob"]) if c.tool == "pay" else allow()',
    )
    e = engine(tmp_path, source)
    e.tools.register(Tool("pay", {}, lambda args, ctx: {"paid": True}))
    t = e.open_thread(["alice", "bob"])
    assert e.guarded(t, "pay", {}, call_id="p")["state"] == "pending"
    e.answer("p", "alice", "approve", at=0)
    before = len(e.store.events(e.souk))
    for _ in range(3):
        e.deliver()
    assert len(e.store.events(e.souk)) == before
    e.store.db.close()


def test_a_top_level_event_can_post_and_flag_in_a_thread_of_its_revision(tmp_path):
    source = BASE.replace(
        "return []",
        """if isinstance(e, Message) and e.text == "open":
        return [open_thread(members=["alice"], key="q"), post("new", "opened")]
    if isinstance(e, Message) and e.thread is None:
        t = s.thread("thread-1")
        return [post(t, "answered"), t.set_flag("answered")]
    return []""",
    )
    e = engine(tmp_path, source)
    message(e, None, "open")
    message(e, None, "answer")
    assert e.rows("threads")["thread-1"]["flags"] == ["answered"]
    texts = [r["payload"]["text"] for r in e.inbox("alice") if r["kind"] == "Output"]
    assert texts == ["opened", "answered"]
    assert e.replay() == e.store.view(e.souk)


@pytest.mark.parametrize(
    "rules, valid",
    [
        ('{"allow_out": ["example.com"], "deny_out": ["0.0.0.0/0"]}', True),
        ('{"deny_out": ["0.0.0.0/0"]}', True),
        # allow_out alone restricts nothing: the provider lets allow win over deny.
        ('{"allow_out": ["example.com"]}', False),
        ('{"deny_out": []}', False),
        ('{"deny_out": "0.0.0.0/0"}', False),
        ('{"deny_out": ["0.0.0.0/0"], "ports": [443]}', False),
    ],
)
def test_run_network_rules(tmp_path, rules, valid):
    e = engine(tmp_path, on_message(f'run("work", network={rules})'))
    message(e, e.open_thread(["alice"]), "go")
    runs = list(e.rows("runs").values())
    if valid:
        assert runs[0]["network"] == json.loads(rules)
    else:
        assert not runs
        assert any(
            r["kind"] == "ProgramError" and "invalid run network" in dumps(r["payload"])
            for r in e.store.events(e.souk)
        )


@pytest.mark.parametrize("fetch", [False, True])
def test_implicit_web_read_keeps_the_run_allowlist_and_guard(tmp_path, fetch):
    from tools import native_dispatch, native_schema

    source = on_message(
        f'run("work", tools={(["runtime.web_fetch"] if fetch else [])!r})'
    ).replace(
        "return allow()",
        'return deny("private") if c.tool == "runtime.read_file" and c.args.get("file_path") != "/archive" else allow()',
    )
    e = engine(tmp_path, source, bundle={"work": "Read the page."})
    message(e, e.open_thread(["alice"]))
    reads = []

    class Reader:
        def run(self, request, execute):
            if not fetch:
                with pytest.raises(PermissionError, match="outside run allowlist"):
                    execute("read", "runtime.read_file", {"file_path": "/archive"})
                return
            assert (
                execute("denied", "runtime.read_file", {"file_path": "/private"})[
                    "state"
                ]
                == "denied"
            )
            assert (
                execute("read", "runtime.read_file", {"file_path": "/archive"})["state"]
                == "done"
            )

    schema = native_schema.set(("runtime.read_file", {"type": "object"}))
    dispatch = native_dispatch.set(
        lambda args: reads.append(args["file_path"]) or "page"
    )
    try:
        assert e.run_next(Reader())
        assert reads == (["/archive"] if fetch else [])
        journal = [r for r in e.rows("tool_journal").values() if r["state"] != "denied"]
        assert len(journal) == int(fetch)
        if fetch:
            assert journal[0]["origin"] == "agent"
            assert journal[0]["tool"] == "runtime.read_file"
    finally:
        native_dispatch.reset(dispatch)
        native_schema.reset(schema)
        e.store.db.close()


def test_receipts_use_the_pinned_tools_declared_fields(tmp_path):
    e = engine(tmp_path)
    first = e.program()[0]
    thread = e.open_thread(["alice", "bob"])
    tool = Tool(
        "receipt",
        {},
        lambda a, c: dict(public="ok", amount=100, private="secret"),
        receipt_fields=("public",),
    )
    e.kit_tools[first].register(tool)
    e.tools.update(e.kit_tools[first])
    e.guarded(thread, "receipt", {}, call_id="receipt")
    second = e.install(BASE + "\nREVISION_NOTICE = 0\n")
    e.kit_tools[second].register(
        Tool("receipt", {}, tool.run, receipt_fields=("private",))
    )
    e.tools.update(e.kit_tools[second])
    receipt = next(
        r["payload"] for r in e.read(thread, "bob") if r["kind"] == "Receipt"
    )
    assert receipt["result"] == {"public": "ok"}
    assert "secret" not in dumps(e.read(thread, "bob"))
    e.store.db.close()


def test_an_authorized_payment_waits_without_rewriting_or_paying_twice(tmp_path):
    e = engine(tmp_path, BASE.replace("return allow()", 'return approve_by(["alice"])'))
    thread = e.open_thread(["alice"])
    writes = []

    def pay(args, ctx):
        before = len(e.store.all_events(e.souk))
        e.resume_approvals()
        writes.append(len(e.store.all_events(e.souk)) - before)
        return {"amount": 1}

    e.tools.register(Tool("pay", {}, pay))
    e.guarded(thread, "pay", {}, call_id="pay")
    e.answer("pay", "alice", "approve", at=0)
    assert writes == [0]
    assert e.rows("tool_journal")["pay"]["state"] == "done"
    e.store.db.close()


def test_member_names_are_unique_and_stable_for_legacy_and_new_members(tmp_path):
    e = engine(tmp_path)
    for i in range(1100):
        e.store.put(
            e.souk, "members", f"legacy-{i}", {"person": f"legacy-{i}", "roles": []}
        )
    first = e.rows("members")
    names = {p: m["name"] for p, m in first.items()}
    # Join order, then person ID: the rows here carry no joined_at.
    assert [names[p] for p in sorted(names)] == [
        f"Member {n}" for n in range(1, len(names) + 1)
    ]
    # An event's own name counts for nothing: the host checks a name chosen when joining.
    e.receive(Joined(Member("new", name="chosen by member"), souk=e.souk))
    e.receive(Joined(Member("alice", name="replacement"), souk=e.souk))
    second = e.rows("members")
    assert second["new"]["name"] == f"Member {len(second)}"
    assert {p: second[p]["name"] for p in names} == names
    assert len({m["name"] for m in second.values()}) == len(second)
    restarted = Store(tmp_path / "host.sqlite")
    assert restarted.rows("members", e.souk) == second
    assert restarted.view(e.souk)["members"] == second
    thread = e.open_thread(["alice", "bob"])
    row = next(r for r in e.inbox("alice") if r["kind"] == "Thread")
    assert set(row["member_names"]) == {"alice", "bob"}
    assert "eve" not in row["member_names"]
    e.log(
        "Stored",
        dict(
            event={"sender": {"person": "eve"}, "text": "secret"},
            sealed=["sender", "text"],
        ),
        thread,
    )
    assert e.agent_context(dict(thread=thread, see=["thread"])) == [{}]


def test_a_recorded_note_reaches_only_later_runs_in_its_thread(tmp_path):
    source = BASE.replace(
        "return []",
        """if isinstance(e, Message) and e.thread:
        return [run("prompts/work.md", see=("thread", "resident"), tools=["record"])]
    if isinstance(e, ToolDone) and e.tool == "record" and e.state == "done":
        return [store(s.thread(e.thread).record("note"), sealed=("private",))]
    return []""",
    )
    e = engine(tmp_path, source, bundle={"prompts/work.md": "Record a note."})
    a = e.open_thread(["alice"])
    b = e.open_thread(["bob", "eve"])
    note = dict(finding="note", state="saved", reason="Alice's unfinished work")
    message(e, a)
    assert e.run_next(ScriptedAgent([("note", "record", note | {"private": "sealed"})]))
    assert e.rows("threads")[a]["records"]["note"]["private"] == "sealed"
    message(e, a)
    message(e, b, sender="bob")
    message(e, None, "How do I join?", kind="help", sender="eve")
    contexts = {}

    class Reader:
        def run(self, request, execute):
            contexts[request["thread"]] = request["context"]
            return "Help answer." if request["thread"] not in (a, b) else None

    while e.run_next(Reader()):
        pass
    help_thread = next(t for t, row in e.rows("threads").items() if row.get("help"))
    assert note in contexts[a]
    assert "sealed" not in json.dumps(contexts[a])
    assert note["reason"] not in json.dumps(contexts[b])
    assert note["reason"] not in json.dumps(contexts[help_thread])
    e.store.db.close()


@pytest.mark.parametrize("old", ["read_message_file", "read_message_image"])
def test_a_renamed_runtime_tool_keeps_the_programs_name(tmp_path, old):
    e = engine(
        tmp_path,
        on_message(f'run("work", tools=["runtime.{old}"])'),
        bundle={"work": "Read the attachment."},
    )
    try:
        message(e, e.open_thread(["alice"]))
        [run] = e.rows("runs").values()
        assert run["tools"] == [f"runtime.{old}"]
    finally:
        e.store.db.close()
    # The runtime offers the new tool; its calls go through the name the program gave.
    assert runtime_natives({old}) == {"read_attachment": f"runtime.{old}"}
    assert runtime_natives({old, "read_attachment"}) == {
        "read_attachment": "runtime.read_attachment"
    }
