"""The host privately closes failed member-started steps, with replayable notices."""

import pytest
from souk_sdk import Timer
from test_host import BASE, engine, message
from tools import Tool


@pytest.mark.parametrize("outcome", ["failed", "denied", "rejected"])
@pytest.mark.parametrize("answer", ["none", "reply", "post", "other"])
def test_failed_call_notice(tmp_path, outcome, answer):
    responses = {
        "none": "[]",
        "reply": '[reply("alice", "Handled")]',
        "post": '[post(e.thread, "Handled")]',
        "other": '[reply("bob", "Handled")]',
    }
    source = BASE.replace(
        "return []",
        f"""
    if isinstance(e, Message):
        return [call("step")]
    if isinstance(e, ToolDone) and e.tool == "step":
        assert s.message(e.cause).sender.person == "alice"
        return {responses[answer]}
    return []""",
    )
    if outcome == "denied":
        source = source.replace(
            "return allow()", 'return deny("PRIVATE") if c.tool == "step" else allow()'
        )
    e = engine(tmp_path, source)

    def step(args, ctx):
        if outcome == "failed":
            raise ValueError("PRIVATE balance")
        return {"status": "rejected", "error": "PRIVATE balance"}

    e.tools.register(Tool("step", {}, step))
    t = e.open_thread(["alice", "bob"])
    seq = message(e, t)
    e.deliver()
    notices = [
        r
        for r in e.store.events(e.souk)
        if r["kind"] == "Output" and r["payload"]["text"].startswith("A step")
    ]
    assert len(notices) == (answer == "none")
    for notice in notices:
        assert notice["payload"]["recipients"] == ["alice"]
        assert "PRIVATE" not in notice["payload"]["text"]
        assert "step" in notice["payload"]["text"]
        assert not any(r.get("seq") == notice["seq"] for r in e.inbox("bob"))
    completions = [
        r["payload"]
        for r in e.store.events(e.souk)
        if r["kind"] == "ToolDone" and r["payload"]["tool"] == "step"
    ]
    assert len(completions) == 1
    assert completions[0]["cause"] == seq
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


def test_timer_failure_has_no_notice(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "return []", 'return [call("step")] if isinstance(e, Timer) else []'
        ),
    )
    e.tools.register(Tool("step", {}, lambda a, c: {"status": "rejected"}))
    seq = e.receive(Timer("deadline", souk=e.souk))
    assert not any(r["kind"] == "Output" for r in e.store.events(e.souk))
    completion = next(r for r in e.store.events(e.souk) if r["kind"] == "ToolDone")
    assert completion["payload"]["cause"] == seq
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


def test_agent_call_cause_is_run_start(tmp_path):
    from helpers import ScriptedAgent

    source = BASE.replace(
        "return []",
        'return [run("help", see=["thread"], tools=["step"])] if isinstance(e, Message) else []',
    )
    e = engine(tmp_path, source)
    e.tools.register(Tool("step", {}, lambda a, c: {"status": "rejected"}))
    t = e.open_thread(["alice"])
    seq = message(e, t)
    e.run_next(ScriptedAgent([("step-1", "step", {})]))
    completion = next(r for r in e.store.events(e.souk) if r["kind"] == "ToolDone")
    assert completion["payload"]["cause"] == seq
    assert not any(r["kind"] == "Output" for r in e.store.events(e.souk))
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


def test_approved_program_failure_keeps_requester(tmp_path):
    source = BASE.replace(
        "return []", 'return [call("step")] if isinstance(e, Message) else []'
    ).replace(
        "return allow()", 'return approve_by(["bob"]) if c.tool == "step" else allow()'
    )
    e = engine(tmp_path, source)
    e.tools.register(Tool("step", {}, lambda a, c: {"status": "rejected"}))
    seq = message(e, None)
    call_id = next(iter(e.rows("pending_calls")))
    e.answer(call_id, "bob", "approve", at=0)
    outputs = [r for r in e.store.events(e.souk) if r["kind"] == "Output"]
    assert len(outputs) == 1
    assert outputs[0]["payload"]["recipients"] == ["alice"]
    completion = next(r for r in e.store.events(e.souk) if r["kind"] == "ToolDone")
    assert completion["payload"]["cause"] == seq
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


def assert_replay_facts(e, monkeypatch):
    import engine as engine_module
    from store import Store

    def facts(store):
        return {
            "outputs": [r for r in store.events(e.souk) if r["kind"] == "Output"],
            "decisions": store.rows("decisions", e.souk),
            "denied": {
                k: v
                for k, v in store.rows("tool_journal", e.souk).items()
                if v["state"] == "denied"
            },
        }

    expected = facts(e.store)
    replayed = []

    class ReplayStore(Store):
        def view(self, *args, **kwargs):
            replayed.append(facts(self))
            return super().view(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(engine_module, "Store", ReplayStore)
        assert e.replay() == e.store.view(e.souk)
    assert replayed[-1] == expected
    e.store.rebuild()
    assert facts(e.store) == expected


@pytest.mark.parametrize("interrupted", [False, True])
def test_denied_handler_reply_still_notifies(tmp_path, monkeypatch, interrupted):
    source = BASE.replace(
        "return []",
        """
    if isinstance(e, Message):
        return [call("step")]
    if isinstance(e, ToolDone) and e.tool == "step":
        return [reply("alice", "Handled")]
    return []""",
    ).replace("return allow()", 'return deny("private")')
    e = engine(tmp_path, source)
    e.tools.register(Tool("step", {}, lambda a, c: None))
    thread = e.open_thread(["alice", "bob"])
    if interrupted:
        original = e.failure_notice

        def crash_after_actions(event, actions):
            if event["kind"] == "ToolDone" and actions:
                raise SystemExit("restart before notice")
            return original(event, actions)

        with monkeypatch.context() as patch:
            patch.setattr(e, "failure_notice", crash_after_actions)
            with pytest.raises(SystemExit, match="restart before notice"):
                message(e, thread)
        e.store.rebuild()
    else:
        message(e, thread)
    e.deliver()
    e.deliver()
    outputs = [r for r in e.store.events(e.souk) if r["kind"] == "Output"]
    assert len(outputs) == 1
    assert outputs[0]["payload"]["recipients"] == ["alice"]
    assert "step" in outputs[0]["payload"]["text"]
    assert {
        r["tool"] for r in e.rows("tool_journal").values() if r["state"] == "denied"
    } == {"step", "reply"}
    assert sum("notice" in d for d in e.rows("decisions").values()) == 1
    assert_replay_facts(e, monkeypatch)
    e.store.db.close()


def test_pre_change_tool_done_log(tmp_path, monkeypatch):
    from souk_sdk import ToolDone, event_dict, event_from

    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            "return [store(e, resident=True)] if isinstance(e, ToolDone) else []",
        ),
    )
    # Hand-written pre-change payload and evaluation: no new serializer builds expectations.
    payload = dict(
        tool="step",
        args={},
        result={"status": "rejected"},
        origin="program",
        state="done",
        souk="test",
        thread=None,
        at=0,
        id=0,
    )
    seq = e.log("ToolDone", payload, None, 0)
    stored = dict(event=payload | {"id": seq}, resident=True, sealed=[])
    actions = [dict(kind="store", args=stored)]
    revision = e.program(None)[0]
    e.log(
        "Evaluation",
        dict(
            function="on_event",
            view_version=2,
            argument=dict(kind="ToolDone", payload=payload | {"id": seq}),
            program_sha=revision,
            result=actions,
        ),
        None,
        0,
    )
    e.log("Stored", stored, None, 0)
    e.put(
        "decisions",
        str(seq),
        dict(event_seq=seq, actions=actions, program_sha=revision, applied=1),
        None,
        0,
    )
    before = list(e.store.events(e.souk))
    assert event_dict(event_from("ToolDone", payload)) == payload
    assert (
        event_dict(ToolDone("step", {}, {"status": "rejected"}, "program", souk="test"))
        == payload
    )
    assert_replay_facts(e, monkeypatch)
    e.deliver()
    assert e.store.events(e.souk) == before
    assert e.store.view(e.souk)["resident"] == [payload | {"id": seq}]
    e.store.db.close()


def test_internal_failure_is_failed_and_rolls_back(tmp_path):
    e = engine(tmp_path)

    def rolled_back(args, ctx):
        ctx.engine.log(
            "Output", dict(text="must roll back", recipients=["alice"]), None, 0
        )
        raise ValueError("insufficient funds")

    e.tools.register(Tool("atomic", {}, rolled_back, internal=True))
    result = e.guarded(None, "atomic", {}, call_id="atomic")
    assert result["state"] == "failed"
    assert e.rows("tool_journal")["atomic"]["state"] == "failed"
    assert not any(r["kind"] == "Output" for r in e.store.events(e.souk))
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


@pytest.mark.parametrize(
    "member,error,shown",
    [
        ("alice", "insufficient funds", True),
        # Another member's shortfall, and any text the tool didn't declare plain, stay private.
        ("bob", "insufficient funds", False),
        ("alice", "PRIVATE balance", False),
    ],
)
def test_notice_gives_only_a_plain_reason_about_the_sender(
    tmp_path, member, error, shown
):
    source = BASE.replace(
        "return []",
        """
    if isinstance(e, Message):
        return [call("step", member=e.text)]
    return []""",
    )
    e = engine(tmp_path, source)

    def step(args, ctx):
        raise ValueError(error)

    e.tools.register(
        Tool("step", {}, step, internal=True, plain_errors=("insufficient funds",))
    )
    message(e, e.open_thread(["alice", "bob"]), member)
    e.deliver()
    (notice,) = [r["payload"] for r in e.store.events(e.souk) if r["kind"] == "Output"]
    assert notice["recipients"] == ["alice"]
    assert (error in notice["text"]) == shown
    assert "PRIVATE" not in notice["text"]
    e.store.db.close()
