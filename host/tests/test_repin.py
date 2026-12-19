"""Thread-member recovery preserves healthy and encumbered thread revisions."""

import pytest
from api import Host
from helpers import ScriptedAgent
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message
from store import Store
from test_create import BUNDLE, SOURCE

pytestmark = pytest.mark.usefixtures("fake_chain_creation")


def engaged(tmp_path, monkeypatch, source):
    """A Prod Souk running this source with its revision notice engaged."""
    host = Host(
        Store(),
        tmp_path,
        lambda e: ScriptedAgent([]),
        sandbox=Sandbox(local_unconfined=True),
    )
    souk = host.create("owner", {"bundle": BUNDLE | {"souk.py": source}})["souk_id"]
    host.close()
    monkeypatch.setenv("SOUK_ENV", "prod")
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    return host, host.engines[souk]


def revise(host, souk, source):
    bundle = BUNDLE | {"souk.py": source}
    host.call("owner", "souk_revise", {"souk_id": souk, "bundle": bundle})


@pytest.fixture
def broken(tmp_path, monkeypatch):
    failing = SOURCE.replace(
        'return [post(e.thread, "old")]', "return [post(e.thread, 1 / 0)]"
    )
    host, e = engaged(tmp_path, monkeypatch, failing)
    souk = e.souk
    e.receive(Joined(Member("other", ("reader",)), souk=souk))
    thread = e.open_thread(["owner", "other"])
    e.receive(Message(Member("owner"), "break", souk=souk, thread=thread))
    revise(host, souk, SOURCE)
    yield host, e, dict(souk_id=souk, thread_id=thread)
    host.store.db.close()


def test_repin_and_replay(broken):
    host, e, args = broken
    thread = args["thread_id"]
    old = e.program(thread)[0]
    # Any member of the thread may, not only the creator.
    result = host.call("other", "souk_repin", args)
    assert result["revision"] == e.program()[0] != old
    assert e.program(thread)[0] == result["revision"]
    for member in ("owner", "other"):
        assert any(
            "moved this thread" in r["payload"].get("text", "")
            for r in e.read(thread, member)
        )
    e.receive(Message(Member("owner"), "works", souk=e.souk, thread=thread))
    assert any(r["payload"].get("text") == "old" for r in e.read(thread, "other"))
    assert e.replay() == e.store.view(e.souk)
    e.store.rebuild()
    assert e.program(thread)[0] == result["revision"]


def test_authority_and_healthy(broken):
    host, e, args = broken
    e.receive(Joined(Member("outsider", ("reader",)), souk=e.souk))
    with pytest.raises(PermissionError, match="aren't in a thread"):
        host.call("outsider", "souk_repin", args)
    healthy = e.open_thread(["owner"])
    with pytest.raises(ValueError, match="isn't failing"):
        host.call("owner", "souk_repin", args | {"thread_id": healthy})


@pytest.mark.parametrize(
    "kind", ["hold", "bond", "approval", "question", "queued", "active"]
)
def test_held_refused(broken, kind):
    host, e, args = broken
    thread = args["thread_id"]
    if kind in {"hold", "bond"}:
        category = "bonds" if kind == "bond" else "holds"
        e.put(
            "tool_journal",
            "escrow",
            dict(
                thread=thread,
                state="done",
                tool="credits." + kind,
                result={
                    "delta": {category: {"escrow": {"owner": "owner", "amount": 1}}}
                },
            ),
        )
    elif kind == "approval":
        e.put("pending_calls", "p", dict(thread=thread, state="pending"))
    elif kind == "question":
        e.put(
            "questions",
            "q",
            dict(
                thread=thread,
                expired=False,
                members=["owner", "other"],
                answers={"owner": "yes"},
            ),
        )
    else:
        e.put("runs", "r", dict(thread=thread, state=kind))
    before = list(e.store.events(e.souk))
    with pytest.raises(ValueError, match="hold|bond|approval|question|run"):
        host.call("owner", "souk_repin", args)
    assert e.store.events(e.souk) == before


@pytest.mark.parametrize(
    "tool", ["credits.hold", "credits.fund", "market.open_question", "escrow.release"]
)
def test_any_value_tool_keeps_the_thread_pinned(broken, tool):
    # Fail closed: holds, pools, market positions and chain escrows all start with a
    # tool call in the thread, whether or not a ledger can still see the value.
    host, e, args = broken
    e.put("tool_journal", "t", dict(thread=args["thread_id"], state="done", tool=tool))
    with pytest.raises(ValueError, match="may hold value"):
        host.call("owner", "souk_repin", args)


def test_a_pending_timer_keeps_the_thread_pinned(broken):
    host, e, args = broken
    e.put(
        "timers",
        "reveal",
        dict(thread=args["thread_id"], at=10**10, fired=False, name="reveal"),
    )
    with pytest.raises(ValueError, match="timer"):
        host.call("owner", "souk_repin", args)


def test_messaging_alone_does_not_block(broken):
    host, e, args = broken
    for tool in (
        "post",
        "reply",
        "record",
        "runtime.read_file",
        "runtime.read_attachment",
        "runtime.read_message_file",
    ):
        e.put(
            "tool_journal",
            tool,
            dict(thread=args["thread_id"], state="done", tool=tool),
        )
    assert host.call("owner", "souk_repin", args)["thread_id"] == args["thread_id"]


def test_a_souk_that_can_hold_value_keeps_its_threads_pinned(tmp_path, monkeypatch):
    # A Souk declaring the credits kit can hold value outside thread-local tool calls.
    from engine import Engine
    from repin import held_reason

    credits_program = (
        'from souk import allow\nKITS = ("credits",)\nROLES = ("member",)\n'
        "REVISION_NOTICE = 0\n"
        "def on_event(e, s): return []\n"
        "def before_tool(c, s): return allow()\n"
    )
    e = Engine(
        Store(tmp_path / "h.sqlite"), "val", sandbox=Sandbox(local_unconfined=True)
    )
    e.install(credits_program, created_by="owner", bundle={"souk.py": credits_program})
    try:
        thread = e.open_thread(["owner"])
        monkeypatch.setenv("SOUK_ENV", "prod")
        assert "can hold value" in held_reason(e, thread)
        monkeypatch.setenv("SOUK_ENV", "staging")
        assert held_reason(e, thread) is None
    finally:
        e.store.db.close()


@pytest.mark.parametrize("function", ["on_event", "before_tool"])
def test_failure_must_match_thread_and_revision(broken, function):
    host, e, args = broken
    thread = e.open_thread(["owner"])
    current = e.program()[0]
    e.install(SOURCE + "\n# next")
    e.program_error(function, "another-revision", "bad", thread)
    e.program_error(function, current, "bad", args["thread_id"])
    with pytest.raises(ValueError, match="isn't failing"):
        host.call("owner", "souk_repin", args | {"thread_id": thread})
    e.program_error(function, current, "bad", thread)
    host.call("owner", "souk_repin", args | {"thread_id": thread})


REACHES_INTO_THREAD = SOURCE.replace(
    "return [open_thread(members=[e.sender])]", 'return [post("thread-1", "new")]'
)


@pytest.fixture
def locked_out(tmp_path, monkeypatch):
    # A healthy thread, then a revision that posts into it from a top-level message.
    host, e = engaged(tmp_path, monkeypatch, SOURCE)
    e.receive(Message(Member("owner"), "open", souk=e.souk))
    args = dict(souk_id=e.souk, thread_id="thread-1")
    assert e.program("thread-1")[0] == e.program()[0]
    revise(host, e.souk, REACHES_INTO_THREAD)
    yield host, e, args
    host.store.db.close()


def blocked_errors(e):
    return [
        r
        for r in e.store.events(e.souk)
        if r["kind"] == "ProgramError" and "blocked_thread" in r["payload"]
    ]


def test_a_blocked_revision_can_move_the_thread(locked_out):
    host, e, args = locked_out
    with pytest.raises(ValueError, match="isn't failing"):
        host.call("owner", "souk_repin", args)
    e.receive(Message(Member("owner"), "go", souk=e.souk))
    error = blocked_errors(e)[-1]
    assert error["payload"]["blocked_thread"] == "thread-1"
    assert "souk_repin" in error["payload"]["error"]
    assert error["thread"] is None
    assert host.call("owner", "souk_repin", args)["revision"] == e.program()[0]
    assert e.program("thread-1")[0] == e.program()[0]
    e.receive(Message(Member("owner"), "go", souk=e.souk))
    assert any(r["payload"].get("text") == "new" for r in e.read("thread-1", "owner"))
    assert e.replay() == e.store.view(e.souk)


def test_a_block_counts_only_for_its_thread_and_the_current_revision(locked_out):
    host, e, args = locked_out
    e.receive(Message(Member("owner"), "go", souk=e.souk))
    other = e.open_thread(
        ["owner"], revision=e.rows("threads")["thread-1"]["program_sha"]
    )
    with pytest.raises(ValueError, match="isn't failing"):
        host.call("owner", "souk_repin", args | {"thread_id": other})
    e.install(REACHES_INTO_THREAD + "\n# next")
    with pytest.raises(ValueError, match="isn't failing"):
        host.call("owner", "souk_repin", args)


def test_a_block_does_not_override_what_keeps_a_thread_pinned(locked_out):
    host, e, args = locked_out
    e.receive(Message(Member("owner"), "go", souk=e.souk))
    e.put(
        "tool_journal", "t", dict(thread="thread-1", state="done", tool="credits.hold")
    )
    with pytest.raises(ValueError, match="may hold value"):
        host.call("owner", "souk_repin", args)
