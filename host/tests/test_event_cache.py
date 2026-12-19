import json
import logging
import os
import re
import sys
import types
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from api import Host
from engine import Engine, RunDeadline
from helpers import ScriptedAgent
from sandbox import EvaluationUnavailable, Sandbox
from souk_sdk import Joined, Member, Message
from store import Store, in_memory
from test_host import BASE, engine, message

SOURCE = BASE.replace(
    "return []",
    """if isinstance(e, Message) and e.text == "work":
        return [store(e, sealed=["text"]), run("prompts/work.md", see=["thread"])]
    if isinstance(e, Message) and e.thread is None:
        return [reply(e.sender.person, "seen")]
    return []""",
)


def fresh(path, **kwargs):
    return Engine(Store(path), "test", sandbox=Sandbox(local_unconfined=True), **kwargs)


def setup(path):
    e = fresh(path)
    e.install(SOURCE, created_by="alice", bundle={"prompts/work.md": "Work."})
    for p in ("alice", "bob"):
        e.receive(Joined(Member(p), souk="test"))
    return e


def closed_host(store, tmp_path, **kwargs):
    host = Host(
        store,
        tmp_path / "templates",
        lambda e: ScriptedAgent([]),
        sandbox=Sandbox(local_unconfined=True),
        **kwargs,
    )
    host.close()
    return host


def decoded(store, souk):
    return [
        cached
        for r in store.db.execute(
            "SELECT * FROM events WHERE souk=? ORDER BY seq", (souk,)
        )
        if (cached := in_memory(dict(r) | {"payload": json.loads(r["payload"])}))
    ]


def test_cached_log_matches_sqlite_through_rollback_and_restart(tmp_path):
    path = tmp_path / "host.sqlite"
    e = setup(path)
    t = e.open_thread(["alice", "bob"])
    message(e, t, "work")
    message(e, None, "hi", sender="bob")
    message(e, None, "how?", kind="help", sender="bob")
    e.run_next(ScriptedAgent([], final_text="Answer."))
    # Readers that fold or filter the log must leave the cached events untouched.
    e.inbox("alice"), e.inbox("bob"), e.read(t, "alice"), e.replay()
    e.agent_context(next(iter(e.rows("runs").values())))
    assert e.store.events(e.souk) == decoded(e.store, e.souk)

    top = len(e.store.events(e.souk))
    with pytest.raises(RuntimeError), e.store.transaction():
        e.log("Note", {"n": "rolled back"})
        assert e.store.events(e.souk)[-1]["payload"] == {"n": "rolled back"}
        raise RuntimeError
    assert len(e.store.events(e.souk)) == top
    e.log("Note", {"n": "kept"})
    assert e.store.events(e.souk) == decoded(e.store, e.souk)

    restarted = Store(path)
    assert restarted.events(e.souk) == e.store.events(e.souk)
    assert restarted.view(e.souk) == e.store.view(e.souk)
    # The program never sees the help thread, nor a sealed field in a run's context.
    assert not any(t.get("help") for t in e.store.view(e.souk)["threads"].values())
    (run,) = [r for r in e.rows("runs").values() if r["prompt"] == "prompts/work.md"]
    assert all("text" not in c for c in e.agent_context(run))


class Stalled:
    def run(self, request, execute):
        raise RunDeadline("run exceeded its 1800 s deadline")


def test_run_past_deadline_is_interrupted_and_shown_to_owner(tmp_path):
    e = setup(tmp_path / "host.sqlite")
    t = e.open_thread(["alice", "bob"])
    message(e, t, "work")
    agent = Stalled()
    with pytest.raises(RunDeadline):
        e.run_next(agent)
    (run,) = e.rows("runs").values()
    assert run["state"] == "failed" and "retried" not in run
    (interrupted,) = [
        x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"
    ]
    assert "deadline" in interrupted["payload"]["reason"]
    (error,) = [x for x in e.inbox("alice") if x["kind"] == "ProgramError"]
    assert error["payload"]["function"] == "run"
    assert not any(x["kind"] == "ProgramError" for x in e.inbox("bob"))
    assert not e.run_next(agent)


SCHEDULED = """
from souk import *
SCHEDULES = [cron("2 * * * *", "hourly")]
def on_event(e, s):
    return []
def before_tool(c, s):
    return allow()
"""


def ticks(e):
    return [x["payload"]["at"] for x in e.store.events(e.souk) if x["kind"] == "Tick"]


def test_an_idle_souk_adds_nothing_to_its_log_each_minute(tmp_path):
    e = setup(tmp_path / "host.sqlite")
    before = len(e.store.events(e.souk))
    for minute in range(1, 6):
        e.advance(60 * minute)
    assert len(e.store.events(e.souk)) == before


def test_a_schedule_due_during_a_restart_fires_once_when_the_host_is_back(tmp_path):
    e = fresh(tmp_path / "host.sqlite")
    e.install(SCHEDULED, created_by="alice")
    e.advance(60)
    assert e.rows("souks")["schedule_slot"]["slot"] == 60
    before = len(e.store.events(e.souk))
    restarted = Engine(e.store, e.souk, sandbox=e.sandbox)
    restarted.advance(180)
    assert ticks(restarted) == [120]
    restarted.advance(240)
    assert ticks(restarted) == [120]
    # Only the Tick moved the stored slot, not the idle minute after it.
    assert restarted.rows("souks")["schedule_slot"]["slot"] == 180
    assert len(restarted.store.events(restarted.souk)) > before


def test_after_a_long_stop_each_schedule_fires_once(tmp_path):
    e = fresh(tmp_path / "host.sqlite")
    e.install(SCHEDULED.replace("2 * * * *", "* * * * *"), created_by="alice")
    e.advance(60)
    restarted = Engine(e.store, e.souk, sandbox=e.sandbox)
    # A hundred missed minutes are one Tick, for the latest of them.
    restarted.advance(60 * 101)
    assert ticks(restarted) == [60, 60 * 101]


FILE = {"filename": "a.pdf", "mime_type": "application/pdf", "data_base64": "c2VjcmV0"}
CARRIES = BASE.replace(
    "return []",
    """if isinstance(e, Message) and e.thread is None:
        return [open_thread(e, members=[e.sender])]
    if isinstance(e, Message):
        return [store(e), run("prompts/work.md", see=["thread"])]
    return []""",
)


def send_file(e, kind="message"):
    return e.receive(Message(Member("alice"), "read", (FILE,), kind, souk=e.souk))


def rows_with_bytes(e):
    return [
        r["kind"]
        for r in e.store.all_events(e.souk)
        if FILE["data_base64"] in json.dumps(r["payload"])
    ]


def only_run(e):
    return next(iter(e.rows("runs").values()))


@pytest.mark.parametrize("kind", ["help", "message"])
def test_a_helped_attachment_lives_on_one_row_and_never_in_memory(tmp_path, kind):
    e = engine(tmp_path)
    send_file(e, kind)
    assert rows_with_bytes(e) == ["Message"]
    assert FILE["data_base64"] not in json.dumps(e.store.events(e.souk))
    assert e.agent_context(only_run(e))[0]["files"] == [FILE]
    # A follow-up sent in the help thread has its bytes on its own row.
    help_thread = only_run(e)["thread"]
    e.receive(
        Message(Member("alice"), "more", (FILE,), souk=e.souk, thread=help_thread)
    )
    assert rows_with_bytes(e) == ["Message", "Message"]
    context = e.agent_context(dict(thread=help_thread, sender="alice", see=["thread"]))
    assert [c["files"] for c in context[:-1]] == [[FILE], [FILE]]
    assert e.replay() == e.store.view(e.souk)


def test_a_message_carried_into_a_thread_refers_to_its_bytes(tmp_path):
    e = engine(tmp_path, CARRIES, bundle={"prompts/work.md": "Work."})
    send_file(e)
    assert rows_with_bytes(e) == ["Message"]
    assert e.agent_context(only_run(e))[0]["files"] == [FILE]
    assert e.replay() == e.store.view(e.souk)


def test_the_log_in_memory_keeps_only_what_readers_use(tmp_path):
    e = setup(tmp_path / "host.sqlite")
    message(e, None, "hi")
    cached = e.store.events(e.souk)
    assert not any(x["kind"] == "Evaluation" for x in cached)
    assert {x["payload"]["table"] for x in cached if x["kind"] == "State"} <= {
        "members",
        "threads",
        "questions",
        "tool_journal",
    }
    disk = e.store.all_events(e.souk)
    assert any(x["kind"] == "Evaluation" for x in disk)
    assert [x["seq"] for x in disk] == list(range(1, len(disk) + 1))


def test_a_run_context_and_a_tool_call_read_single_rows(tmp_path, monkeypatch):
    e = engine(tmp_path, CARRIES, bundle={"prompts/work.md": "Work."})
    send_file(e)
    run, tables, rows = only_run(e), [], e.rows
    monkeypatch.setattr(e, "rows", lambda table: tables.append(table) or rows(table))
    e.agent_context(run)
    assert "decisions" not in tables and tables.count("threads") == 1
    tables.clear()
    thread = run["thread"]
    e.guarded(thread, "post", dict(thread=thread, text="x"), call_id="c")
    assert "tool_journal" not in tables


def test_a_snapshot_walks_each_tool_row_once(tmp_path):
    class Counted(dict):
        reads = 0

        def __getitem__(self, key):
            Counted.reads += key == "thread"
            return super().__getitem__(key)

    e = engine(tmp_path)
    for i in range(20):
        t = e.open_thread(["alice"])
        row = dict(call_id=f"c{i}", thread=t, tool="x", state="done", result={})
        e.put("tool_journal", f"c{i}", row, t)
    for row in e.store.events(e.souk):
        if row["kind"] == "State" and row["payload"]["table"] == "tool_journal":
            row["payload"]["body"] = Counted(row["payload"]["body"])
    e.store.view(e.souk)
    assert Counted.reads <= 20


def test_a_restart_keeps_an_idle_souks_log_out_of_memory(tmp_path):
    program = BASE.replace(
        "from souk import *",
        'from souk import *\nKITS = ("credits",)\nREVISION_NOTICE = 0',
    )
    path = tmp_path / "host.sqlite"
    first = fresh(path)
    first.install(program, created_by="alice")
    restarted = fresh(path)
    for minute in range(1, 4):
        restarted.advance(60 * minute)
    assert not restarted.store.decoded.get("test")


def test_a_restart_delivers_what_it_left_undecided(tmp_path):
    path = tmp_path / "host.sqlite"
    e = setup(path)
    t = e.open_thread(["alice", "bob"])
    seq = message(e, t, "work", deliver=False)
    restarted = fresh(path)
    assert restarted.store.row("decisions", "test", str(seq))
    assert [r["prompt"] for r in restarted.rows("runs").values()] == ["prompts/work.md"]


def test_a_revisions_schedules_are_evaluated_once(tmp_path):
    e = fresh(tmp_path / "host.sqlite")
    e.install(SCHEDULED, created_by="alice")
    calls, evaluate = [], e.sandbox.evaluate_result
    e.sandbox.evaluate_result = lambda *a, **k: calls.append(a[1]) or evaluate(*a, **k)
    for minute in range(1, 5):
        e.advance(60 * minute)
    assert calls.count("schedules") == 1
    e.install(SCHEDULED.replace("2 * * * *", "3 * * * *"), created_by="alice")
    for minute in range(5, 9):
        e.advance(60 * minute)
    assert calls.count("schedules") == 2


@pytest.mark.parametrize(
    "schedules",
    [
        '[cron("every day", "x")]',
        "False",
        '["x"]',
        '[cron("0 9 * * MON", 5)]',
        '[cron("* * * * *", str(i)) for i in range(11)]',
    ],
)
def test_a_bad_schedule_is_refused_when_the_souk_is_made(tmp_path, schedules):
    host = closed_host(Store(tmp_path / "host.sqlite"), tmp_path)
    source = BASE + f"\nSCHEDULES = {schedules}\n"
    with pytest.raises(ValueError, match="SCHEDULES"):
        host.create(
            "owner", {"bundle": {"guide.md": "A test Souk.", "souk.py": source}}
        )


def test_an_older_souks_bad_schedule_is_reported_once_and_its_timers_still_fire(
    tmp_path,
):
    e = fresh(tmp_path / "host.sqlite")
    e.install(BASE + '\nSCHEDULES = [cron("every day", "x")]\n', created_by="alice")
    timer = dict(id="t", souk="test", thread=None, name="due", at=90, fired=False)
    e.put("timers", "t", timer)

    def errors(engine):
        return [x for x in engine.store.events("test") if x["kind"] == "ProgramError"]

    for minute in range(1, 4):
        e.advance(60 * minute)
    assert [x["payload"]["function"] for x in errors(e)] == ["schedules"]
    assert e.rows("timers")["t"]["fired"]
    restarted = Engine(e.store, "test", sandbox=e.sandbox)
    restarted.advance(600)
    assert len(errors(restarted)) == 1


def test_a_delivery_that_cannot_evaluate_says_so(tmp_path, caplog):
    def unavailable(*args, **kwargs):
        raise EvaluationUnavailable("no launcher")

    e = setup(tmp_path / "host.sqlite")
    e.sandbox.evaluate_result = unavailable
    with caplog.at_level(logging.WARNING):
        message(e, None, "hi")
    assert "evaluation unavailable" in caplog.text


def test_the_host_reports_its_stats_once_a_minute(tmp_path, caplog):
    host = closed_host(Store(tmp_path / "host.sqlite"), tmp_path)
    host.stats_minute = None
    with caplog.at_level(logging.INFO):
        host.report_stats()
        host.report_stats()
    lines = re.findall(r"souk_host_stats .*", caplog.text)
    assert len(lines) == 1
    assert re.fullmatch(
        r"souk_host_stats engines=0 decoded_rows=0 rss_mb=\d+ longest_lock_ms=\d+",
        lines[0],
    )


def cgroup(path, mb, usec, wbytes=None):
    path.mkdir(parents=True)
    (path / "memory.current").write_text(f"{mb[0] << 20}\n")
    stat = zip(("anon", "file", "kernel", "shmem"), (mb[1], mb[2], 0, mb[3]))
    (path / "memory.stat").write_text("".join(f"{k} {v << 20}\n" for k, v in stat))
    (path / "cpu.stat").write_text(f"usage_usec {usec}\nuser_usec 1\n")
    if wbytes is not None:
        (path / "io.stat").write_text(f"253:0 rbytes=1 wbytes={wbytes}\n8:0 wbytes=5\n")


@pytest.mark.parametrize("layout", ["system.slice/docker-{}.scope", "docker/{}"])
def test_the_host_logs_each_cgroups_memory_and_cpu_by_container_name(
    tmp_path, monkeypatch, caplog, layout
):
    anvil, sandbox, root = "a" * 64, "b" * 64, tmp_path / "cgroup"
    (tmp_path / "docker").write_text(f"#!/bin/sh\necho '{anvil} souk-anvil-1'\n")
    (tmp_path / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    cgroup(root / layout.split("/")[0], (900, 600, 250, 40), 7)
    cgroup(root / layout.format(anvil), (300, 20, 270, 0), 5_000_000, wbytes=4096)
    cgroup(root / layout.format(sandbox), (64, 1, 2, 60), 9)
    cgroup(root / "system.slice/dockerd.service", (80, 70, 10, 0), 3)
    host = closed_host(Store(tmp_path / "host.sqlite"), tmp_path)
    host.stats_minute, host.cgroup_root = None, root
    with caplog.at_level(logging.INFO):
        host.report_stats()
    found = json.loads(re.findall(r"souk_cgroup_stats (.*)", caplog.text)[0])
    assert found[layout.format("souk-anvil-1")] == [300, 20, 270, 0, 5_000_000, 4101]
    # A container docker doesn't list keeps its short id.
    assert found[layout.format("b" * 12)] == [64, 1, 2, 60, 9]
    assert found["system.slice/dockerd.service"] == [80, 70, 10, 0, 3]
    assert len(found) == 4
    # A tree with no memory controller (cgroup v1, or the wrong mount) is an error.
    host.stats_minute, host.cgroup_root = None, tmp_path / "templates"
    with pytest.raises(RuntimeError, match="no cgroup v2 memory"):
        host.report_stats()


def test_the_host_reports_its_run_pool_every_five_seconds(tmp_path, caplog):
    store = Store(tmp_path / "host.sqlite")
    for id, state in (("1", "queued"), ("2", "queued"), ("3", "active"), ("4", "done")):
        store.db.execute(
            "INSERT INTO runs VALUES ('s', ?, ?)", (id, json.dumps(dict(state=state)))
        )
    host = closed_host(
        store,
        tmp_path,
        pool=SimpleNamespace(
            counts=lambda: {"local": 0, "souk-sandbox-dev-1": 1},
            slot=nullcontext,
            autoscaler=SimpleNamespace(
                cvms={
                    "souk-sandbox-dev-1": {"state": "ready"},
                    "r2": {"state": "stopped"},
                }
            ),
        ),
    )
    host.pool_tick = host.pool_line = None
    with caplog.at_level(logging.INFO):
        host.report_pool()
        host.report_pool()
    assert re.findall(r"souk_pool .*", caplog.text) == [
        "souk_pool queued=2 active=1 sandboxes=local:0,souk-sandbox-dev-1:1 cvms=1 stopped=1"
    ]
    assert host.pool.demand == 3
    # An active run without a sandbox adds no demand.
    host.pool.counts = lambda: {"local": 0, "souk-sandbox-dev-1": 0}
    host.pool_tick = None
    host.report_pool()
    assert host.pool.demand == 2


def test_the_store_loads_after_logging_is_configured(tmp_path, monkeypatch):
    order = []

    class Loaded(Exception):
        pass

    def loading(path, reproject=True):
        order.append("store")
        raise Loaded

    configured = types.ModuleType("managed_agent_runtime.telemetry.logging")
    configured.configure_logging = lambda settings: order.append("configured")
    runner = types.ModuleType("runtime_runner")
    runner.AgentRuntime = object
    for name, module in (
        ("runtime_runner", runner),
        ("managed_agent_runtime", types.ModuleType("managed_agent_runtime")),
        (
            "managed_agent_runtime.telemetry",
            types.ModuleType("managed_agent_runtime.telemetry"),
        ),
        ("managed_agent_runtime.telemetry.logging", configured),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.delitem(sys.modules, "serve", raising=False)
    import serve

    monkeypatch.setattr(
        serve, "RuntimeSession", lambda **k: SimpleNamespace(settings=None)
    )
    monkeypatch.setattr(serve, "provider_from_env", lambda: None)
    monkeypatch.setattr(serve, "Store", loading)
    monkeypatch.setattr(serve, "sender_from_env", lambda: None)
    monkeypatch.setattr("signal.signal", lambda *a: None)
    monkeypatch.setenv("SOUK_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("WORKSPACE_SCRATCH_DIRECTORY", str(tmp_path / "scratch"))
    with pytest.raises(Loaded):
        serve.main()
    assert order == ["configured", "store"]


TIMER_LOOP = """
from souk import *
def on_event(e, s):
    if isinstance(e, Message):
        return [set_timer(at=e.at + 1, name="direct"), set_timer(at=e.at + 2, name="via-tool")]
    if isinstance(e, Timer) and e.name == "direct":
        return [set_timer(at=e.at + 1, name="next-direct")]
    if isinstance(e, Timer) and e.name == "via-tool":
        return [call("record", finding="x", state="s", reason="r")]
    if isinstance(e, ToolDone) and e.tool == "record":
        return [set_timer(at=e.at + 1, name="next-via-tool")]
    return []
def before_tool(c, s):
    return allow()
"""


def test_a_program_cant_rearm_its_own_timer_faster_than_a_minute(tmp_path):
    e = fresh(tmp_path / "host.sqlite", clock=lambda: 100)
    e.install(TIMER_LOOP, created_by="alice")
    e.receive(Joined(Member("alice"), souk="test"))
    t = e.open_thread(["alice"])
    e.receive(Message(Member("alice"), "go", souk="test", thread=t, at=100))
    timers = {row["name"]: row["at"] for row in e.rows("timers").values()}
    # Set from a member's message, a short timer is fine.
    assert timers == {"direct": 101, "via-tool": 102}
    e.advance(102)
    timers = {row["name"]: row["at"] for row in e.rows("timers").values()}
    assert timers["next-direct"] == 160 and timers["next-via-tool"] == 160
