"""A real deadline through AgentRunner.run, and the late-call window (#729, #734)."""

import asyncio
import sys
import threading
import time
import types
from types import SimpleNamespace

import pytest
from engine import Engine, RunDeadline
from sandbox import Sandbox
from souk_sdk import Joined, Member
from store import Store
from test_host import BASE, message

SOURCE = BASE.replace(
    "return []",
    """if isinstance(e, Message) and e.text == "work":
        return [run("prompts/work.md", see=["thread"], tools=["reply"])]
    return []""",
)


def setup(path):
    e = Engine(Store(path), "test", sandbox=Sandbox(local_unconfined=True))
    e.install(SOURCE, created_by="alice", bundle={"prompts/work.md": "Work."})
    for p in ("alice", "bob"):
        e.receive(Joined(Member(p), souk="test"))
    return e


class ToolException(Exception):
    pass


def stub_runtime_modules(monkeypatch):
    # Restored after each test, so test_runtime_runner still sees the real runtime.
    class BaseTool:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    tools = types.ModuleType("langchain_core.tools")
    tools.BaseTool, tools.InjectedToolCallId, tools.ToolException = (
        BaseTool,
        object,
        ToolException,
    )
    loguru = types.ModuleType("loguru")
    loguru.logger = SimpleNamespace(
        bind=lambda **kw: SimpleNamespace(info=lambda *a, **k: None)
    )
    embedding = types.ModuleType("managed_agent_runtime.embedding")
    embedding.HostRunProfile = embedding.HostWorkspace = embedding.SandboxNetwork = (
        lambda **kw: kw
    )
    embedding.read_run_trajectory = None
    natives = types.ModuleType("runtime_natives")

    class NativeBridge:
        def __init__(self, execute, names):
            self.execute, self.names = execute, names

    natives.NativeBridge = NativeBridge
    natives.ModelTimes = lambda clock: SimpleNamespace(calls=[])
    for name, module in {
        "langchain_core": types.ModuleType("langchain_core"),
        "langchain_core.tools": tools,
        "loguru": loguru,
        "managed_agent_runtime": types.ModuleType("managed_agent_runtime"),
        "managed_agent_runtime.embedding": embedding,
        "runtime_natives": natives,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.delitem(sys.modules, "runtime_runner", raising=False)


class FakeRuntime:
    browser = None

    def __init__(self, budget, sandbox_provider=None):
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.session = SimpleNamespace(
            settings=SimpleNamespace(
                conversation_run_work_seconds=budget, web_tools_configured=False
            ),
            sandbox_provider=sandbox_provider,
        )

    def submit(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result()


def assert_interrupted(e, runner):
    (run,) = e.rows("runs").values()
    assert run["state"] == "failed" and "retried" not in run
    (interrupted,) = [
        x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"
    ]
    assert "deadline" in interrupted["payload"]["reason"]
    (error,) = [x for x in e.inbox("alice") if x["kind"] == "ProgramError"]
    assert error["payload"]["function"] == "run"
    assert not any(x["kind"] == "ProgramError" for x in e.inbox("bob"))
    assert not e.run_next(runner)
    assert (
        asyncio.run_coroutine_threadsafe(
            asyncio.sleep(0, result="alive"), runner.runtime.loop
        ).result(2)
        == "alive"
    )
    return interrupted


def interrupted_at_deadline(e, monkeypatch, _run, match=None):
    """Runs the next run through AgentRunner with this _run and a 0.3 s budget."""
    from runtime_runner import AgentRunner

    monkeypatch.setattr(AgentRunner, "_run", _run)
    runner = AgentRunner(e, FakeRuntime(0.3))
    started = time.monotonic()
    with pytest.raises(RunDeadline, match=match):
        e.run_next(runner)
    assert time.monotonic() - started < 2
    return runner


def test_deadline_fires_on_a_stalled_model_call(tmp_path, monkeypatch):
    stub_runtime_modules(monkeypatch)
    e = setup(tmp_path / "host.sqlite")
    message(e, e.open_thread(["alice", "bob"]), "work")
    cancelled = threading.Event()

    async def _run(
        self, request, prompt, tools, bridge, workspace, seeded, final, times
    ):
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    runner = interrupted_at_deadline(e, monkeypatch, _run, "0.3 s deadline")
    assert cancelled.wait(2)
    assert_interrupted(e, runner)


def test_deadline_fires_on_a_stalled_tool_call_and_refuses_late_calls(
    tmp_path, monkeypatch
):
    stub_runtime_modules(monkeypatch)
    e = setup(tmp_path / "host.sqlite")
    message(e, e.open_thread(["alice", "bob"]), "work")
    release, outcome = threading.Event(), {}

    async def _run(
        self, request, prompt, tools, bridge, workspace, seeded, final, times
    ):
        (reply,) = tools

        def stalled_tool():
            release.wait(5)
            try:
                outcome["late"] = reply._run("late", member="alice", text="late")
            except Exception as error:
                outcome["late"] = error

        await asyncio.get_running_loop().run_in_executor(None, stalled_tool)

    assert_interrupted(e, interrupted_at_deadline(e, monkeypatch, _run))
    release.set()
    for _ in range(50):
        if "late" in outcome:
            break
        time.sleep(0.1)
    assert isinstance(outcome["late"], ToolException)
    assert "ended" in str(outcome["late"])
    assert not any(
        x["kind"] == "Output" and x["payload"]["text"] == "late"
        for x in e.store.events(e.souk)
    )


def test_late_call_cannot_land_after_run_interrupted(tmp_path, monkeypatch):
    """check_active runs outside delivery_lock: a call that passes it just before the
    deadline commit blocks on the lock, then lands after RunInterrupted."""
    e = setup(tmp_path / "host.sqlite")
    message(e, e.open_thread(["alice", "bob"]), "work")
    passed, go = threading.Event(), threading.Event()
    original = Engine.check_active

    def check_active(self, run_id):
        original(self, run_id)
        passed.set()
        go.wait(2)

    monkeypatch.setattr(Engine, "check_active", check_active)

    class Runner:
        def run(self, request, execute):
            self.late = threading.Thread(
                target=execute,
                args=("late", "reply", {"member": "alice", "text": "late"}),
            )
            self.late.start()
            assert passed.wait(5)
            threading.Timer(0.5, go.set).start()
            raise RunDeadline("run exceeded its 0 s deadline")

    runner = Runner()
    with pytest.raises(RunDeadline):
        e.run_next(runner)
    runner.late.join(5)
    events = e.store.events(e.souk)
    (interrupted,) = [x for x in events if x["kind"] == "RunInterrupted"]
    late = [
        x["seq"]
        for x in events
        if x["kind"] == "Output" and x["payload"]["text"] == "late"
    ]
    assert not [s for s in late if s > interrupted["seq"]], (
        f"late reply at {late} landed after RunInterrupted at {interrupted['seq']}"
    )


def test_deadline_frees_the_worker_while_an_external_tool_stalls(tmp_path, monkeypatch):
    """A kit tool stalled in its own I/O runs outside delivery_lock, so the deadline commit
    is not blocked by it; its ToolDone lands later under the failed run."""
    stub_runtime_modules(monkeypatch)
    from tools import Tool

    e = setup(tmp_path / "host.sqlite")
    release = threading.Event()
    e.tools.register(Tool("slow", {}, lambda args, ctx: release.wait(10) and {"ok": 1}))
    source = SOURCE.replace('tools=["reply"]', 'tools=["reply", "slow"]')
    e.install(source, created_by="alice", bundle={"prompts/work.md": "Work."})
    message(e, e.open_thread(["alice", "bob"]), "work")
    outcome = {}

    async def _run(
        self, request, prompt, tools, bridge, workspace, seeded, final, times
    ):
        slow = next(t for t in tools if t.name == "slow")

        def call():
            outcome["result"] = slow._run("c1")

        await asyncio.get_running_loop().run_in_executor(None, call)

    assert_interrupted(e, interrupted_at_deadline(e, monkeypatch, _run))
    release.set()
    for _ in range(50):
        if "result" in outcome:
            break
        time.sleep(0.1)
    assert outcome["result"]["state"] == "done"
    kinds = [x["kind"] for x in e.store.events(e.souk)]
    assert kinds.index("ToolDone") > kinds.index("RunInterrupted")
