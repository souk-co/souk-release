"""Real worker / database integration, optional in the dependency-free host."""

import importlib.util
import json
import os
import shutil
import subprocess

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("optional runtime checkout is absent", allow_module_level=True)
if (
    not shutil.which("docker")
    or subprocess.run(
        ["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode
):
    pytest.skip("Docker is unavailable", allow_module_level=True)

from engine import Engine
from runtime_evidence import RecordingSession
from runtime_fixtures import capture_server
from runtime_infra import RUNTIME_DIR, infrastructure
from runtime_runner import AgentRuntime
from runtime_session import RuntimeSession, runtime_env
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message
from store import Store, dumps
from test_host import BASE, engine, message, on_message


@pytest.fixture(autouse=True)
def fixture_settings(monkeypatch, tmp_path, request):
    from runtime_patches import install

    install(monkeypatch)
    object_mode = getattr(request.node, "callspec", None)
    object_mode = object_mode.params.get("object_mode") if object_mode else None
    # Real runs with an object store keep it: the workspace needs real S3 and E2B.
    if object_mode is None and os.environ.get("SOUK_RUNTIME_REAL") == "1":
        object_mode = (
            "s3" if os.environ.get("WORKSPACE_OBJECT_STORE_ENDPOINT") else None
        )
    if object_mode == "s3":
        from runtime_s3 import require_s3

        require_s3()
    # The runtime's tested non-secret runtime values (runtime.env in the exported runtime).
    monkeypatch.setenv("RUNTIME_REPOSITORY", str(RUNTIME_DIR))
    monkeypatch.setenv("SOUK_RUNTIME_ENV_FILE", str(runtime_env()))
    for name in (
        "ATTACHMENT_BUCKET",
        "WORKSPACE_BUCKET",
        "WORKSPACE_SCRATCH_DIRECTORY",
        "WORKSPACE_OBJECT_STORE_ENDPOINT",
        "WORKSPACE_OBJECT_STORE_ACCESS_KEY_ID",
        "WORKSPACE_OBJECT_STORE_SECRET_ACCESS_KEY",
        "WORKSPACE_OBJECT_STORE_REGION",
    ):
        if object_mode != "s3":
            monkeypatch.delenv(name, raising=False)
    (tmp_path / "workspace").mkdir(mode=0o700)
    monkeypatch.setenv("WORKSPACE_SCRATCH_DIRECTORY", str(tmp_path / "workspace"))
    for name, value in {
        "ENVIRONMENT": "local",
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEY": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
        "PROVIDER_CREDENTIAL_KEY_ID": "host-test",
        "RUN_WORKER_LANE": "interactive",
        "CONVERSATION_RUN_WORK_SECONDS": "1800",
        "ATTACHMENT_TOKEN_SIGNING_KEY": "host-test-upload-signing-key-0123456789abcdef",
        "WORKER_CURSOR_KEY": "host-test-worker-cursor-key-0123456789abcdef",
        "MESSAGE_MEDIA_SIGNING_KEY": "host-test-media-signing-key-0123456789abcdef",
    }.items():
        monkeypatch.setenv(name, value)
    if object_mode != "s3":
        monkeypatch.setenv("ATTACHMENT_BUCKET", "host-fixture")
    if os.environ.get("SOUK_RUNTIME_REAL") != "1":
        if object_mode != "s3":
            monkeypatch.delenv("E2B_API_KEY", raising=False)
        monkeypatch.setenv("WEB_SEARCH_DEEPSEEK_API_KEY", "fixture")
        monkeypatch.setenv("WEB_SEARCH_FIRECRAWL_API_KEY", "fixture")


def seal_photo(rgb=b"\x80\x80\x80", filename="seal.png"):
    """A small valid PNG (a grey square by default) sent inline as warehouse evidence."""
    import base64
    import struct
    import zlib

    def chunk(kind, data):
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    size = 64
    raw = b"".join(b"\x00" + rgb * size for _ in range(size))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )
    return {
        "filename": filename,
        "mime_type": "image/png",
        "data_base64": base64.b64encode(png).decode(),
    }


@pytest.fixture
def runtime_dependencies(monkeypatch):
    with infrastructure(monkeypatch):
        yield


@pytest.fixture
def scripted_runtime(runtime_dependencies):
    from contextlib import contextmanager

    @contextmanager
    def start(sequence, *, web_fetch=None):
        with capture_server(sequence) as (url, capture):
            session = RecordingSession(local_url=url)
            if web_fetch is not None:
                session.web_fetch = web_fetch
            runtime = AgentRuntime(session)
            try:
                yield runtime, capture
            finally:
                runtime.close()
            assert not runtime.thread.is_alive()
            assert runtime.loop.is_closed()

    return start


def test_provider_probe_admits_the_loopback_port(monkeypatch):
    """teep serves on plain-HTTP loopback; the host's probe admits that port as the worker does."""
    import asyncio

    from serve import provider_from_env

    endpoint = {"kind": "custom", "protocol": "openai_chat_completions"}
    endpoint["base_url"] = "http://127.0.0.1:8337/v1"
    monkeypatch.setenv("SOUK_PROVIDER", json.dumps(endpoint))
    monkeypatch.setenv("PROVIDER_LOOPBACK_PORT", "8337")
    monkeypatch.setenv("PROVIDER_API_KEY", "unused")
    choice = provider_from_env()
    asyncio.run(choice.probe.prepare_endpoint(choice.endpoint))


def test_per_engine_runners(scripted_runtime):
    from concurrent.futures import ThreadPoolExecutor

    store = Store()
    try:
        engines = []
        for name in ("alpha", "beta"):
            e = Engine(store, name, sandbox=Sandbox(local_unconfined=True))
            e.install(
                on_message('run("work")'),
                bundle={"work": f"Private instructions for Souk {name}."},
            )
            e.receive(Joined(Member("alice"), souk=name))
            assert e.open_thread(["alice"]) == "thread-1"
            message(e, "thread-1")
            engines.append(e)
        with scripted_runtime([None, None]) as (runtime, capture):
            with ThreadPoolExecutor(2) as pool:
                assert all(pool.map(lambda e: e.run_next(runtime.runner(e)), engines))
            assert len(runtime.session.identities) == 2
            services = list(runtime.session.identities.values())
            assert services[0].agent_id != services[1].agent_id
            assert services[0].principal.user_id != services[1].principal.user_id
            from runtime_evidence import assert_service_keys

            runtime.submit(assert_service_keys(runtime.session.worker.database))
            assert len({str(c) for _, c, _ in runtime.session.runs}) == 2
            prompts = [
                str(
                    [m["content"] for m in request["messages"] if m["role"] == "system"]
                )
                for request in capture["model_requests"]
            ]
            assert all(not r.get("tools") for r in capture["model_requests"])
            assert len(prompts) == 2
            for name, other in (("alpha", "beta"), ("beta", "alpha")):
                assert (
                    sum(
                        f"Souk {name}" in p and f"Souk {other}" not in p
                        for p in prompts
                    )
                    == 1
                )
    finally:
        store.db.close()


def test_a_run_is_recorded_for_dev(scripted_runtime):
    class Archive:
        saved = []

        def save_run(self, engine, request, prompt, trajectory, failure):
            self.saved.append((request["id"], prompt, trajectory, failure))

    store = Store()
    try:
        e = Engine(store, "alpha", sandbox=Sandbox(local_unconfined=True))
        e.install(
            on_message('run("work")'),
            bundle={"work": "Work."},
        )
        e.receive(Joined(Member("alice"), souk="alpha"))
        message(e, e.open_thread(["alice"]))
        with scripted_runtime([None]) as (runtime, _):
            runtime.archive = Archive()
            assert e.run_next(runtime.runner(e))
        ((_, prompt, trajectory, failure),) = Archive.saved
        assert "Work." in prompt and failure is None
        assert any(row["event_type"].startswith("trace.") for row in trajectory)
    finally:
        store.db.close()


def test_an_existing_souk_runs_on_a_switched_provider(scripted_runtime, monkeypatch):
    store = Store()
    try:
        e = Engine(store, "alpha", sandbox=Sandbox(local_unconfined=True))
        e.install(
            on_message('run("work")'),
            bundle={"work": "Work."},
        )
        e.receive(Joined(Member("alice"), souk="alpha"))
        for model in ("host-scripted", "host-scripted-b"):
            monkeypatch.setenv("PROVIDER_MODEL", model)
            message(e, e.open_thread(["alice"]))
            with scripted_runtime([None]) as (runtime, capture):
                assert e.run_next(runtime.runner(e))
            assert [r["model"] for r in capture["model_requests"]] == [model]
    finally:
        store.db.close()


def test_a_souks_own_model_is_keyed_and_runs_on_the_real_runtime(
    scripted_runtime, monkeypatch
):
    """A second model gets its own runtime agent; the runtime's schema must accept it."""
    souk, model = "0f9c1a52-7e1b-4d0e-9a51-3c2b8e4f6d70", "deepseek:host-scripted-b"
    store = Store()
    try:
        e = Engine(store, souk, sandbox=Sandbox(local_unconfined=True))
        e.install(
            on_message(f'run("work", model={model!r})'),
            bundle={"work": "Work."},
        )
        e.receive(Joined(Member("alice"), souk=souk))
        message(e, e.open_thread(["alice"]))
        with scripted_runtime([None]) as (runtime, capture):
            session = runtime.session
            # The catalog provider's endpoint is the fixture's, so its probe stays local.
            monkeypatch.setattr(
                session, "endpoint", lambda _: session.provider.endpoint
            )
            assert runtime.keyed_models(souk, [model]) == set()
            runtime.set_model_key(souk, model, "souk-own-key")
            assert runtime.keyed_models(souk, [model]) == {model}
            assert e.run_next(runtime.runner(e))
            assert [r["model"] for r in capture["model_requests"]] == [
                "host-scripted-b"
            ]
    finally:
        store.db.close()


def test_runtime_outcomes_read_as_plain_reasons():
    from datetime import UTC, datetime
    from uuid import uuid4

    from managed_agent_runtime.domain.run_completion import (
        ConversationRunCancelled,
        ConversationRunFailed,
        ConversationRunRetryScheduled,
        ConversationRunStale,
    )
    from managed_agent_runtime.services.conversation_run_executor import (
        ConversationRunExecuted,
        ConversationRunNotClaimed,
    )
    from runtime_session import failure_reason

    run = uuid4()
    reasons = [
        failure_reason(ConversationRunExecuted(run, completion))
        for completion in (
            ConversationRunRetryScheduled(2, datetime.now(UTC)),
            ConversationRunFailed(failure_kind="deadline_exceeded"),
            ConversationRunFailed(failure_kind="provider_error"),
            ConversationRunFailed(),
            ConversationRunCancelled(None),
            ConversationRunStale(),
        )
    ] + [failure_reason(ConversationRunNotClaimed(run))]
    assert reasons[1] == "the model call ran past its time limit"
    assert "the host restarted" in reasons[5]
    # Words, never the runtime's repr.
    assert not any("Conversation" in r or "UUID" in r for r in reasons)


def test_runs_tool_reads_the_runtimes_record(scripted_runtime):
    """The runs tool against the runtime's own trajectory: turns and calls, nothing of its own."""
    store = Store()
    try:
        e = Engine(store, "alpha", sandbox=Sandbox(local_unconfined=True))
        e.install(
            on_message('store(e), run("work", tools=["record"])'),
            bundle={"work": "Work."},
        )
        e.receive(Joined(Member("alice"), souk="alpha"))
        t = e.open_thread(["alice"])
        message(e, t, text="Please note the walrus.")
        # confidence is the program's own field: the runtime must pass it through.
        record = dict(finding="note", state="saved", reason="walrus", confidence=80)
        with scripted_runtime([("note", "record", record), None]) as (runtime, capture):
            assert e.run_next(runtime.runner(e))
            (run,) = e.rows("runs")
            listed = e.guarded(t, "runs", {}, call_id="list")["result"]["runs"]
            assert [(r["run"], r["state"]) for r in listed] == [(run, "done")]
            assert listed[0]["calls"] == {"record": {"done": 1}}
            read = e.guarded(t, "runs", {"run": run}, call_id="read")["result"]
        steps = read["steps"]
        assert steps[0] == {"prompt": "work", "text": "Work."}
        assert any("walrus" in s.get("context", "") for s in steps)
        assert any(
            c["tool"] == "record" and c["args"] == record
            for s in steps
            if "turn" in s
            for c in s.get("calls", ())
        )
        assert any(s.get("call") == "note" and "done" in s["result"] for s in steps)
        allowed = {"prompt", "text", "context", "turn", "reasoning", "calls"}
        assert all(s.keys() <= allowed | {"call", "tool", "result"} for s in steps)
        system = [
            str(m["content"])
            for request in capture["model_requests"]
            for m in request["messages"]
            if m["role"] == "system"
        ]
        # Here the system message is the prompt alone; only the prompt step may carry it.
        assert system and all(x not in dumps(steps[1:]) for x in system)
        assert "provider" not in dumps(read)
    finally:
        store.db.close()


def test_a_run_carries_its_network_rules(scripted_runtime):
    from managed_agent_runtime.embedding import SandboxNetwork

    class Profiles(dict):
        seen = []

        def __setitem__(self, key, profile):
            self.seen.append(profile)
            super().__setitem__(key, profile)

    store = Store()
    try:
        e = Engine(store, "alpha", sandbox=Sandbox(local_unconfined=True))
        e.install(
            on_message(
                'run("work", network=dict(allow_out=["example.com"], deny_out=["0.0.0.0/0"]))'
            ),
            bundle={"work": "Work."},
        )
        e.receive(Joined(Member("alice"), souk="alpha"))
        message(e, e.open_thread(["alice"]))
        with scripted_runtime([None]) as (runtime, _):
            runtime.session.profiles = Profiles()
            assert e.run_next(runtime.runner(e))
        assert Profiles.seen[0].network == SandboxNetwork(
            allow_out=("example.com",), deny_out=("0.0.0.0/0",)
        )
    finally:
        store.db.close()


def test_a_run_states_the_host_time(tmp_path, scripted_runtime):
    e = engine(
        tmp_path,
        on_message('run("work")'),
        bundle={"work": "Work."},
    )
    try:
        e.clock = lambda: 1794303000.0
        thread = e.open_thread(["alice"])
        with scripted_runtime([None]) as (runtime, capture):
            message(e, thread)
            assert e.run_next(runtime.runner(e))
        assert "now=2026-11-10T09:30:00Z (1794303000 unix) thread=thread-1\\n" in dumps(
            capture["model_requests"][0]
        )
    finally:
        e.store.db.close()


def test_a_program_run_hears_its_last_text(tmp_path, scripted_runtime):
    # The scripted model ends in text; the program hears it, and nothing is posted for it.
    e = engine(tmp_path, on_message('run("work")'), bundle={"work": "Work."})
    try:
        thread = e.open_thread(["alice"])
        with scripted_runtime([None]) as (runtime, _):
            message(e, thread)
            assert e.run_next(runtime.runner(e))
        (done,) = [x for x in e.store.events(e.souk) if x["kind"] == "RunFinished"]
        assert done["payload"]["text"] == "Inspection and settlement attempt finished."
        assert not any(x["kind"] == "Output" for x in e.inbox("alice"))
    finally:
        e.store.db.close()


def test_fresh_conversation_excludes_prior_private_context(tmp_path, scripted_runtime):
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            """
    if not isinstance(e, Message):
        return []
    return [store(e, resident=True), run("work", see=["resident"] if e.text == "resident-secret-784" else [])]
""",
        ),
        bundle={"work": "Read only the supplied context."},
    )
    try:
        thread = e.open_thread(["alice"])
        with scripted_runtime([None, None]) as (runtime, capture):
            runner = runtime.runner(e)
            message(e, thread, "resident-secret-784")
            assert e.run_next(runner)
            message(e, thread, "public")
            assert e.run_next(runner)
            assert "resident-secret-784" in dumps(capture["model_requests"][0])
            assert "resident-secret-784" not in dumps(capture["model_requests"][1])
            assert runtime.session.runs[0][1] != runtime.session.runs[1][1]
            assert len(runtime.session.identities) == 1
            assert not runtime.session.profiles
    finally:
        e.store.db.close()


@pytest.mark.parametrize("native", ["web_fetch", "task_start", "send_message"])
def test_exact_tools_and_native_refusal(tmp_path, scripted_runtime, native):
    from runtime_evidence import assert_silent_completed, tool_results
    from tools import Tool

    e = engine(
        tmp_path,
        on_message('run("work", tools=["lab.coa"])'),
        bundle={"work": "Use the lab tool."},
    )
    effects = []
    e.tools.register(Tool("lab.coa", {}, lambda a, c: effects.append(a) or {}))
    try:
        message(e, e.open_thread(["alice"]))
        with scripted_runtime([("forged", native, {}), None]) as (runtime, capture):
            assert e.run_next(runtime.runner(e))
            assert all(row["state"] == "done" for row in e.rows("runs").values())
            _, conversation, run = runtime.session.runs[0]
            runtime.submit(
                assert_silent_completed(
                    runtime.session.worker.database, conversation, run
                )
            )
            assert not runtime.session.profiles
            assert len(capture["model_requests"]) == 2
            refusal = (
                f"Not executed: tool `{native}` is not available in this "
                "conversation. Available tools: lab-coa. None of the calls in this "
                "response ran."
            )
            assert [
                m["content"]
                for m in capture["model_requests"][1]["messages"]
                if m.get("tool_call_id") == "forged"
            ] == [refusal]
            for request in capture["model_requests"]:
                assert [t["function"]["name"] for t in request["tools"]] == ["lab-coa"]
            assert not capture["web_requests"]
            assert not effects
            assert not e.rows("tool_journal")
            results = runtime.submit(
                tool_results(
                    runtime.session.worker.database, runtime.session.runs[0][2]
                )
            )
            assert results
            assert all(
                row["payload"]["provider_tool_call_id"] == "forged"
                and row["payload"]["tool_name"] == native
                and row["payload"]["status"] == "failed"
                and row["payload"]["content"]
                == {"type": "tool_message_observation", "result": refusal}
                for row in results
            )
            calls = runtime.submit(
                runtime.session.worker.database.fetch_all(
                    "SELECT payload FROM trajectory_events WHERE run_id=%s "
                    "AND event_type='trace.tool_call'",
                    (run,),
                )
            )
            assert calls
            assert all(
                row["payload"]["phase"] == "not_executed"
                and row["payload"]["status"] == "not_executed"
                for row in calls
            )
    finally:
        e.store.db.close()


@pytest.mark.parametrize("object_mode", ["fixture-objects"])
def test_workspace_persistence_isolation_and_guard(
    tmp_path, scripted_runtime, monkeypatch, object_mode
):
    import base64

    from docker_sandbox import DockerSandboxProvider
    from managed_agent_runtime.ports.command_journal import CommandOutcomeUnknown
    from managed_agent_runtime.services.command_journal import current_native_tool_scope
    from souk_sdk import WORKSPACE_TOOLS

    monkeypatch.setenv("SOUK_RUNTIME_REAL", "0")
    commands = []
    native_commands = []
    provider_class = DockerSandboxProvider
    method = "exec"
    if os.environ.get("SOUK_SANDBOX_PROVIDER") == "gvisor":
        from gvisor_sandbox import GVisorSandboxProvider

        provider_class = GVisorSandboxProvider
        method = "exec_recoverable"
    original_exec = getattr(provider_class, method)

    async def observed_exec(self, handle, request, **options):
        commands.append((handle.handle_id, request.command))
        try:
            scope = current_native_tool_scope()
        except CommandOutcomeUnknown:
            pass
        else:
            # The SDK may encode the shell text inside its output-capture script.
            native_commands.append(scope._call.arguments.get("command"))
        return await original_exec(self, handle, request, **options)

    monkeypatch.setattr(provider_class, method, observed_exec)
    denied_command = "touch /workspace/denied-marker"
    source = on_message('store(e), run("work", tools=WORKSPACE_TOOLS)').replace(
        "return allow()",
        'return deny("workspace execute denied") if c.tool == "runtime.execute" and c.args.get("command") == "touch /workspace/denied-marker" else allow()',
    )
    e = engine(tmp_path, source, bundle={"work": "Inspect this thread's workspace."})
    try:
        thread_a = e.open_thread(["alice"])
        thread_b = e.open_thread(["bob"])
        with scripted_runtime(
            [
                (
                    "write-a",
                    "write_file",
                    {
                        "file_path": "/workspace/notes.txt",
                        "content": "thread-a-private\n",
                    },
                ),
                ("cat-a", "execute", {"command": "cat notes.txt"}),
                ("list-a", "ls", {"path": "/workspace"}),
                (
                    "seeds-a",
                    "execute",
                    {"command": "cat souk/work files/1/evidence.txt"},
                ),
                ("deny-a", "execute", {"command": denied_command}),
                (
                    "check-denial",
                    "execute",
                    {"command": "test ! -e denied-marker && printf guard-intact"},
                ),
                None,
                (
                    "restore-a",
                    "execute",
                    {"command": "cat notes.txt files/1/evidence.txt"},
                ),
                None,
                ("list-b", "ls", {"path": "/workspace"}),
                (
                    "isolate-b",
                    "execute",
                    {
                        "command": "test ! -e notes.txt && test ! -e files && test -f souk/work && printf thread-b-isolated"
                    },
                ),
                None,
            ]
        ) as (runtime, capture):
            runner = runtime.runner(e)
            e.receive(
                Message(
                    Member("alice"),
                    "Inspect the attached evidence.",
                    files=(
                        {
                            "filename": "evidence.txt",
                            "mime_type": "text/plain",
                            "data_base64": base64.b64encode(
                                b"thread-a-evidence"
                            ).decode(),
                        },
                    ),
                    souk=e.souk,
                    thread=thread_a,
                )
            )
            assert e.run_next(runner)
            first_handles = {handle for handle, _ in commands}
            assert len(first_handles) == 1
            message(e, thread_a, "Read the saved notes.")
            assert e.run_next(runner)
            assert len({handle for handle, _ in commands}) == 2
            message(e, thread_b, "Inspect the fresh workspace.", sender="bob")
            assert e.run_next(runner)
            assert len({handle for handle, _ in commands}) == 3
            assert len(capture["model_requests"]) == 12
            results = {
                m["tool_call_id"]: str(m["content"])
                for request in capture["model_requests"]
                for m in request["messages"]
                if m.get("role") == "tool"
            }
            assert "thread-a-private" in results["cat-a"]
            assert all(
                name in results["list-a"] for name in ("notes.txt", "souk", "files")
            )
            assert "Inspect this thread's workspace." in results["seeds-a"]
            assert "thread-a-evidence" in results["seeds-a"]
            assert "workspace execute denied" in results["deny-a"]
            assert "guard-intact" in results["check-denial"]
            assert denied_command not in [command for _, command in commands]
            assert "cat notes.txt" in native_commands
            assert denied_command not in native_commands
            assert "thread-a-private" in results["restore-a"]
            assert "thread-a-evidence" in results["restore-a"]
            assert "notes.txt" not in results["list-b"]
            assert "/workspace/files" not in results["list-b"]
            assert "thread-b-isolated" in results["isolate-b"]
            # Operators read the saved workspace through the runtime's own storage.
            saved = e.workspace(thread_a)
            assert saved["notes.txt"] == len("thread-a-private\n")
            assert not any(path.startswith(".git/") for path in saved)
            assert e.workspace(thread_a, "notes.txt") == b"thread-a-private\n"
            for request in capture["model_requests"]:
                assert {t["function"]["name"] for t in request["tools"]} == {
                    name.removeprefix("runtime.") for name in WORKSPACE_TOOLS
                }
            runs = list(e.rows("runs").values())
            assert len(runs) == 3 and all(row["state"] == "done" for row in runs)
            journal = e.rows("tool_journal")
            denied = [r for k, r in journal.items() if k.endswith(":deny-a")]
            assert denied and all(
                r["state"] == "denied" and not r["args"] for r in denied
            )
            assert not capture["web_requests"]
            assert not runtime.session.profiles
    finally:
        e.store.db.close()


def test_host_turn_retry(scripted_runtime):
    from datetime import UTC, datetime

    from managed_agent_runtime.contracts.agent import HostedDefaultModelConfig
    from managed_agent_runtime.contracts.message_blocks import BlockMessageCreateRequest
    from managed_agent_runtime.embedding import (
        provision_service_principal,
        start_host_turn,
    )

    async def exercise(session):
        kwargs = dict(
            service_key="souk.retry",
            provider=HostedDefaultModelConfig(),
            now=datetime.now(UTC),
        )
        service = await provision_service_principal(session.worker.database, **kwargs)
        assert (
            await provision_service_principal(session.worker.database, **kwargs)
            == service
        )
        from managed_agent_runtime.persistence.agent_settings import (
            AgentSettingsRepository,
        )
        from managed_agent_runtime.ports.clock import SystemClock
        from managed_agent_runtime.services.agent_settings import AgentSettingsService
        from runtime_session import configure_provider

        settings = AgentSettingsService(
            AgentSettingsRepository(session.worker.database), SystemClock()
        )
        await configure_provider(
            session.worker, session.settings, service, session.provider
        )
        configured = await settings.get(service.principal, agent_id=service.agent_id)
        await configure_provider(
            session.worker, session.settings, service, session.provider
        )
        assert (
            await settings.get(service.principal, agent_id=service.agent_id)
            == configured
        )
        # Never the hosted default it was provisioned with: BYOK, our model.
        assert configured.provider_connection_id is not None
        assert configured.model.kind == "byok"
        assert configured.model.model == "host-scripted"
        from dataclasses import replace

        import managed_agent_runtime.embedding as embedding
        from managed_agent_runtime.contracts.provider_connections import (
            OpenAICompatibleProviderEndpoint,
        )

        # A switched model or endpoint moves the Amin to a new connection; switching back reuses the first.
        for provider in (
            replace(session.provider, model="host-scripted-b"),
            replace(
                session.provider,
                endpoint=OpenAICompatibleProviderEndpoint(
                    base_url="https://host-fixture.invalid/b/v1"
                ),
            ),
        ):
            await configure_provider(
                session.worker, session.settings, service, provider
            )
            switched = await settings.get(service.principal, agent_id=service.agent_id)
            assert switched.provider_connection_id != configured.provider_connection_id
            assert switched.model.model == provider.model
        await configure_provider(
            session.worker, session.settings, service, session.provider
        )
        restored = await settings.get(service.principal, agent_id=service.agent_id)
        assert restored.provider_connection_id == configured.provider_connection_id
        assert restored.model == configured.model

        from types import SimpleNamespace
        from uuid import uuid4

        # A connection the runtime did not select for the Amin.
        async def unselected(*args, **kwargs):
            return SimpleNamespace(connection_id=uuid4())

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(embedding, "configure_byok_provider", unselected)
            with pytest.raises(RuntimeError, match="not the configured BYOK"):
                await configure_provider(
                    session.worker,
                    session.settings,
                    service,
                    replace(session.provider, model="host-scripted-c"),
                )
        request = BlockMessageCreateRequest(
            content=[{"id": "context", "type": "text", "payload": {"text": "retry"}}]
        )
        kwargs = dict(
            agent_id=service.agent_id, client_message_id="run-1", request=request
        )
        first = await start_host_turn(
            session.worker.database, service.principal, **kwargs
        )
        assert (
            await start_host_turn(session.worker.database, service.principal, **kwargs)
            == first
        )
        # A rerun of a failed Souk run starts under its attempt identity: a new runtime
        # turn, not the failed one returned again (RuntimeSession.execute).
        rerun = await start_host_turn(
            session.worker.database,
            service.principal,
            **(kwargs | dict(client_message_id="run-1#attempt1")),
        )
        assert rerun.run_id != first.run_id

    with scripted_runtime([]) as (runtime, _):
        runtime.submit(exercise(runtime.session))


def test_settings_use_runtime_env_precedence_and_validation(monkeypatch, tmp_path):
    from managed_agent_runtime.embedding import OpenRuntimeSettings
    from pydantic import ValidationError
    from runtime_session import settings_for

    metadata = tmp_path / "settings.env"
    metadata.write_text("CONVERSATION_RUN_WORK_SECONDS=600\n")
    monkeypatch.setenv("SOUK_RUNTIME_ENV_FILE", str(metadata))
    monkeypatch.setenv("CONVERSATION_RUN_WORK_SECONDS", "120")
    assert settings_for().conversation_run_work_seconds == 120
    monkeypatch.delenv("CONVERSATION_RUN_WORK_SECONDS")
    assert settings_for().conversation_run_work_seconds == 600
    metadata.write_text("")
    assert (
        settings_for().conversation_run_work_seconds
        == OpenRuntimeSettings.model_fields["conversation_run_work_seconds"].default
    )
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.delenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY")
    with pytest.raises(ValidationError, match="provider_credential_encryption_key"):
        settings_for()


def test_native_guard_and_journal(tmp_path, scripted_runtime, monkeypatch):
    # This wire-fixture check stays local even in the real-service test invocation.
    monkeypatch.setenv("SOUK_RUNTIME_REAL", "0")
    from managed_agent_runtime.embedding import WebFetchPage

    fetched_urls = []

    class LocalWebFetch:
        provider = "browser"

        async def fetch(self, arguments, *, context):
            fetched_urls.append(arguments.url)
            return WebFetchPage(content="Purity: 99.8%", final_url=arguments.url)

    source = on_message('run("work", tools=["lab.coa", "runtime.web_fetch"])').replace(
        "return allow()",
        'return deny("test program denies this URL") if (c.args.get("url") == "https://denied.example" or c.args.get("file_path") == "/web/denied") else allow()',
    )
    e = engine(tmp_path, source, bundle={"work": "Fetch the lab report."})
    from tools import Tool

    e.tools.register(Tool("lab.coa", {}, lambda a, c: {}))
    try:
        with scripted_runtime(
            [
                ("guard-denied", "web_fetch", {"url": "https://denied.example"}),
                ("fetch", "web_fetch", {"url": "https://example.com"}),
                ("read-denied", "read_file", {"file_path": "/web/denied"}),
                ("read", "read_file", {"file_path": "/web/report"}),
                None,
            ],
            web_fetch=LocalWebFetch(),
        ) as (runtime, capture):
            runner = runtime.runner(e)
            message(e, e.open_thread(["alice"]))
            assert e.run_next(runner)
            for request in capture["model_requests"]:
                assert sorted(t["function"]["name"] for t in request["tools"]) == [
                    "lab-coa",
                    "read_file",
                    "web_fetch",
                ]
            assert any(
                m.get("tool_call_id") == "read-denied"
                and "denied" in str(m.get("content"))
                for request in capture["model_requests"]
                for m in request["messages"]
            )
            assert fetched_urls == ["https://example.com"]
            run = next(iter(e.rows("runs").values()))
            row = e.rows("tool_journal")[run["id"] + ":fetch"]
            assert row["tool"] == "runtime.web_fetch" and row["state"] == "done"
            assert "99.8%" in str(row["result"])
            read = e.rows("tool_journal")[run["id"] + ":read"]
            assert read["tool"] == "runtime.read_file" and read["state"] == "done"
            assert read["origin"] == "agent"
            guarded = {
                event["payload"]["argument"]["call_id"]
                for event in e.store.all_events(e.souk)
                if event["kind"] == "Evaluation"
                and event["payload"]["function"] == "before_tool"
            }
            assert {
                run["id"] + ":guard-denied",
                run["id"] + ":fetch",
                run["id"] + ":read-denied",
                run["id"] + ":read",
            } <= guarded
            assert not runtime.session.profiles
    finally:
        e.store.db.close()


def test_web_fetch_runs_under_the_souk_and_members_lease(
    tmp_path, runtime_dependencies, monkeypatch
):
    monkeypatch.delenv("WEB_SEARCH_FIRECRAWL_API_KEY", raising=False)
    monkeypatch.delenv("WEB_SEARCH_DEEPSEEK_API_KEY", raising=False)
    from managed_agent_runtime.embedding import WebFetchPage
    from runtime_session import LEASE

    leases = []

    class Browser:
        provider = "browser"

        async def fetch(self, arguments, *, context):
            leases.append(LEASE.get())
            return WebFetchPage(content="page", final_url=arguments.url)

    e = engine(
        tmp_path,
        on_message('run("work", tools=["runtime.web_fetch"])'),
        bundle={"work": "Fetch the page."},
    )
    sequence = [("fetch", "web_fetch", {"url": "https://example.com"}), None]
    with capture_server(sequence) as (url, _):
        session = RecordingSession(local_url=url)
        session.web_fetch = Browser()
        runtime = AgentRuntime(session)
        try:
            message(e, e.open_thread(["alice"]))
            assert e.run_next(runtime.runner(e))
        finally:
            runtime.close()
            e.store.db.close()
    assert leases == ["test/alice"]


def test_web_native_without_web_keys_fails(tmp_path, scripted_runtime, monkeypatch):
    monkeypatch.setenv("WEB_SEARCH_FIRECRAWL_API_KEY", "fixture")
    monkeypatch.delenv("WEB_SEARCH_DEEPSEEK_API_KEY", raising=False)
    source = on_message('run("work", tools=["runtime.web_fetch"])')
    e = engine(tmp_path, source, bundle={"work": "Fetch the page."})
    try:
        with scripted_runtime([None]) as (runtime, capture):
            message(e, e.open_thread(["alice"]))
            with pytest.raises(RuntimeError, match="SOUK_WEB_FETCH"):
                e.run_next(runtime.runner(e))
            assert [r["state"] for r in e.rows("runs").values()] == ["failed"]
            assert not capture["model_requests"]
    finally:
        e.store.db.close()


def test_each_web_native_is_ready_on_its_own_port_without_keys():
    from types import SimpleNamespace

    from runtime_session import RuntimeSession

    keyless = SimpleNamespace(web_tools_configured=False)
    both = SimpleNamespace(settings=keyless, web_search=object(), web_fetch=object())
    assert RuntimeSession.web_ready(both, "web_search")
    assert RuntimeSession.web_ready(both, "web_fetch")
    search_only = SimpleNamespace(settings=keyless, web_search=object(), web_fetch=None)
    assert not RuntimeSession.web_ready(search_only, "web_fetch")


def test_failed_searxng_search_is_a_result_not_a_failed_run(
    tmp_path, scripted_runtime, monkeypatch
):
    monkeypatch.setenv("SOUK_RUNTIME_REAL", "0")
    monkeypatch.setenv("SOUK_SEARXNG_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("WEB_SEARCH_FIRECRAWL_API_KEY", raising=False)
    monkeypatch.delenv("WEB_SEARCH_DEEPSEEK_API_KEY", raising=False)
    source = on_message('run("work", tools=["runtime.web_search"])')
    e = engine(tmp_path, source, bundle={"work": "Search the web."})
    try:
        with scripted_runtime(
            [("search", "web_search", {"query": "box.example leak"}), None]
        ) as (runtime, capture):
            message(e, e.open_thread(["alice"]))
            assert e.run_next(runtime.runner(e))
            assert [r["state"] for r in e.rows("runs").values()] == ["done"]
            (reply,) = [
                m["content"]
                for m in capture["model_requests"][-1]["messages"]
                if m.get("tool_call_id") == "search"
            ]
            result = json.loads(json.loads(reply)["result"]["content"])
            assert result["status"] == "unavailable"
    finally:
        e.store.db.close()


GRAPH_FAILURES = []


def _graph_failure_sink(message):
    record = message.record
    if record["message"] in {
        "runtime_graph_execution_failed",
        "runtime_execution_failed",
    }:
        GRAPH_FAILURES.append(
            {
                k: str(v)
                for k, v in record["extra"].items()
                if "type" in k or "kind" in k
            }
        )


async def runtime_diagnostics(runtime, run_ids):
    """Test-only reads of the runtime's own records for failed host runs."""
    database = runtime.session.worker.database
    out = {}
    for run in run_ids:
        attempts = await database.fetch_all(
            "SELECT attempt, error FROM run_attempts WHERE run_id=%s ORDER BY attempt",
            (run,),
        )
        events = await database.fetch_all(
            "SELECT event_type, payload FROM trajectory_events WHERE run_id=%s "
            "AND event_type IN ('trace.tool_call','trace.tool_result','trace.control')",
            (run,),
        )
        out[str(run)] = {
            "attempts": [dict(a) for a in attempts],
            "tool_events": [
                (e["event_type"], str(e["payload"])[:600]) for e in events[-12:]
            ],
            "graph_failures": list(GRAPH_FAILURES),
        }
    return out


def test_souk_tool_leaves_argument_checks_to_the_engine():
    """A real model may omit an argument the program completes (Bonus's pool); the
    runner must not pre-validate it, and an engine rejection reaches the model as a
    result instead of failing the runtime run."""
    from runtime_runner import souk_tool

    seen = []

    def execute(tool_call_id, name, args):
        seen.append((name, args))
        if "pool" not in args:
            raise ValueError("missing tool arguments")
        return {"state": "done"}

    tool = souk_tool(
        "credits.pay",
        {"type": "object", "required": ["pool", "payouts"]},
        execute,
    )
    from langchain_core.tools import ToolException

    assert tool.handle_tool_error is True
    with pytest.raises(ToolException, match="missing tool arguments"):
        tool._run("c1", payouts={"m": 0})
    assert tool._run("c2", pool=100, payouts={"m": 0}) == {"state": "done"}
    assert seen == [
        ("credits.pay", {"payouts": {"m": 0}}),
        ("credits.pay", {"pool": 100, "payouts": {"m": 0}}),
    ]


def test_model_sees_the_registered_argument_schema():
    from runtime_runner import souk_tool
    from souk_credits import register
    from tools import Registry

    registry = Registry()
    register(registry)
    schema = registry["credits.pay"].schema
    tool = souk_tool("credits.pay", schema, lambda *args: None)
    # The schema's own description becomes the tool's; the model sees the arguments unchanged.
    arguments = {k: v for k, v in schema.items() if k != "description"}
    assert tool.tool_call_schema == arguments
    assert tool.description == schema["description"]


def test_help_answer_given_as_text_is_posted(tmp_path, scripted_runtime):
    # 12 of 381 help runs on 2026-11-05 answered in plain text instead of calling post;
    # a host turn keeps no reply, so the member heard nothing.
    e = engine(tmp_path, BASE)
    try:
        message(e, None, "how do I invite someone?", kind="help")
        with scripted_runtime([None]) as (runtime, capture):
            assert e.run_next(runtime.runner(e))
        (thread,) = [t for t, row in e.rows("threads").items() if row.get("help")]
        outputs = [x for x in e.store.events(e.souk) if x["kind"] == "Output"]
        assert [(x["thread"], x["payload"]["text"]) for x in outputs] == [
            (thread, "Inspection and settlement attempt finished.")
        ]
        assert not [x for x in e.store.events(e.souk) if x["kind"] == "RunInterrupted"]
        assert e.replay() == e.store.view(e.souk)
    finally:
        e.store.db.close()


@pytest.mark.parametrize("object_mode", ["fixture-objects", "s3"])
def test_message_files_reach_the_model_in_order(tmp_path, monkeypatch, object_mode):
    """Attachments upload concurrently but keep the message's file order."""
    from runtime_s3 import clean_objects

    e = engine(
        tmp_path,
        on_message('store(e), run("work")'),
        bundle={"work": "Look at the photos."},
    )
    files = [
        seal_photo(rgb, f"photo-{i}.png")
        for i, rgb in enumerate((b"\xff\x00\x00", b"\x00\xff\x00", b"\x00\x00\xff"))
    ]
    try:
        thread = e.open_thread(["alice"])
        with (
            clean_objects(monkeypatch, enabled=object_mode == "s3"),
            infrastructure(monkeypatch, object_mode=object_mode),
            capture_server([None]) as (url, capture),
        ):
            runtime = AgentRuntime(RuntimeSession(local_url=url))
            e.receive(
                Message(
                    Member("alice"),
                    "three photos",
                    files=tuple(files),
                    souk=e.souk,
                    thread=thread,
                )
            )
            try:
                assert e.run_next(runtime.runner(e))
            finally:
                runtime.close()
            request = dumps(capture["model_requests"][0])
            positions = [request.find(f["data_base64"]) for f in files]
            assert all(p >= 0 for p in positions), positions
            assert positions == sorted(positions), positions
    finally:
        e.store.db.close()


def test_more_attachments_than_one_message_takes(tmp_path, monkeypatch):
    e = engine(
        tmp_path,
        on_message('store(e), run("work")'),
        bundle={"work": "Look at the photos."},
    )
    files = [seal_photo(bytes([i * 20, 0, 0]), f"photo-{i}.png") for i in range(11)]
    try:
        thread = e.open_thread(["alice"])
        with (
            infrastructure(monkeypatch),
            capture_server([None]) as (url, capture),
        ):
            runtime = AgentRuntime(RuntimeSession(local_url=url))
            e.receive(
                Message(
                    Member("alice"),
                    "eleven photos",
                    files=tuple(files),
                    souk=e.souk,
                    thread=thread,
                )
            )
            try:
                assert e.run_next(runtime.runner(e))
            finally:
                runtime.close()
            request = dumps(capture["model_requests"][0])
            assert sum(f["data_base64"] in request for f in files) == 9
            assert "2 more attachments" in request
    finally:
        e.store.db.close()


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_archived_web_fetch_keeps_its_state_update(mode):
    """A web_fetch over the runtime's inline limit returns a Command carrying the archive
    files; the receipt must keep that state update and keep the files out of the journal."""
    import asyncio

    from langchain.agents.middleware import ToolCallRequest
    from langchain_core.messages import ToolMessage
    from langchain_core.tools import tool
    from langgraph.types import Command
    from runtime_natives import NativeBridge
    from tools import invoke

    @tool
    def web_fetch(url: str) -> str:
        """Fetch a page."""

    call = {"id": "c1", "name": "web_fetch", "args": {"url": "https://x.example"}}
    archived = ToolMessage(
        content='{"archive": {}}', name="web_fetch", tool_call_id="c1"
    )
    files = {"/large_tool_results/x.json": {"content": ["{}"]}}
    journal = []

    def executor(call_id, name, args):
        result = {"state": "done", "result": invoke(args, None)}
        journal.append(json.dumps(result))
        return result

    def handler(request):
        return Command(update={"files": files, "messages": [archived]})

    async def ahandler(request):
        return handler(request)

    request = ToolCallRequest(tool_call=call, tool=web_fetch, state={}, runtime=None)
    bridge = NativeBridge(executor, ["web_fetch"])
    if mode == "sync":
        out = bridge.wrap_tool_call(request, handler)
    else:
        out = asyncio.run(bridge.awrap_tool_call(request, ahandler))
    assert out.update["files"] == files
    [message] = out.update["messages"]
    assert message.tool_call_id == "c1" and message.name == "web_fetch"
    assert json.loads(message.content)["result"]["content"] == archived.content
    assert "large_tool_results" not in journal[0] + message.content


def test_attachment_retry_reuses_sealed_bytes(scripted_runtime):
    import base64
    from datetime import UTC, datetime

    from managed_agent_runtime.contracts.agent import HostedDefaultModelConfig
    from managed_agent_runtime.domain.errors import IdempotencyConflict
    from managed_agent_runtime.embedding import provision_service_principal

    async def exercise(session):
        service = await provision_service_principal(
            session.worker.database,
            service_key="souk.attachment-retry",
            provider=HostedDefaultModelConfig(),
            now=datetime.now(UTC),
        )
        file = seal_photo()
        first = await session.attachment(
            service.principal, service, file, 1, "retry-upload"
        )
        assert (
            await session.attachment(
                service.principal, service, file, 1, "retry-upload"
            )
            == first
        )
        # Same metadata and length but different bytes must not reuse completion.
        data = bytearray(base64.b64decode(file["data_base64"]))
        data[-1] ^= 1
        changed = file | {"data_base64": base64.b64encode(data).decode()}
        with pytest.raises(IdempotencyConflict, match="request body differs"):
            await session.attachment(
                service.principal, service, changed, 1, "retry-upload"
            )

    with scripted_runtime([]) as (runtime, _):
        runtime.submit(exercise(runtime.session))


def test_every_souk_native_is_one_the_pinned_runtime_offers():
    # A runtime rename (read_message_file became read_attachment) otherwise passes every
    # scripted test here and fails only in a real run that names the tool.
    from tools import NATIVES, runtime_natives

    api = json.loads((RUNTIME_DIR / "EMBEDDING_API.json").read_text())
    offered = {
        tool
        for name in ("HOST_ELIGIBLE_NATIVE_TOOLS", "HOST_WORKSPACE_TOOLS")
        for tool in api[name]["value"]
    }
    asked = runtime_natives(NATIVES).keys()
    assert asked <= offered, sorted(asked - offered)
