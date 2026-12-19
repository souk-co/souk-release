"""Synchronous agent runner over one owned async worker thread."""

import asyncio
import io
import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from threading import Thread
from typing import TYPE_CHECKING, Annotated, Any
from uuid import UUID

import tool_keys
from cli_harness import auth_for_secret, run_cli_harness, run_cli_in_gvisor
from egress_proxy import (
    COLAB_CONTROL_HOSTS,
    COLAB_KEY_NAME,
    colab_auth_for_secret,
    colab_network_requested,
)
from engine import RunDeadline, help_prompt
from pydantic import BaseModel, ConfigDict
from runtime_natives import ModelTimes, NativeBridge
from runtime_session import (
    context_text,
    system_prompt,
    workspace_file_sources,
    workspace_files,
)
from tools import WORKSPACE

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Coroutine, Mapping

    from debug_archive import DebugArchive
    from engine import Engine
    from runtime_session import RuntimeSession
    from shapes import JSON, CallResult, RunRequest, RunRow

    class BaseTool:
        name: str

        def __init__(
            self,
            *,
            name: str,
            description: str,
            args_schema: type[BaseModel],
            handle_tool_error: bool,
        ) -> None: ...

    class InjectedToolCallId: ...

    class ToolException(Exception): ...

    logger: Any
    HostRunProfile: Any
    HostWorkspace: Any
    SandboxNetwork: Any
    read_run_trajectory: Any
else:
    from langchain_core.tools import BaseTool, InjectedToolCallId, ToolException
    from loguru import logger
    from managed_agent_runtime.embedding import (
        HostRunProfile,
        HostWorkspace,
        SandboxNetwork,
        read_run_trajectory,
    )


class CallArgs(BaseModel):
    model_config = ConfigDict(extra="allow")
    tool_call_id: Annotated[str, InjectedToolCallId]


def model_name(name: str) -> str:
    # OpenAI allows [a-zA-Z0-9_-]{1,64}; the runtime's events require
    # ^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$. Dots become dashes.
    mapped = name.replace(".", "-")
    if len(mapped) > 64 or not re.fullmatch(
        r"[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*", mapped
    ):
        raise ValueError(f"Souk tool name {name!r} has no model-safe form")
    return mapped


def souk_tool(
    name: str,
    schema: Any,
    execute: "Callable[..., Any]",
    description: str = "",
) -> BaseTool:
    schema = json.loads(json.dumps(schema))
    stated = schema.pop("description", None)
    description = description or stated or f"Souk tool {name}"

    class SoukTool(BaseTool):
        @property
        def tool_call_schema(self) -> Any:
            return schema

        def _run(self, tool_call_id: str, **args: object) -> Any:
            # A rejected call returns to the model as a correctable result instead of failing the runtime run.
            try:
                return execute(tool_call_id, name, args)
            except (ValueError, TypeError, PermissionError) as error:
                raise ToolException(str(error)) from error

    return SoukTool(
        name=model_name(name),
        description=description,
        args_schema=CallArgs,
        handle_tool_error=True,
    )


class AgentRuntime:
    def __init__(
        self, session: "RuntimeSession", archive: "DebugArchive | None" = None
    ) -> None:
        self.archive = archive
        self.session = session
        self.concurrency = session.settings.run_worker_concurrency
        self.loop = asyncio.new_event_loop()
        # Kit tools run in the loop's default executor (langchain's sync tools), as does the
        # runtime's file I/O; at cpu_count + 4 threads it would cap concurrent runs below the workers.
        self.loop.set_default_executor(
            ThreadPoolExecutor(max_workers=64, thread_name_prefix="souk-runtime")
        )
        self.thread = Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        started = False
        try:
            self.submit(session.start())
            started = True
        finally:
            if not started:
                self._stop_loop()

    def _stop_loop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join()
        self.loop.close()

    def submit(self, coroutine: "Coroutine[Any, Any, Any]") -> Any:
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result()

    def close(self) -> None:
        try:
            self.submit(self.session.close())
        finally:
            self._stop_loop()

    def runner(self, engine: "Engine") -> "AgentRunner":
        return AgentRunner(engine, self)

    @property
    def provider_call(self) -> dict[str, object] | None:
        return self.session.provider_call

    # A Souk's own models: the host stores and checks its keys here, never in its store.
    def keyed_models(self, souk: str, models: "Collection[str]") -> "set[str]":
        return self.submit(self.session.keyed_models(souk, models))

    def set_model_key(self, souk: str, model: str, key: str) -> None:
        self.submit(self.session.configure_model(souk, model, key))

    def erase_souk(self, souk: str) -> None:
        self.submit(self.session.erase_souk(souk))

    def browser(self, lease: str, *steps: tuple[str, dict[str, object]]) -> list[Any]:
        if self.session.web_fetch is None:
            raise ValueError("this host has no browser (SOUK_WEB_FETCH)")
        return self.submit(self.session.web_fetch.gate(lease, *steps))


def workspace_key(engine: "Engine", thread: str) -> str:
    # Thread ids restart after a store wipe; the creation time keeps an old workspace closed.
    return f"{thread}:{engine.rows('threads')[thread]['created_at']}"


class AgentRunner:
    def __init__(self, engine: "Engine", runtime: AgentRuntime) -> None:
        self.engine, self.runtime = engine, runtime
        # The runs tool reads it from a tool call, which runs off the runtime's loop.
        engine.run_trace = lambda run_id: runtime.submit(self.trajectory(run_id))
        engine.browser = runtime.browser

        def _workspace(thread: str, path: str | None = None) -> dict[str, int] | bytes:
            return runtime.submit(self.workspace(thread, path))

        engine.workspace = _workspace

    async def workspace(
        self, thread: str, path: str | None = None
    ) -> dict[str, int] | bytes:
        """A thread's workspace as its last saved snapshot holds it, read through the runtime's
        own storage: {path: bytes} sizes, or one file's bytes. Git's own files are left out."""
        if TYPE_CHECKING:
            WorkspaceHead: Any = ...
            WorkspaceSnapshotRef: Any = ...
            decode_workspace_archive: Any = ...
            extract_workspace_file: Any = ...
        else:
            from managed_agent_runtime.domain.workspace_state import (
                WorkspaceHead,
                WorkspaceSnapshotRef,
            )
            from managed_agent_runtime.services.workspace import (
                decode_workspace_archive,
                extract_workspace_file,
            )

        worker = self.runtime.session.worker
        # A thread's runs may have used more than one runtime agent: one per model.
        agents = {
            UUID(ref["agent_id"])
            for r in self.engine.rows("runs").values()
            if r["thread"] == thread and (ref := r.get("runtime_ref"))
        }
        row = None
        if worker.workspace_storage is not None and agents:
            row = await worker.database.fetch_one(
                "SELECT h.user_id, h.agent_id, s.* FROM workspace_heads h JOIN"
                " workspace_snapshots s ON s.id=h.head_snapshot_id AND s.revision=h.revision"
                " WHERE s.state='ready' AND h.agent_id=ANY(%s) AND h.host_workspace_key=%s"
                " ORDER BY s.ready_at DESC LIMIT 1",
                (list(agents), workspace_key(self.engine, thread)),
            )
        if row is None:
            if path is None:
                return {}
            raise ValueError("this thread has no saved workspace")
        snapshot = WorkspaceSnapshotRef(
            **{k: row[k] for k in ("git_commit", "object_key", "manifest_sha256")},
            snapshot_id=row["id"],
            workspace_head_id=row["workspace_head_id"],
            revision=row["revision"],
            size_bytes=row["size_bytes"],
        )
        head = WorkspaceHead(
            row["workspace_head_id"],
            row["user_id"],
            row["agent_id"],
            row["revision"],
            snapshot,
        )
        scratch = self.runtime.session.settings.workspace_scratch_directory
        async with worker.workspace_storage.read_head(head) as archive:
            if path is None:
                members = await asyncio.to_thread(
                    decode_workspace_archive, archive, scratch_directory=scratch
                )
                return {
                    m.path: m.size_bytes
                    for m in members
                    if not m.path.startswith(".git/")
                }
            if path.startswith(".git/"):
                raise ValueError("no such file in this thread's workspace")
            output = io.BytesIO()
            try:
                await asyncio.to_thread(
                    extract_workspace_file,
                    archive,
                    path,
                    output,
                    scratch_directory=scratch,
                )
            except (FileNotFoundError, IsADirectoryError):
                raise ValueError("no such file in this thread's workspace") from None
            return output.getvalue()

    def _cli_mcp_tools(
        self, revision: str, tool_names: list[str]
    ) -> list[dict[str, Any]]:
        mcp_tools: list[dict[str, Any]] = []
        for name in tool_names:
            if name.startswith("runtime."):
                continue
            defn = self.engine.definition(revision, name)
            schema = json.loads(json.dumps(defn.schema))
            stated = schema.pop("description", None)
            mcp_tools.append(
                {
                    "name": model_name(name),
                    "souk_name": name,
                    "description": defn.description or stated or f"Souk tool {name}",
                    "inputSchema": schema,
                }
            )
        return mcp_tools

    def _run_cli(
        self,
        harness: str,
        run_request: "RunRequest",
        revision: str,
        prompt: str,
        tool_executor: "Callable[[object, str, JSON], CallResult]",
    ) -> str:
        mcp_tools = self._cli_mcp_tools(revision, run_request["tools"])
        provider = self.runtime.session.sandbox_provider
        seeded_sources = workspace_file_sources(self.engine, run_request)
        seeded_meta = {
            p: (b"" if isinstance(v, tuple) else v) for p, v in seeded_sources.items()
        }
        full_prompt = system_prompt(prompt, run_request, seeded_meta)
        ctx = context_text(run_request, self.engine.clock())
        budget = float(self.runtime.session.settings.conversation_run_work_seconds)
        secret = tool_keys.read(self.engine.store, self.engine.souk, harness)
        use_host_api_proxy = bool(
            provider is not None
            and harness == "claude-code"
            and isinstance(secret, str)
            and secret
        )
        extra_env, home_files = (
            ({}, {})
            if use_host_api_proxy
            else (
                auth_for_secret(harness, secret)
                if isinstance(secret, str)
                else ({}, {})
            )
        )
        if colab_network_requested(run_request.get("network")):
            colab_secret = tool_keys.read(
                self.engine.store, self.engine.souk, COLAB_KEY_NAME
            )
            if isinstance(colab_secret, str):
                c_env, c_files = colab_auth_for_secret(
                    colab_secret, refresh_host_side=(provider is not None)
                )
                extra_env = {**extra_env, **c_env}
                home_files = {**home_files, **c_files}
        if provider is not None:
            future = asyncio.run_coroutine_threadsafe(
                run_cli_in_gvisor(
                    provider,
                    harness=harness,
                    run_id=run_request["id"],
                    prompt=full_prompt,
                    context_text=ctx,
                    tools=mcp_tools,
                    execute=tool_executor,
                    network=run_request.get("network"),
                    workspace_files=seeded_sources,
                    blob_store=self.engine.store.blobs,
                    extra_env=extra_env,
                    api_secret=secret
                    if use_host_api_proxy and isinstance(secret, str)
                    else None,
                    home_files=home_files,
                    timeout_seconds=budget,
                    model=run_request.get("model"),
                    effort=run_request.get("effort"),
                ),
                self.runtime.loop,
            )
            try:
                return future.result(timeout=budget + 30.0)
            except TimeoutError:
                future.cancel()
                raise RunDeadline(f"run exceeded its {budget} s deadline") from None
        seeded = workspace_files(self.engine, run_request)
        return run_cli_harness(
            harness,
            prompt=full_prompt,
            context_text=ctx,
            tools=mcp_tools,
            execute=tool_executor,
            workspace_files=seeded,
            timeout_seconds=budget,
            extra_env=extra_env,
            home_files=home_files,
            sandboxed=False,
            model=run_request.get("model"),
            effort=run_request.get("effort"),
        )

    def run(
        self,
        run_request: "RunRequest",
        tool_executor: "Callable[[object, str, JSON], CallResult]",
    ) -> str | None:
        thread = run_request["thread"]
        helped = self.engine.helped(thread)
        revision, _ = self.engine.program(thread)
        bundle = self.engine.bundle(revision)
        prompt = help_prompt(bundle) if helped else bundle[run_request["prompt"]]
        if harness := run_request.get("harness"):
            return self._run_cli(harness, run_request, revision, prompt, tool_executor)
        natives = {
            n.removeprefix("runtime.")
            for n in run_request["tools"]
            if n.startswith("runtime.")
        }
        web = {
            n
            for n in natives & {"web_fetch", "web_search"}
            if not self.runtime.session.web_ready(n)
        }
        if web:
            missing = min(web)
            setting = (
                "SOUK_WEB_FETCH (attested browser CVM)"
                if missing == "web_fetch"
                else "SOUK_SEARXNG_URL (loopback SearXNG)"
            )
            raise RuntimeError(
                f"runtime.{missing} needs {setting}; this host's runtime has no vendor for it"
            )
        workspace = workspace_key(self.engine, thread) if natives & WORKSPACE else None
        if "web_fetch" in natives:
            natives.add("read_file")
        bridge = NativeBridge(tool_executor, natives)
        tools = tuple(
            souk_tool(n, d.schema, tool_executor, d.description)
            for n in run_request["tools"]
            if not n.startswith("runtime.")
            for d in [self.engine.definition(revision, n)]
        )
        seeded = workspace_files(self.engine, run_request) if workspace else {}
        prompt = system_prompt(prompt, run_request, seeded)
        times = ModelTimes(self.engine.clock)
        future = asyncio.run_coroutine_threadsafe(
            self._run(
                run_request, prompt, tools, bridge, workspace, seeded, helped, times
            ),
            self.runtime.loop,
        )
        # The runtime checks this budget only between steps; a stalled tool or I/O
        # wait escapes it and would hold this worker. Stop waiting at the same budget.
        budget = self.runtime.session.settings.conversation_run_work_seconds
        try:
            return future.result(timeout=budget)
        except TimeoutError:
            if future.done():  # finished in that instant: keep its real outcome
                return future.result()
            future.cancel()
            raise RunDeadline(f"run exceeded its {budget} s deadline") from None
        finally:
            try:
                self.engine.set_run_model_calls(run_request["id"], list(times.calls))
            except (sqlite3.Error, ValueError, OSError):
                # Timings are for operators' outlines; losing them must not change the run.
                logger.bind(souk=self.engine.souk).exception("souk_run_model_calls")
            # Here, not in the coroutine: a stalled run may never unwind. Its worker, and so its
            # sandbox slot, waits until the sandbox is gone.
            provider = self.runtime.session.sandbox_provider
            ref = self.engine.rows("runs")[run_request["id"]].get("runtime_ref")
            if provider and ref:
                self.runtime.submit(provider.release(ref["run_id"]))

    async def archive(
        self,
        request: "RunRow",
        prompt: str,
        runtime_run: "Mapping[str, Any]",
        failure: str | None,
    ) -> None:
        """The runtime's own record of the run: every model request and response, in full."""
        if not self.runtime.archive or not runtime_run:
            return
        try:
            trajectory = await self.trajectory(runtime_run["run_id"])
            self.runtime.archive.save_run(
                self.engine, request, prompt, trajectory, failure
            )
        except Exception:
            logger.bind(souk=self.engine.souk, run=request["id"]).exception(
                "souk_debug_archive_failed"
            )

    async def trajectory(self, run_id: str) -> list[object]:
        """Every event of the runtime's record of one run, in order."""
        database = self.runtime.session.worker.database
        events: list[object] = []
        after: tuple[int | None, int | None] = (0, 0)
        while after[0] is not None:
            page = await read_run_trajectory(
                database, UUID(run_id), after_attempt=after[0], after_seq=after[1]
            )
            events += [asdict(event) for event in page.items]
            after = page.next_after_attempt, page.next_after_seq
        return events

    def record_ref(self, run: str, ref: Any) -> None:
        # Runtime logs name only their own run ID; this line maps it to the Souk run.
        logger.bind(souk=self.engine.souk, run=run, **ref).info("souk_runtime_run")
        self.engine.set_run_ref(run, ref)

    async def _run(
        self,
        request: "RunRequest",
        prompt: str,
        tools: tuple[BaseTool, ...],
        bridge: NativeBridge,
        workspace: str | None,
        seeded: dict[str, bytes],
        helped: str | None,
        times: ModelTimes,
    ) -> str | None:
        failure: str | None = None
        runtime_run: dict[str, str] = {}
        network = request.get("network")
        profile = HostRunProfile(
            workspace=HostWorkspace(key=workspace, files=seeded) if workspace else None,
            system_prompt=prompt,
            native_tools=bridge.names,
            readonly_tools=tools,
            middleware=(bridge, times),
            owes_reply=False,
            # The run supplies its own context instead of the runtime's product context.
            current_context=False,
            network=SandboxNetwork(
                allow_out=tuple(
                    h
                    for h in network.get("allow_out", ())
                    if h.strip().lower() not in COLAB_CONTROL_HOSTS
                ),
                deny_out=tuple(network["deny_out"]),
            )
            if network
            else None,
        )
        logger.bind(
            souk=self.engine.souk,
            run=request["id"],
            native_tools=sorted(bridge.names),
            readonly_tools=sorted(t.name for t in tools),
            owes_reply=False,
        ).info("souk_host_run_profile")
        try:
            text = await self.runtime.session.execute(
                self.engine.souk,
                request,
                profile,
                now=self.engine.clock(),
                on_routing=lambda evidence: self.engine.set_run_routing(
                    request["id"], evidence
                ),
                on_ref=lambda ref: (
                    runtime_run.update(ref),
                    self.record_ref(request["id"], ref),
                ),
            )
            # A model may answer in text instead of calling post. In a help thread the host
            # posts it; a program hears it in RunFinished.text and decides.
            return (text or "").strip() or None
        except Exception as error:
            failure = repr(error)
            # The runtime's error says only that a sandbox's state is unconfirmed; this line says why.
            if type(error).__name__ == "SandboxLifecycleOutcomeUnknown":
                logger.bind(
                    souk=self.engine.souk,
                    run=request["id"],
                    cause=repr(error.__cause__)[:500],
                ).warning("souk_sandbox_cleanup_unconfirmed")
            raise
        finally:
            await self.archive(request, prompt, runtime_run, failure)
