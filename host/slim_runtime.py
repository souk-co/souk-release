"""Out-of-TCB agent runtime: executes deterministic Souks and gVisor CLI harnesses with zero
managed-agent-runtime, LangChain, Postgres, or Redis inside the host process."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections.abc import Callable, Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Thread
from typing import TYPE_CHECKING, Any, cast

import tool_keys
from cli_harness import auth_for_secret, run_cli_harness, run_cli_in_gvisor
from egress_proxy import (
    COLAB_KEY_NAME,
    colab_auth_for_secret,
    colab_network_requested,
)
from engine import RunDeadline, help_prompt
from openai_proxy import PROVIDER_BASE_URLS, OpenAIUpstreamSpec
from runs import KeyRefused, ModelRefused
from runtime_session import (
    context_text,
    system_prompt,
    workspace_file_sources,
    workspace_files,
)
from slim_web import native_mcp_tools, slim_web_ports_from_env, wrap_slim_executor

if TYPE_CHECKING:
    from debug_archive import DebugArchive
    from engine import Engine
    from shapes import JSON, CallResult, RunRequest, RunRow
    from store import Store

_MODEL_KEY_PREFIX = "__model__:"


@dataclass(frozen=True)
class _ResolvedExecution:
    harness: str
    model: str | None
    extra_env: dict[str, str]
    home_files: dict[str, bytes]
    api_secret: str | None
    openai_upstream: OpenAIUpstreamSpec | None


def slim_model_name(name: str) -> str:
    mapped = name.replace(".", "-")
    if len(mapped) > 64 or not re.fullmatch(
        r"[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*", mapped
    ):
        raise ValueError(f"Souk tool name {name!r} has no model-safe form")
    return mapped


def default_openai_upstream_from_env() -> OpenAIUpstreamSpec | None:
    """Resolve the host's default OpenAI-compatible / teep model endpoint from environment."""
    secret = os.environ.get("PROVIDER_API_KEY", "").strip()
    if not secret:
        return None
    raw_ep = os.environ.get("SOUK_PROVIDER", "").strip()
    upstream = ""
    if raw_ep:
        parsed = json.loads(raw_ep)
        if isinstance(parsed, dict):
            ep = cast("dict[str, object]", parsed)
            base_url = ep.get("base_url")
            if isinstance(base_url, str) and base_url.strip():
                upstream = base_url.strip()
            else:
                pkey = str(ep.get("provider_key") or "deepseek")
                upstream = PROVIDER_BASE_URLS.get(pkey, "")
    if not upstream:
        pkey = os.environ.get("PROVIDER_KEY", "deepseek").strip() or "deepseek"
        upstream = PROVIDER_BASE_URLS.get(pkey, "")
    if not upstream:
        raise ValueError("unsupported default provider in SOUK_PROVIDER / PROVIDER_KEY")
    model = os.environ.get("PROVIDER_MODEL", "deepseek-flash").strip()
    return OpenAIUpstreamSpec(
        upstream=upstream, secret=secret, forced_model=model or "deepseek-flash"
    )


def build_slim_sandbox_provider() -> Any:
    selection = os.environ.get("SOUK_SANDBOX_PROVIDER", "local").strip().lower()
    if selection in {"", "local", "none"}:
        return None
    if selection != "gvisor":
        raise ValueError("SOUK_SANDBOX_PROVIDER in slim mode must be local or gvisor")
    from gvisor_sandbox import GVisorSandboxProvider

    timeout = int(os.environ.get("SANDBOX_COMMAND_TIMEOUT_SECONDS", "900"))
    return GVisorSandboxProvider(
        io_timeout_seconds=timeout,
        runtime=os.environ.get("SOUK_SANDBOX_RUNTIME", "runsc"),
    )


class SlimAgentRuntime:
    """Host-side runtime port that delegates all model execution to out-of-TCB harnesses."""

    def __init__(
        self,
        store: Store,
        *,
        sandbox_provider: Any = None,
        concurrency: int = 2,
        work_seconds: float = 1800.0,
        default_harness: str | None = None,
        default_upstream: OpenAIUpstreamSpec | None = None,
        archive: DebugArchive | None = None,
    ) -> None:
        self.store = store
        self.sandbox_provider = sandbox_provider
        self.concurrency = concurrency
        self.work_seconds = work_seconds
        self.default_harness = default_harness
        self.archive = archive
        self.default_upstream = (
            default_upstream
            if default_upstream is not None
            else default_openai_upstream_from_env()
        )
        self.web_fetch, self.web_search = slim_web_ports_from_env()
        self.provider_call: dict[str, object] | None = None
        self.loop = asyncio.new_event_loop()
        self.loop.set_default_executor(
            ThreadPoolExecutor(max_workers=32, thread_name_prefix="souk-slim-runtime")
        )
        self.thread = Thread(
            target=self.loop.run_forever, name="souk-slim-loop", daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join()
        self.loop.close()

    def runner(self, engine: Engine) -> SlimAgentRunner:
        return SlimAgentRunner(engine, self)

    def keyed_models(self, souk: str, models: Collection[str]) -> set[str]:
        return {
            m for m in models if tool_keys.held(self.store, souk, _MODEL_KEY_PREFIX + m)
        }

    def set_model_key(self, souk: str, model: str, key: str) -> None:
        tool_keys.put(self.store, souk, _MODEL_KEY_PREFIX + model, key)

    def erase_souk(self, souk: str) -> None:
        with self.store.transaction():
            for grant in (False, True):
                table = tool_keys.table(grant)
                self.store.scoped(souk).execute(
                    f"DELETE FROM {table} WHERE souk=? AND name LIKE ?",
                    (_MODEL_KEY_PREFIX + "%",),
                )

    def browser(self, lease: str, *steps: tuple[str, dict[str, object]]) -> list[Any]:
        if self.web_fetch is None:
            raise ValueError("this host has no browser (SOUK_WEB_FETCH)")
        return asyncio.run_coroutine_threadsafe(
            self.web_fetch.gate(lease, *steps), self.loop
        ).result(timeout=120.0)


def _empty_workspace(_thread: str, path: str | None = None) -> dict[str, int] | bytes:
    if path is None:
        return {}
    raise ValueError("this thread has no saved workspace")


class SlimAgentRunner:
    """Per-Souk runner executing prompt turns strictly through isolated CLI/gVisor harnesses."""

    def __init__(self, engine: Engine, runtime: SlimAgentRuntime) -> None:
        self.engine = engine
        self.runtime = runtime
        engine.run_trace = lambda _run_id: []
        engine.browser = runtime.browser
        engine.workspace = _empty_workspace

    def _mcp_tools(self, revision: str, tool_names: list[str]) -> list[dict[str, Any]]:
        mcp_tools = native_mcp_tools(
            tool_names,
            web_fetch=self.runtime.web_fetch,
            web_search=self.runtime.web_search,
        )
        for name in tool_names:
            if name.startswith("runtime."):
                continue
            defn = self.engine.definition(revision, name)
            schema = json.loads(json.dumps(defn.schema))
            stated = schema.pop("description", None)
            mcp_tools.append(
                {
                    "name": slim_model_name(name),
                    "souk_name": name,
                    "description": defn.description or stated or f"Souk tool {name}",
                    "inputSchema": schema,
                }
            )
        return mcp_tools

    def _resolve_byok_model(
        self, harness: str, model_spec: str, has_gvisor: bool
    ) -> tuple[str, dict[str, str], str | None, OpenAIUpstreamSpec | None]:
        provider_key, model_name = model_spec.split(":", 1)
        secret = tool_keys.read(
            self.engine.store, self.engine.souk, _MODEL_KEY_PREFIX + provider_key
        )
        if not isinstance(secret, str) or not secret.strip():
            raise KeyRefused(f"no {provider_key} key is stored for this Souk")
        if provider_key == "anthropic":
            if has_gvisor:
                return model_name, {}, secret, None
            env, _ = auth_for_secret("claude-code", secret)
            return model_name, env, None, None
        base_url = PROVIDER_BASE_URLS.get(provider_key)
        if not base_url:
            raise ModelRefused(f"unsupported model provider {provider_key!r}")
        spec = OpenAIUpstreamSpec(
            upstream=base_url, secret=secret, forced_model=model_name
        )
        if has_gvisor:
            return model_name, {}, None, spec
        return (
            model_name,
            {
                "OPENAI_BASE_URL": base_url,
                "OPENAI_API_KEY": secret,
                "SOUK_MODEL_NAME": model_name,
            },
            None,
            None,
        )

    def _resolve_execution(
        self, run_request: RunRequest, has_gvisor: bool
    ) -> _ResolvedExecution:
        declared_harness = run_request.get("harness")
        req_model = run_request.get("model")
        harness = declared_harness or self.runtime.default_harness
        if not harness:
            if req_model or self.runtime.default_upstream is not None:
                harness = "managed-agent"
            else:
                raise ModelRefused(
                    "this host runs out-of-TCB harnesses only; declare harness in run() "
                    "or configure SOUK_DEFAULT_HARNESS / PROVIDER_API_KEY"
                )
        extra_env: dict[str, str] = {}
        home_files: dict[str, bytes] = {}
        api_secret: str | None = None
        oai_spec: OpenAIUpstreamSpec | None = None
        model_arg = req_model

        if declared_harness is None and req_model and ":" in req_model:
            model_arg, extra_env, api_secret, oai_spec = self._resolve_byok_model(
                harness, req_model, has_gvisor
            )
        else:
            secret = tool_keys.read(self.engine.store, self.engine.souk, harness)
            if isinstance(secret, str) and secret:
                if has_gvisor and harness in {"claude-code", "managed-agent"}:
                    if harness == "claude-code" or secret.strip().startswith("sk-ant-"):
                        api_secret = secret
                    else:
                        extra_env, home_files = auth_for_secret(harness, secret)
                else:
                    extra_env, home_files = auth_for_secret(harness, secret)
            elif (
                harness == "managed-agent" and self.runtime.default_upstream is not None
            ):
                up = self.runtime.default_upstream
                model_arg = model_arg or up.forced_model
                if has_gvisor:
                    oai_spec = up
                else:
                    extra_env = {
                        "OPENAI_BASE_URL": up.upstream,
                        "OPENAI_API_KEY": up.secret,
                        **({"SOUK_MODEL_NAME": model_arg} if model_arg else {}),
                    }
        if colab_network_requested(run_request.get("network")):
            colab_secret = tool_keys.read(
                self.engine.store, self.engine.souk, COLAB_KEY_NAME
            )
            if isinstance(colab_secret, str):
                c_env, c_files = colab_auth_for_secret(
                    colab_secret, refresh_host_side=has_gvisor
                )
                extra_env = {**extra_env, **c_env}
                home_files = {**home_files, **c_files}
        return _ResolvedExecution(
            harness=harness,
            model=model_arg,
            extra_env=extra_env,
            home_files=home_files,
            api_secret=api_secret,
            openai_upstream=oai_spec,
        )

    def run(
        self,
        run_request: RunRequest,
        tool_executor: Callable[[object, str, JSON], CallResult],
    ) -> str | None:
        provider = self.runtime.sandbox_provider
        resolved = self._resolve_execution(run_request, provider is not None)
        thread = run_request["thread"]
        revision, _ = self.engine.program(thread)
        bundle = self.engine.bundle(revision)
        raw_prompt = (
            help_prompt(bundle)
            if self.engine.helped(thread)
            else bundle[run_request["prompt"]]
        )
        mcp_tools = self._mcp_tools(revision, run_request["tools"])
        seeded_sources = workspace_file_sources(self.engine, run_request)
        seeded_meta = {
            p: (b"" if isinstance(v, tuple) else v) for p, v in seeded_sources.items()
        }
        full_prompt = system_prompt(raw_prompt, run_request, seeded_meta)
        ctx = context_text(run_request, self.engine.clock())
        budget = self.runtime.work_seconds
        guarded_executor = wrap_slim_executor(
            tool_executor,
            souk_id=self.engine.souk,
            run_request=run_request,
            loop=self.runtime.loop,
            web_fetch=self.runtime.web_fetch,
            web_search=self.runtime.web_search,
        )
        try:
            out = self._dispatch(
                provider=provider,
                resolved=resolved,
                run_request=run_request,
                full_prompt=full_prompt,
                ctx=ctx,
                mcp_tools=mcp_tools,
                tool_executor=guarded_executor,
                seeded_sources=seeded_sources,
                budget=budget,
            )
            self.runtime.provider_call = {"ok": True, "at": time.time()}
            if self.runtime.archive is not None:
                self.runtime.archive.save_run(
                    self.engine, cast("RunRow", run_request), full_prompt, [out], None
                )
            return out
        except (RuntimeError, ValueError, OSError, RunDeadline) as err:
            self.runtime.provider_call = {"ok": False, "at": time.time()}
            if self.runtime.archive is not None:
                self.runtime.archive.save_run(
                    self.engine,
                    cast("RunRow", run_request),
                    full_prompt,
                    [],
                    str(err),
                )
            raise

    def _dispatch(
        self,
        *,
        provider: Any,
        resolved: _ResolvedExecution,
        run_request: RunRequest,
        full_prompt: str,
        ctx: str,
        mcp_tools: list[dict[str, Any]],
        tool_executor: Callable[[object, str, JSON], CallResult],
        seeded_sources: dict[str, bytes | tuple[str, bytes | None]],
        budget: float,
    ) -> str:
        if provider is not None:
            future = asyncio.run_coroutine_threadsafe(
                run_cli_in_gvisor(
                    provider,
                    harness=resolved.harness,
                    run_id=run_request["id"],
                    prompt=full_prompt,
                    context_text=ctx,
                    tools=mcp_tools,
                    execute=tool_executor,
                    network=run_request.get("network"),
                    workspace_files=seeded_sources,
                    blob_store=self.engine.store.blobs,
                    extra_env=resolved.extra_env,
                    api_secret=resolved.api_secret,
                    openai_upstream=resolved.openai_upstream,
                    home_files=resolved.home_files,
                    timeout_seconds=budget,
                    model=resolved.model,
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
            resolved.harness,
            prompt=full_prompt,
            context_text=ctx,
            tools=mcp_tools,
            execute=tool_executor,
            workspace_files=seeded,
            timeout_seconds=budget,
            extra_env=resolved.extra_env,
            home_files=resolved.home_files,
            sandboxed=False,
            model=resolved.model,
            effort=run_request.get("effort"),
        )
