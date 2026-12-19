"""Runtime worker composition."""

import asyncio
import base64
import hashlib
import json
import os
import re
import ssl
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

import stats
import views
from engine import RunFailed
from runs import MODEL_UNREACHABLE, KeyRefused, ModelRefused
from sandbox import program_files
from tools import WORKSPACE
from web_types import LEASE

if TYPE_CHECKING:
    from engine import Engine
    from shapes import RunRequest, RunRow

    def routing_call(
        url: str,
        token: str,
        policy: dict[str, Any] | None = None,
        *,
        method: str | None = None,
    ) -> dict[str, Any]: ...

    def route(
        identity: str, request: Mapping[str, Any], endpoint: object
    ) -> tuple[str, str] | None: ...

    def record_routing(
        callback: Callable[[dict[str, Any]], object], record: dict[str, Any]
    ) -> bool: ...
else:
    from model_routing import record_routing, route, routing_call

# LEASE is imported from web_types so both slim and embedded runtimes share one ContextVar.


def rerunnable(outcome: Any) -> bool:
    """Whether a run the runtime didn't complete may run again: never after an unknown
    outcome (a sandbox command may have run) or a protocol or auth error (it repeats).
    A runtime that reports no failure kind keeps the rerun."""
    completion = getattr(outcome, "completion", None)
    kind = getattr(completion, "failure_kind", None)
    return getattr(completion, "retry_safety", None) != "unsafe" and kind not in {
        "unknown_outcome",
        "runtime_protocol_error",
        "needs_auth",
    }


FAILURES = {
    "deadline_exceeded": "the model call ran past its time limit",
    "provider_error": "the model provider returned an error",
    "needs_auth": "the model provider refused this environment's key",
    "unknown_outcome": "the run stopped partway, and whether its last step took effect"
    " is unknown",
    "runtime_protocol_error": "the runtime hit an internal error",
}


def failure_reason(outcome: Any) -> str:
    """What happened to a run the runtime didn't complete, in words a member reads."""
    completion = getattr(outcome, "completion", None)
    kind = getattr(completion, "kind", None)
    if outcome.kind == "not_claimed":
        return "the runtime didn't start the run: another worker held it"
    if kind == "cancelled":
        return "the run was cancelled in the runtime"
    if kind == "stale":
        return "the runtime dropped the run: the host restarted or lost it mid-run"
    if kind == "retry_scheduled":
        return "a step of the run failed in the runtime, which gave no cause"
    return FAILURES.get(
        str(getattr(completion, "failure_kind", "")),
        "the run failed in the runtime, which gave no cause",
    )


def decoded(file: object, store: Any = None, souk: str = "") -> bytes:
    if isinstance(file, dict):
        mapping = cast("dict[str, Any]", file)
        if "upload_id" in mapping and store is not None:
            ram_key = store.ram_key(souk) if souk else None
            return bytes(
                store.blobs.read_bytes(str(mapping["upload_id"]), ram_key=ram_key)
            )
        if "data_base64" in mapping:
            return base64.b64decode(mapping["data_base64"], validate=True)
    raise ValueError(
        "Message.files requires filename, mime_type, data_base64 (or upload_id); no file bytes supplied"
    )


def _attachment_size(file: object, store: Any) -> int:
    if isinstance(file, dict):
        mapping = cast("dict[str, Any]", file)
        if "upload_id" in mapping and store is not None:
            manifest = store.blobs.read_manifest(str(mapping["upload_id"]))
            return int(cast(int, manifest.get("size", 0)))
        if "data_base64" in mapping:
            return (len(str(mapping["data_base64"])) * 3) // 4
    return 0


def _run_files_budget() -> int:
    raw = os.environ.get("SOUK_MAX_RUN_FILES_BYTES", "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else 512 * 1024 * 1024


def workspace_file_sources(
    engine: "Engine", request: "RunRequest"
) -> dict[str, bytes | tuple[str, bytes | None]]:
    """Return workspace files keeping FastCDC uploads as (upload_id, ram_key) stream refs."""
    cap = _run_files_budget()
    total = 0
    revision, _ = engine.program(request["thread"])
    files: dict[str, bytes | tuple[str, bytes | None]] = {
        f"souk/{path}": text.encode()
        for path, text in program_files(engine.bundle(revision)).items()
    }
    store = getattr(engine, "store", None)
    ram_key = store.ram_key(engine.souk) if store is not None else None

    def _source_for(file_obj: Mapping[str, Any]) -> bytes | tuple[str, bytes | None]:
        nonlocal total
        size = _attachment_size(file_obj, engine.store)
        total += size
        if total > cap:
            raise ValueError(f"run workspace files exceed {cap} byte limit")
        if "upload_id" in file_obj:
            return (str(file_obj["upload_id"]), ram_key)
        return decoded(file_obj, engine.store, engine.souk)

    for index, file in enumerate(
        (
            file
            for event in request["context"]
            for file in cast("Iterable[Mapping[str, Any]]", event.get("files", ()))
        ),
        start=1,
    ):
        filename = str(file["filename"]).replace("\\", "/").split("/")[-1]
        if filename in {"", ".", ".."} or "\x00" in filename:
            filename = "attachment"
        files[f"files/{index}/{filename}"] = _source_for(file)
    for index, line in oversized(request).items():
        total += len(line)
        if total > cap:
            raise ValueError(f"run workspace files exceed {cap} byte limit")
        files[record_path(index)] = line
    for path, text in (request.get("files") or {}).items():
        if isinstance(text, str):
            raw = text.encode()
            total += len(raw)
            if total > cap:
                raise ValueError(f"run workspace files exceed {cap} byte limit")
            files[path] = raw
        else:
            att = views.attachment(engine.store, engine.souk, **text)
            files[path] = _source_for(cast("Mapping[str, Any]", att))
    return files


def workspace_files(engine: "Engine", request: "RunRequest") -> dict[str, bytes]:
    sources = workspace_file_sources(engine, request)
    out: dict[str, bytes] = {}
    for path, src in sources.items():
        if isinstance(src, tuple):
            uid, rkey = src
            out[path] = engine.store.blobs.read_bytes(uid, ram_key=rkey)
        else:
            out[path] = src
    return out


def stamped(text: str, now: float, thread: str) -> str:
    """A run's context, opened with the host's time in UTC and unix seconds and the run's thread. Souk runs leave
    out the runtime's own context message, and the host's clock is the one evals can move."""
    at = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"now={at} ({int(now)} unix) thread={thread}\n{text or '[]'}"


def attachments_to_send(
    files: Sequence[Mapping[str, Any]], limit: int
) -> tuple[list[tuple[int, Mapping[str, Any]]], int]:
    """The (index, file) pairs that fit on one message, in order, and how many didn't.

    Images go first: the model can only see an image sent as a block, and a workspace run can
    still open any other file under files/.
    """
    ranked = sorted(
        enumerate(files, start=1),
        key=lambda pair: not pair[1]["mime_type"].startswith("image/"),
    )
    return sorted(ranked[:limit], key=lambda pair: pair[0]), max(len(files) - limit, 0)


def described(event: dict[str, Any]) -> dict[str, Any]:
    # Attachments are sent as their own blocks; repeating their base64 here only costs tokens.
    files = event.get("files")
    if not files:
        return event
    return event | {
        "files": [{k: v for k, v in f.items() if k != "data_base64"} for f in files]
    }


def context_line(event: dict[str, Any]) -> str:
    """One event as the Amin reads it: its fields as JSON, and each multi-line text field
    after it verbatim, fenced by more backticks than the text holds in a row."""
    sender = event.get("sender", {}).get("person", event.get("member"))
    if isinstance(sender, dict):
        sender = cast("dict[str, Any]", sender).get("person")
    name = event.get("member_names", {}).get(sender)
    if name:
        sender = f"{name} ({sender})"
    kind = event.get("kind", "answer" if "question" in event else "event")
    event = described(event)
    texts = {k: v for k, v in event.items() if isinstance(v, str) and "\n" in v}
    fields = {k: v if k not in texts else "(below)" for k, v in event.items()}
    line = f"sender={sender} kind={kind}\n{json.dumps(fields, ensure_ascii=False)}"
    for key, text in texts.items():
        fence = "`" * max(3, 1 + max(map(len, re.findall("`+", text)), default=0))
        line += f"\n{key}:\n{fence}\n{text}\n{fence}"
    return line


# shortcut: one event over the size that bounds a member's message doesn't go in the run's
# context, which the runtime cuts to a short preview when it outgrows the model's window; it is
# in the workspace instead. Upgrade when the runtime states that bound per model.
CONTEXT_EVENT_LIMIT = 64 << 10


def oversized(request: "RunRequest") -> dict[int, bytes]:
    """The context's events too large to go inline, by their 1-based position."""
    return {
        index: line
        for index, event in enumerate(request["context"], start=1)
        if len(line := context_line(event).encode()) > CONTEXT_EVENT_LIMIT
    }


def record_path(index: int) -> str:
    return f"records/{index}.txt"


def context_text(request: "RunRequest", now: float, left_out: int = 0) -> str:
    """The text of a run's context message, for the model or for a member driving the run."""
    large = oversized(request)
    workspace = uses_workspace(request)
    lines: list[str] = []
    for index, event in enumerate(request["context"], start=1):
        if index not in large:
            lines.append(context_line(event))
            continue
        kind = event.get("kind", "event")
        size = f"[event {index} ({kind}) is {len(large[index]):,} bytes, over the"
        size += f" {CONTEXT_EVENT_LIMIT >> 10} KiB one event takes in this context."
        lines.append(
            size
            + (
                f" It is whole in the workspace at /workspace/{record_path(index)}:"
                " read it there.]"
                if workspace
                else " This run has no workspace to read it from; say so rather than guess"
                " what it holds. A program gives runs a workspace with run(...,"
                " tools=WORKSPACE_TOOLS).]"
            )
        )
    text = "\n".join(lines)
    if left_out:
        text += f"\n[{left_out} more attachments didn't fit in this message. " + (
            "All attachments are in the workspace under files/.]"
            if workspace
            else "You can't open them, so say so rather than guess what they contain.]"
        )
    return stamped(text, now, request["thread"])


def uses_workspace(request: "RunRow") -> bool:
    return any(tool.removeprefix("runtime.") in WORKSPACE for tool in request["tools"])


def system_prompt(prompt: str, request: "RunRow", seeded: "Mapping[str, bytes]") -> str:
    """A run's instructions: its prompt, then the seeded workspace when it has one."""
    if not seeded:
        return prompt
    return prompt + "\n" + workspace_context(seeded, request["prompt"])


def workspace_context(files: Mapping[str, bytes], prompt: str | None = None) -> str:
    """The seeded workspace in the prompt, so the Amin never spends steps listing it. The
    run's own prompt file is marked as these instructions, so the Amin doesn't open it."""
    attachments = any(path.startswith("files/") for path in files)
    lines = [
        "",
        "## Your workspace",
        "These files are in /workspace; do not list them. Other folders there belong to the "
        "runtime. "
        + (
            "files/ holds this thread's attachments, which are also in the conversation "
            "unless it says some didn't fit. "
            if attachments
            else ""
        )
        + "souk/souk.py, your program, is below; with these instructions it holds every rule you "
        "work under. souk/guide.md is what members read about this Souk, and souk/kits/ hold the "
        "libraries souk.py imports: what they enforce reaches you as a tool's refusal. Read other "
        "files only when the work needs them, and use the workspace to run code (execute). "
        "Nothing else on this machine belongs to "
        "the Souk: its messages, records and evidence exist only in this conversation, so never "
        "search outside /workspace.",
        "",
        *(
            f"- /workspace/{path} (these instructions; no need to open)"
            if path == f"souk/{prompt}"
            else f"- /workspace/{path} ({len(data)} bytes)"
            for path, data in sorted(files.items())
        ),
    ]
    # Only the Souk's own program: member evidence stays out of the system prompt.
    if "souk/souk.py" in files:
        lines += [
            "",
            '<file path="/workspace/souk/souk.py">',
            files["souk/souk.py"].decode(),
            "</file>",
        ]
    return "\n".join(lines)


def settings_for() -> Any:
    if TYPE_CHECKING:
        OpenRuntimeSettings: Any = ...
    else:
        from managed_agent_runtime.embedding import OpenRuntimeSettings

    return OpenRuntimeSettings(
        service_role="run_worker",
        _env_file=os.environ.get("SOUK_RUNTIME_ENV_FILE") or str(runtime_env()),
    )


def runtime_env() -> Path:
    """The runtime's tested non-secret values, shipped with its export."""
    repository = Path(os.environ["RUNTIME_REPOSITORY"])
    path = repository / "runtime.env"
    if not path.is_file():
        raise FileNotFoundError(f"no runtime.env in {repository}")
    return path


@dataclass(frozen=True)
class ProviderChoice:
    endpoint: object
    model: str
    credential: str
    streaming_mode: str
    probe: object


def model_identity(souk: str, model: str | None) -> str:
    """The runtime agent for a Souk's run: the Souk's own on the default model, and one per
    model it chooses, so an agent's stored model is always that run's. The runtime's service
    key admits only [a-z0-9._-], up to 120 characters."""
    if model is None:
        return souk
    return f"{souk}.model-{hashlib.sha256(model.encode()).hexdigest()[:16]}"


def usable(view: Any, name: str) -> bool:
    return (
        view.provider_connection_id is not None
        and view.model.kind == "byok"
        and view.model.model == name
    )


def request_id(service: Any, provider: ProviderChoice) -> str:
    """The runtime's idempotency key for an agent's BYOK connection: a changed endpoint, model,
    key or streaming mode gets its own connection, and switching back reuses the earlier one."""
    from pydantic_core import to_json

    choice = to_json(
        [
            provider.endpoint,
            provider.model,
            provider.credential,
            provider.streaming_mode,
        ]
    )
    return f"souk-provider:{service.agent_id}:{hashlib.sha256(choice).hexdigest()[:32]}"


async def configure_provider(
    worker: Any,
    settings: Any,
    service: Any,
    provider: ProviderChoice,
    verifier: Any = None,
) -> None:
    if TYPE_CHECKING:
        configure_byok_provider: Any = ...
        read_agent_settings: Any = ...
    else:
        from managed_agent_runtime.embedding import (
            configure_byok_provider,
            read_agent_settings,
        )

    # shortcut: the runtime's capability probe takes no connection verifier, so its connection is
    # unpinned; checking the attestation first keeps the key off a provider that fails it. Upgrade
    # when the runtime's probe takes the verifier.
    if verifier is not None:
        await verifier.attested_spki()
    connection = await configure_byok_provider(
        worker.database,
        settings,
        service.principal,
        agent_id=service.agent_id,
        request_id=request_id(service, provider),
        endpoint=provider.endpoint,
        model=provider.model,
        credential=provider.credential,
        streaming_mode=provider.streaming_mode,
        probe=provider.probe,
    )
    # An Amin must never judge on the hosted default it was provisioned with.
    view = await read_agent_settings(
        worker.database, service.principal, agent_id=service.agent_id
    )
    if (
        view.provider_connection_id != connection.connection_id
        or view.model.kind != "byok"
        or view.model.model != provider.model
    ):
        raise RuntimeError(
            "Amin provider is not the configured BYOK connection and model"
        )


class RuntimeSession:
    def __init__(self, *, provider: ProviderChoice) -> None:
        self.provider = provider
        selection = os.environ.get("SOUK_SANDBOX_PROVIDER", "e2b")
        if selection not in {"e2b", "gvisor"}:
            raise ValueError("SOUK_SANDBOX_PROVIDER must be e2b or gvisor")
        self.settings: Any = settings_for()
        self.worker: Any = None
        self.sandbox_provider: Any = None
        if selection == "gvisor":
            from gvisor_sandbox import GVisorSandboxProvider

            self.sandbox_provider = GVisorSandboxProvider(
                io_timeout_seconds=self.settings.sandbox_command_timeout_seconds,
                runtime=os.environ.get("SOUK_SANDBOX_RUNTIME", "runsc"),
            )
            self.settings = self.settings.model_copy(
                update={"sandbox_template": os.environ["SOUK_SANDBOX_IMAGE"]}
            )
        # Each port is the only vendor for its operation: a failure answers unavailable, never
        # another vendor.
        self.web_search: Any = None
        self.web_fetch: Any = None
        if os.environ.get("SOUK_SEARXNG_URL"):
            from searxng_search import SearxngSearch

            self.web_search = SearxngSearch(os.environ["SOUK_SEARXNG_URL"])
        if os.environ.get("SOUK_WEB_FETCH"):
            from browser_fetch import TAB_WAIT_SECONDS, BrowserFetch

            fetch_seconds = self.settings.web_fetch_timeout_seconds
            self.web_fetch = BrowserFetch.from_environment(
                self.settings.web_response_max_bytes, fetch_seconds
            )
            # Leave room for the browser's own deadlines to expire first.
            self.settings = self.settings.model_copy(
                update={
                    "web_fetch_timeout_seconds": TAB_WAIT_SECONDS + fetch_seconds + 1
                }
            )
        self.profiles: dict[tuple[Any, Any], object] = {}
        # Fail closed: with this set, every model connection must verify (model_verifier.py).
        self.provider_verifier: Any = None
        if os.environ.get("SOUK_PROVIDER_ATTESTATION"):
            from model_verifier import AttestedProviderVerifier

            self.provider_verifier = AttestedProviderVerifier.from_environment()
        self.identities: dict[str, Any] = {}
        self.configured: set[str] = set()
        self.identity_locks: dict[str, asyncio.Lock] = {}
        # How the host's own provider answered last, for the health route: ok and when.
        self.provider_call: dict[str, object] | None = None

    def provider_answered(self, model: str | None, ok: bool) -> None:
        # A Souk's own model and key say nothing about the host's provider.
        if model is None:
            self.provider_call = {"ok": ok, "at": time.time()}

    async def start(self) -> None:
        if TYPE_CHECKING:
            create_host_worker: Any = ...
        else:
            from managed_agent_runtime.embedding import create_host_worker

        self.worker = await create_host_worker(
            self.settings,
            self,
            worker_id="souk-host",
            sandbox_provider=self.sandbox_provider,
            web_search=self.web_search,
            web_fetch=self.web_fetch,
            provider_connection_verifier=self.provider_verifier,
        )

    def web_ready(self, name: str) -> bool:
        """Whether the runtime has a vendor for this web native: our port, or both web keys."""
        port = {"web_search": self.web_search, "web_fetch": self.web_fetch}[name]
        return bool(self.settings.web_tools_configured) or port is not None

    async def resolve(self, run_id: Any, conversation_id: Any) -> Any:
        return self.profiles[run_id, conversation_id]

    async def service(self, identity: str) -> tuple[Any, asyncio.Lock]:
        if TYPE_CHECKING:
            HostedDefaultModelConfig: Any = ...
            provision_service_principal: Any = ...
        else:
            from managed_agent_runtime.contracts.agent import HostedDefaultModelConfig
            from managed_agent_runtime.embedding import provision_service_principal

        # Concurrent runs of one Souk share its agent; its settings patch must not race.
        lock = self.identity_locks.setdefault(identity, asyncio.Lock())
        async with lock:
            if identity not in self.identities:
                self.identities[identity] = await provision_service_principal(
                    self.worker.database,
                    service_key=f"souk.{identity}",
                    provider=HostedDefaultModelConfig(),
                    now=datetime.now(UTC),
                )
        return self.identities[identity], lock

    def endpoint(self, provider: str) -> Any:
        """A Souk's provider: the runtime's catalog entry. It is outside the attested default,
        so the attestation check passes its host."""
        if TYPE_CHECKING:
            PROVIDER_CATALOG: Any = ...
            CatalogProviderEndpoint: Any = ...
        else:
            from managed_agent_runtime.adapters.provider_catalog import PROVIDER_CATALOG
            from managed_agent_runtime.contracts.provider_connections import (
                CatalogProviderEndpoint,
            )

        endpoint = CatalogProviderEndpoint(provider_key=provider)
        entry = PROVIDER_CATALOG.get(provider)
        base_url: str = entry.base_url if entry else ""
        verifier = self.provider_verifier
        if verifier is not None and base_url:
            parts = urlsplit(base_url)
            if (parts.hostname, parts.port or 443) != (verifier.host, verifier.port):
                verifier.unattested.add((parts.hostname, parts.port or 443))
        return endpoint

    def choice(self, model: str, credential: str) -> ProviderChoice:
        provider, name = model.split(":", 1)
        return replace(
            self.provider,
            endpoint=self.endpoint(provider),
            model=name,
            credential=credential,
        )

    async def configure_model(self, souk: str, model: str, credential: str) -> None:
        """Store a Souk's own key for one of its models, encrypted by the runtime for that
        model's agent; a later call replaces it. Raises when the provider refuses it."""
        service, lock = await self.service(model_identity(souk, model))
        async with lock:
            try:
                await configure_provider(
                    self.worker, self.settings, service, self.choice(model, credential)
                )
            except ValueError as error:
                # configure_byok_provider's error when the provider's probe didn't pass.
                if str(error).startswith("Provider connection is "):
                    raise KeyRefused(str(error)) from error
                raise

    async def keyed_models(self, souk: str, models: Iterable[str]) -> set[str]:
        """Which of these models already hold this Souk's own key."""
        if TYPE_CHECKING:
            read_agent_settings: Any = ...
        else:
            from managed_agent_runtime.embedding import read_agent_settings

        keyed: set[str] = set()
        for model in models:
            service, _ = await self.service(model_identity(souk, model))
            view = await read_agent_settings(
                self.worker.database, service.principal, agent_id=service.agent_id
            )
            if usable(view, model.split(":", 1)[1]):
                keyed.add(model)
        return keyed

    async def model_ready(self, service: Any, model: str) -> None:
        """A Souk's own model runs only on its own agent with that model selected; never on
        the default."""
        if TYPE_CHECKING:
            read_agent_settings: Any = ...
        else:
            from managed_agent_runtime.embedding import read_agent_settings

        provider, name = model.split(":", 1)
        view = await read_agent_settings(
            self.worker.database, service.principal, agent_id=service.agent_id
        )
        if not usable(view, name):
            raise ModelRefused(
                f"this Souk has no key for {provider}, so {provider}/{name} can't run;"
                " souk_revise with model_keys supplies one"
            )
        self.endpoint(provider)

    async def erase_souk(self, souk: str) -> None:
        """Drop cached runtime identities for a deleted Souk and invoke runtime principal
        erasure when the pinned managed_agent_runtime package exports it (#1355)."""
        prefix = f"{souk}:"
        keys = [k for k in self.identities if k == souk or k.startswith(prefix)]
        principals: list[Any] = []
        for k in keys:
            service = self.identities.pop(k, None)
            self.identity_locks.pop(k, None)
            if service is not None:
                principals.append(service)
        if TYPE_CHECKING:
            erase: Any = None
        else:
            try:
                from managed_agent_runtime import embedding as runtime_embedding
            except ImportError:
                return
            erase = getattr(runtime_embedding, "erase_service_principal", None)
        if erase is None:
            return
        for service in principals:
            await erase(self.worker.database, service.principal)

    async def execute(
        self,
        identity: str,
        request: "RunRequest",
        profile: object,
        *,
        now: float,
        on_ref: Callable[[dict[str, str]], Any] | None = None,
        on_routing: Callable[[dict[str, Any]], Any] | None = None,
    ) -> str | None:
        try:
            selected = route(identity, request, self.provider.endpoint)
        except ModelRefused as error:
            if on_routing is not None:
                on_routing({"status": "refused", "reason": str(error), "attempts": []})
            raise
        if selected is None:
            return await self._execute(
                identity, request, profile, now=now, on_ref=on_ref
            )
        url, token = selected
        policy = {"require_attested_e2ee": request.get("require_attested_e2ee", False)}
        if on_routing is not None:
            on_routing({"status": "pending", "token": token, **policy})
        try:
            admitted = await asyncio.to_thread(routing_call, url, token, policy)
        except (OSError, ValueError) as error:
            raise RunFailed(
                f"routing registration failed: {error}", backoff=True
            ) from error
        provider = replace(self.provider, model=admitted["model"])
        try:
            return await self._execute(
                identity,
                request,
                profile,
                now=now,
                on_ref=on_ref,
                provider=provider,
                service_identity=identity + ".route-" + token,
            )
        finally:
            try:
                evidence = await asyncio.to_thread(routing_call, url, token)
            except (OSError, ValueError) as error:
                if on_routing is not None:
                    record_routing(
                        on_routing,
                        {
                            "status": "evidence_unavailable",
                            "token": token,
                            "error": str(error),
                            **policy,
                        },
                    )
            else:
                if on_routing is not None:
                    record = {"status": "recorded", "token": token, **evidence}
                    saved = record_routing(on_routing, record)
                    try:
                        if saved:
                            await asyncio.to_thread(
                                routing_call, url, token, method="DELETE"
                            )
                    except (OSError, ValueError) as error:
                        record_routing(
                            on_routing, {**record, "cleanup_error": str(error)}
                        )

    async def _ensure_configured(
        self,
        identity: str,
        service: Any,
        lock: asyncio.Lock,
        model: str | None,
        provider: ProviderChoice | None,
    ) -> None:
        async with lock:
            if model is not None:
                await self.model_ready(service, model)
                return
            # Once per agent per process: a per-run probe fails runs on provider blips; key rotation restarts the host.
            if identity in self.configured:
                return
            if TYPE_CHECKING:

                class DependencyUnavailable(Exception): ...
            else:
                from managed_agent_runtime.domain.errors import DependencyUnavailable

            for attempt in range(2):
                try:
                    await configure_provider(
                        self.worker,
                        self.settings,
                        service,
                        provider or self.provider,
                        self.provider_verifier,
                    )
                    break
                except DependencyUnavailable as error:
                    if attempt:
                        self.provider_answered(model, False)
                        raise RunFailed("provider unavailable", backoff=True) from error
                    # A delay lets a transient provider failure clear before retrying.
                    await asyncio.sleep(3)
                except Exception as error:
                    # A setup the provider refuses before any call fails every run alike.
                    self.provider_answered(model, False)
                    raise ModelRefused(MODEL_UNREACHABLE) from error
            self.configured.add(identity)

    def _raise_run_failure(
        self, identity: str, model: str | None, outcome: Any
    ) -> None:
        completion = getattr(outcome, "completion", None)
        kind = getattr(completion, "failure_kind", None)
        # Out of credit (HTTP 402) and a refused key both arrive as these kinds.
        if kind in {"provider_error", "needs_auth"}:
            self.provider_answered(model, False)
        # A Souk's own model: members read why, and it never falls back to the default.
        if model is not None and kind == "needs_auth":
            raise ModelRefused(
                f"the provider refused this Souk's key for {model.split(':')[0]}"
            )
        if model is not None and kind == "provider_error" and not rerunnable(outcome):
            vendor, name = model.split(":", 1)
            raise ModelRefused(f"{vendor} refused this run on {vendor}/{name}")
        if TYPE_CHECKING:
            logger: Any = ...
        else:
            from loguru import logger

        # The raw outcome is the operator's; members read what happened in words.
        logger.bind(identity=identity, outcome=repr(outcome)).warning(
            "souk_runtime_run_failed"
        )
        failed = RunFailed if rerunnable(outcome) else RuntimeError
        raise failed(failure_reason(outcome))

    async def _execute(
        self,
        identity: str,
        request: "RunRequest",
        profile: object,
        *,
        now: float,
        on_ref: Callable[[dict[str, str]], Any] | None = None,
        provider: ProviderChoice | None = None,
        service_identity: str | None = None,
    ) -> str | None:
        if TYPE_CHECKING:
            BlockMessageCreateRequest: Any = ...
            MESSAGE_MAX_ATTACHMENTS: int = 0
            start_host_turn: Any = ...
        else:
            from managed_agent_runtime.contracts.message_blocks import (
                BlockMessageCreateRequest,
            )
            from managed_agent_runtime.contracts.messaging import (
                MESSAGE_MAX_ATTACHMENTS,
            )
            from managed_agent_runtime.embedding import start_host_turn

        LEASE.set(f"{identity}/{request['member'] or ''}")
        model = request.get("model")
        identity = model_identity(service_identity or identity, model)
        service, lock = await self.service(identity)
        files = [
            file
            for event in request["context"]
            for file in cast("Iterable[Mapping[str, Any]]", event.get("files", ()))
        ]
        sent, left_out = attachments_to_send(files, MESSAGE_MAX_ATTACHMENTS)
        # The provider check and each attachment upload are independent: run them together.
        _, *blocks = await asyncio.gather(
            self._ensure_configured(identity, service, lock, model, provider),
            *(
                self.attachment(service.principal, service, file, index, request["id"])
                for index, file in sent
            ),
        )
        content = [
            {
                "id": "context",
                "type": "text",
                "payload": {"text": context_text(request, now, left_out)},
            }
        ]
        content += blocks
        # start_host_turn is idempotent on this ID, so each rerun needs its own; effect IDs keep the Souk run ID.
        attempt = int(request.get("retried") or 0)
        turn = await start_host_turn(
            self.worker.database,
            service.principal,
            agent_id=service.agent_id,
            client_message_id=request["id"] + (f"#attempt{attempt}" if attempt else ""),
            request=BlockMessageCreateRequest(content=content),
        )
        key = turn.run_id, turn.conversation_id
        self.profiles[key] = profile
        try:
            if on_ref is not None:
                on_ref(
                    {
                        "run_id": str(turn.run_id),
                        "agent_id": str(service.agent_id),
                        "conversation_id": str(turn.conversation_id),
                    }
                )
            outcome = await self.worker.executor.execute(turn.run_id)
            if outcome.kind != "executed" or outcome.completion.kind != "completed":
                self._raise_run_failure(identity, model, outcome)
            self.provider_answered(model, True)
            # The model's last answer when it ended in text instead of a tool call.
            return outcome.completion.final_text
        finally:
            self.profiles.pop(key, None)

    async def attachment(
        self,
        principal: Any,
        agent: Any,
        file: Mapping[str, Any],
        index: int,
        run_id: str,
    ) -> dict[str, Any]:
        if TYPE_CHECKING:
            AttachmentComplete: Any = ...
            AttachmentCreate: Any = ...
            create_attachment_executor: Any = ...
            create_attachment_service: Any = ...
        else:
            from managed_agent_runtime.contracts.attachments import (
                AttachmentComplete,
                AttachmentCreate,
            )
            from managed_agent_runtime.embedding import (
                create_attachment_executor,
                create_attachment_service,
            )

        data = decoded(file)
        s = self.settings

        service = create_attachment_service(s, self.worker.database)
        if service is None:
            raise ValueError(
                "Attachment storage requires an object store, ATTACHMENT_BUCKET and ATTACHMENT_TOKEN_SIGNING_KEY"
            )
        executor = create_attachment_executor(s, self.worker.database)
        key = f"{run_id}-{index}"
        created = await service.create(
            principal,
            agent_id=agent.agent_id,
            key=key,
            body=AttachmentCreate(
                filename=file["filename"],
                size_bytes=len(data),
                declared_mime_type=file["mime_type"],
            ),
        )
        ident = created.attachment.attachment_id
        await executor.execute(ident)
        if created.upload_session is not None:
            await self.upload_parts(service, principal, agent, ident, key, data)
        await service.complete(
            principal,
            agent_id=agent.agent_id,
            attachment_id=ident,
            key=key + "-complete",
            body=AttachmentComplete(
                size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest()
            ),
        )
        # One execute per work phase: list_parts, complete, and complete_unknown when the
        # completion's outcome was unknown. A call after the attachment settles is a no-op.
        for _ in range(3):
            await executor.execute(ident)
        return {
            "id": key,
            "type": "image" if file["mime_type"].startswith("image/") else "file",
            "payload": {"source": {"kind": "attachment", "attachment_id": ident}},
            "fallback_text": file["filename"],
        }

    async def upload_parts(
        self,
        service: Any,
        principal: Any,
        agent: Any,
        ident: Any,
        key: str,
        data: bytes,
    ) -> None:
        if not data:
            return
        if TYPE_CHECKING:

            class httpx:
                class RequestError(Exception): ...

                AsyncClient: Any

            UploadSessionRequest: Any = ...
        else:
            import httpx
            from managed_agent_runtime.contracts.attachments import UploadSessionRequest

        cursor = None
        page = 0
        # Match the runtime's S3 request timeout.
        async with httpx.AsyncClient(
            timeout=120.0, verify=object_store_verify()
        ) as client:
            while True:
                result = await service.session(
                    principal,
                    agent_id=agent.agent_id,
                    attachment_id=ident,
                    key=f"{key}-parts-{page}",
                    body=UploadSessionRequest(cursor=cursor),
                )
                grant_page = result.upload_session
                if grant_page.state != "available":
                    raise RuntimeError("Attachment upload grants are not ready")

                async def put(grant: Any) -> None:
                    try:
                        response = await client.put(
                            grant.url.get_secret_value(),
                            headers={h.name: h.value for h in grant.headers},
                            content=data[
                                grant.offset_bytes : grant.offset_bytes
                                + grant.size_bytes
                            ],
                        )
                    except httpx.RequestError:
                        stats.count("object_store", "UploadPart")
                        # Nothing has run yet, so a transport failure is safe to rerun.
                        raise RunFailed(
                            "Attachment part upload transport failed"
                        ) from None
                    # Do not include credential-bearing presigned URLs in errors.
                    if not response.is_success:
                        stats.count("object_store", "UploadPart")
                        failed = (
                            RunFailed if response.status_code >= 500 else RuntimeError
                        )
                        raise failed(
                            f"Attachment part upload failed: HTTP {response.status_code}"
                        )

                # Parts of one grant page are independent byte ranges.
                await asyncio.gather(*(put(grant) for grant in grant_page.grants))
                page += 1
                cursor = grant_page.next_cursor
                if cursor is None:
                    break

    async def close(self) -> None:
        await self.worker.close()


def object_store_verify(
    environ: Mapping[str, str] = os.environ,
) -> bool | ssl.SSLContext:
    """Part URLs are signed for the runtime's object store, so trust its CA as the runtime does: the
    object proxy's loopback CA when the CVM names one, else the system's."""
    ca = environ.get("WORKSPACE_OBJECT_STORE_CA_CERT_B64")
    if not ca:
        return True
    return ssl.create_default_context(cadata=base64.b64decode(ca).decode())
