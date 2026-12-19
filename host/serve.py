"""Environment-only composition for the standalone Souk service."""

import importlib
import importlib.util
import logging
import os
import signal
import sys
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Event, Thread
from types import FrameType
from typing import Any, cast

import debug_archive
import handover
import pg_backup
import stats
from api import Host
from mail import sender_from_env
from records import Attested, Records
from runtime_session import ProviderChoice, RuntimeSession, settings_for
from sandbox import KITS_AVAILABLE, Sandbox
from sealing import DSTACK, SealingKey
from slim_runtime import SlimAgentRuntime, build_slim_sandbox_provider
from store import Store

from host import COMMIT

# Each kit Host() may import: one missing from the image fails a handover's B before it is ready.
for kit in KITS_AVAILABLE:
    importlib.import_module("souk_" + kit)


def use_slim_runtime() -> bool:
    """Select out-of-TCB slim runtime when requested or when managed-agent-runtime is absent."""
    mode = os.environ.get("SOUK_RUNTIME", "").strip().lower()
    if mode == "slim":
        return True
    if mode in {"embedded", "mar"}:
        return False
    if sys.modules.get("managed_agent_runtime") is not None:
        return False
    try:
        return importlib.util.find_spec("managed_agent_runtime") is None
    except (ImportError, ModuleNotFoundError, ValueError):
        return True


def provider_from_env() -> ProviderChoice:
    provider_image_probe: Any = importlib.import_module(
        "managed_agent_runtime.adapters.provider_image_probe"
    )
    provider_probe: Any = importlib.import_module(
        "managed_agent_runtime.adapters.provider_probe"
    )
    provider_connections: Any = importlib.import_module(
        "managed_agent_runtime.contracts.provider_connections"
    )
    from pydantic import TypeAdapter

    endpoint = os.environ.get("SOUK_PROVIDER")
    # The probe admits the same plain-HTTP loopback Provider port (teep) as the worker's egress.
    loopback_port: int | None = settings_for().provider_loopback_port
    return ProviderChoice(
        endpoint=TypeAdapter(provider_connections.ProviderEndpoint).validate_json(
            endpoint
        )
        if endpoint
        else provider_connections.CatalogProviderEndpoint(
            provider_key=os.environ.get("PROVIDER_KEY", "deepseek")
        ),
        model=os.environ.get("PROVIDER_MODEL", "deepseek-flash"),
        credential=os.environ["PROVIDER_API_KEY"],
        streaming_mode="required",
        # A thinking model's sample tool call can exceed the probe's default timeout.
        probe=provider_probe.HttpProviderCapabilityProbe(
            image_probe=provider_image_probe.LiveProviderImageCapabilityProbe(
                timeout_seconds=120, loopback_port=loopback_port
            ),
            timeout_seconds=120,
            loopback_port=loopback_port,
        ),
    )


def _signal_handler(stopped: Event) -> Callable[[int, FrameType | None], None]:
    def handle(_signum: int, _frame: FrameType | None) -> None:
        stopped.set()

    return handle


def attested_early() -> "tuple[Future[SealingKey], Future[Attested]] | None":
    """The sealing key and this boot's record, made in threads: each quote takes seconds and
    needs nothing the start builds, and a handover's write freeze waits on the start."""
    if not Path(DSTACK).exists():
        return None
    early = ThreadPoolExecutor(2)
    key = early.submit(SealingKey.from_dstack)
    record = early.submit(Records.attest, COMMIT.read_text().strip())
    early.shutdown(wait=False)
    return key, record


def open_store(
    path: Path,
    attested: "tuple[Future[SealingKey], Future[Attested]] | None",
    marks: dict[str, float],
) -> Store:
    """A handover's new CVM starts all it can before A freezes, its quotes included; its store
    comes at the takeover, A's file as A served it, so its projections stand."""
    standby = os.environ.get("SOUK_HANDOVER") == "on" and not path.exists()
    if standby:
        for future in attested or ():
            future.result()
        marks["standby"] = round(time.time(), 1)
        handover.stand_by(path)
        marks["placed"] = round(time.time(), 1)
    return Store(path, reproject=not standby)


def boot_record(
    store: Store,
    attested: "tuple[Future[SealingKey], Future[Attested]] | None",
    frozen: bool,
    marks: dict[str, float],
) -> Records | None:
    """This boot's record, before Host(), whose clock builds engines under the store's lock at
    once. A frozen store takes none; the CVM taking over writes its own."""
    if not attested:
        return None
    attested[0].result()
    marks["sealing"] = round(time.time(), 1)
    if frozen:
        return None
    records = Records.boot(store, attested[1].result())
    marks["records"] = round(time.time(), 1)
    return records


def _prepare_embedded_session(marks: dict[str, float]) -> RuntimeSession | None:
    if use_slim_runtime():
        logging.basicConfig(level=logging.INFO)
        return None
    scratch = os.environ.get("WORKSPACE_SCRATCH_DIRECTORY")
    if scratch:
        Path(scratch).mkdir(exist_ok=True, mode=0o700)
    session = RuntimeSession(provider=provider_from_env())
    marks["session"] = round(time.time(), 1)
    runtime_logging: Any = importlib.import_module(
        "managed_agent_runtime.telemetry.logging"
    )
    runtime_logging.configure_logging(cast(Any, session).settings)
    return session


def _build_runtime(
    session: RuntimeSession | None,
    store: Store,
    archive: debug_archive.DebugArchive | None,
    resources: ExitStack,
    marks: dict[str, float],
) -> tuple[Any, Any]:
    if session is None:
        if archive:
            archive.watch(store)
            resources.callback(archive.close)
            marks["archive"] = round(time.time(), 1)
        pool = build_slim_sandbox_provider()
        concurrency = int(os.environ.get("RUN_WORKER_CONCURRENCY", "2"))
        work_seconds = float(os.environ.get("CONVERSATION_RUN_WORK_SECONDS", "1800"))
        default_harness = os.environ.get("SOUK_DEFAULT_HARNESS", "").strip() or None
        slim = SlimAgentRuntime(
            store,
            sandbox_provider=pool,
            concurrency=concurrency,
            work_seconds=work_seconds,
            default_harness=default_harness,
            archive=archive,
        )
        marks["runtime"] = round(time.time(), 1)
        resources.callback(slim.close)
        return slim, pool
    from runtime_runner import AgentRuntime

    loguru_logger: Any = importlib.import_module("loguru").logger
    loguru_logger.add(stats.runtime_log, level="WARNING")
    if archive:
        loguru_logger.add(archive.add_log, level="INFO", serialize=True)
        archive.watch(store)
        resources.callback(archive.close)
    marks["archive"] = round(time.time(), 1)
    runtime = AgentRuntime(session, archive)
    marks["runtime"] = round(time.time(), 1)
    resources.callback(runtime.close)
    return runtime, session.sandbox_provider


def main() -> None:
    marks = {"imported": round(time.time(), 1)}
    attested = attested_early()
    data = Path(os.environ["SOUK_DATA"])
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    bind, port = os.environ.get("SOUK_BIND", "0.0.0.0:8769").rsplit(":", 1)
    sender = sender_from_env()
    stopped = Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, _signal_handler(stopped))

    with ExitStack() as resources:
        session = _prepare_embedded_session(marks)
        backup = os.environ.get("SOUK_STORE_BACKUP")
        if backup not in (None, "on", "restore"):
            raise ValueError("SOUK_STORE_BACKUP must be on or restore")
        sealing = pg_backup.store_sealing() if backup else None
        restored = (
            pg_backup.restore_store(*sealing, data / "backup", data / "host.sqlite3")
            if sealing and backup == "restore"
            else None
        )
        store = open_store(data / "host.sqlite3", attested, marks)
        marks["store"] = round(time.time(), 1)
        frozen = handover.resume_frozen(store)
        waking = ThreadPoolExecutor(1).submit(store.host.waking)
        if sealing:
            Thread(
                target=pg_backup.back_up_store,
                args=(store, *sealing, data / "backup"),
                name="souk-store-backup",
                daemon=True,
            ).start()
        resources.callback(store.db.close)
        archive = debug_archive.from_env()
        runtime, sandbox_provider = _build_runtime(
            session, store, archive, resources, marks
        )
        records = boot_record(store, attested, frozen, marks)
        host = Host(
            store,
            os.environ.get("SOUK_TEMPLATES_DIR") or None,
            runtime.runner,
            concurrency=cast(int, runtime.concurrency),
            sandbox=Sandbox(),
            pool=sandbox_provider,
            sender=sender,
            environment=os.environ.get("SOUK_ENV", "prod"),
            traces=archive.traces if archive else None,
            models=runtime,
            archive=archive,
            waking=waking,
        )
        resources.callback(host.close)
        host.boot_times = marks | host.boot_times
        host.restored_from = restored
        if attested:
            host.sealing = attested[0].result()
        if records:
            host.records = host.store.records = records
            if restored:
                records.append("store_restored", restored)
            if sandbox_provider:
                sandbox_provider.record = records.append
        host.frozen = host.booted_frozen = frozen
        if frozen:
            handover.watch(host)
        server = host.server((bind, int(port)))
        host.boot_times["serving"] = round(time.time(), 1)
        resources.callback(server.server_close)
        thread = Thread(target=server.serve_forever, name="souk-http")
        thread.start()
        resources.callback(thread.join)
        resources.callback(server.shutdown)
        stopped.wait()


if __name__ == "__main__":
    main()
