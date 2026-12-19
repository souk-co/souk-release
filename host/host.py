"""Host lifecycle: templates, engines, workers and clocks."""

import hashlib
import importlib
import json
import logging
import os
import re
import resource
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import AbstractContextManager, contextmanager, nullcontext
from http.client import HTTPException
from os import PathLike
from pathlib import Path
from threading import Condition, Event, Lock, Thread
from typing import TYPE_CHECKING, cast
from urllib.request import Request, urlopen

if TYPE_CHECKING:
    from urllib.parse import SplitResult

    from api import Host as APIHost
    from debug_archive import DebugArchive, PostgresSink
    from gvisor_sandbox import GVisorSandboxProvider
    from records import Records
    from runtime_runner import AgentRunner, AgentRuntime
    from sandbox import Sandbox
    from sealing import SealingKey
    from store import Store
    from web import ConnectionLimitedHTTPServer

import handover
import stats
from auth import Auth
from engine import Engine
from sandbox import KITS_AVAILABLE, declared_kits
from shapes import JSON, MailSender

# A test deployment's route: the request's parsed URL and, for a POST, its JSON object.
DevRoute = Callable[["SplitResult", JSON | None], object]
CLOCK_WORKERS = 4
# The image's commit: `git archive` writes it here (export-subst); a checkout has the placeholder.
COMMIT = Path(__file__).with_name("commit.txt")
# Longer than the last rerun backoff (8 min) and the ops feed's 5 paging minutes, so an outage that
# keeps failing runs stays down; one failure with no call after it stays in model_ok, not in ok.
MODEL_FAILURE_SECONDS = 15 * 60


def rss_mb() -> int:
    try:
        pages = int(Path("/proc/self/statm").read_text().split()[1])
        return pages * resource.getpagesize() >> 20
    except OSError:  # macOS has no /proc; ru_maxrss there is the peak, in bytes
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >> 20


def chain_answers(url: str) -> bool:
    """Whether a test chain's RPC returns its chain ID within a few seconds."""
    request = Request(
        url,
        data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=3) as response:
            return "result" in json.loads(response.read())
    except (OSError, HTTPException, ValueError, TypeError):
        return False


def template_bundle(root: Path, *, allow_children: bool = True) -> dict[str, str]:
    bundle = {"souk.py": (root / "souk.py").read_text()}
    if (root / "guide.md").is_file():
        bundle["guide.md"] = (root / "guide.md").read_text()
    for folder, suffix in (
        ("prompts", ".md"),
        ("contracts", ".json"),
        ("contracts", ".sol"),
        ("lib", ".py"),
        ("client", ""),
    ):
        for file in sorted((root / folder).rglob("*")):
            path = file.relative_to(root)
            if (
                file.is_file()
                and file.suffix == (suffix or file.suffix)
                and not any(p.startswith(".") or p == "__pycache__" for p in path.parts)
                and (
                    folder != "lib"
                    or (
                        len(path.parts) == 2
                        and file.stem.isidentifier()
                        and not file.stem.startswith("_")
                    )
                )
            ):
                bundle[path.as_posix()] = file.read_text()
    if allow_children and (root / "children").is_dir():
        for child_dir in sorted((root / "children").iterdir()):
            if (
                child_dir.is_dir()
                and not child_dir.name.startswith(".")
                and (child_dir / "souk.py").is_file()
            ):
                for rel, content in template_bundle(
                    child_dir, allow_children=False
                ).items():
                    bundle[f"children/{child_dir.name}/{rel}"] = content
    return bundle


SIZES: dict[str, object] = {"at": 0.0}


def system() -> dict[str, object]:
    """The CVM's kernel counters (/proc/stat, vmstat, meminfo and diskstats are not namespaced):
    CPU jiffies (user nice system idle iowait irq softirq steal), page faults and reclaim, where
    memory is (anonymous, shared as gVisor's sandboxes use, cache, slab),
    and each disk's sectors read and written and ms busy, to tell what starves dstack's guest
    agent during a handover's copies. The dstack kernel has no /proc/pressure."""
    vm = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
    mem = dict(
        line.split()[:2] for line in Path("/proc/meminfo").read_text().splitlines()
    )
    return {
        "cpu": [
            int(n) for n in Path("/proc/stat").read_text().split("\n")[0].split()[1:9]
        ],
        # Only with CONFIG_VM_EVENT_COUNTERS; health must answer either way.
        "vm": {
            k: int(v)
            for k, v in vm.items()
            if k in ("pgmajfault", "pgscan_direct", "pgscan_kswapd")
        },
        "mem_kb": {
            k: int(mem[k + ":"])
            for k in ("MemAvailable", "AnonPages", "Shmem", "Cached", "SUnreclaim")
            + ("Dirty", "Writeback")
        },
        "disks": {
            f[2]: [int(f[5]), int(f[9]), int(f[12])]
            for f in map(str.split, Path("/proc/diskstats").read_text().splitlines())
            if not f[2].startswith("loop") and (int(f[3]) or int(f[7]))
        },
    }


def cgroups(root: Path) -> dict[str, list[int]]:
    """The CVM's cgroups two levels down (Dev mounts its tree at root), a container's id replaced
    by its name: memory.current and memory.stat's anon, file and shmem in MB, cpu.stat's
    usage_usec, and io.stat's bytes written where the io controller is on."""
    ps = ["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"]
    # On the clock thread: a stalled daemon must not hold up every Souk's clock.
    lines = subprocess.run(
        ps, check=True, capture_output=True, text=True, timeout=5
    ).stdout
    names = dict(line.split() for line in lines.splitlines())
    found: dict[str, list[int]] = {}
    for group in [*root.glob("*"), *root.glob("*/*")]:
        if not (group / "memory.current").is_file():
            continue
        memory = dict(
            f.split() for f in (group / "memory.stat").read_text().splitlines()
        )
        cpu = dict(f.split() for f in (group / "cpu.stat").read_text().splitlines())
        io = group / "io.stat"
        path = re.sub(
            "[0-9a-f]{64}",
            lambda m: names.get(m[0], m[0][:12]),
            group.relative_to(root).as_posix(),
        )
        found[path] = [
            int((group / "memory.current").read_text()) >> 20,
            *(int(memory[k]) >> 20 for k in ("anon", "file", "shmem")),
            int(cpu["usage_usec"]),
            *(
                [sum(int(f[7:]) for f in io.read_text().split() if f[:7] == "wbytes=")]
                if io.is_file()
                else []
            ),
        ]
    if not found:
        raise RuntimeError(f"no cgroup v2 memory controller under {root}")
    return found


def database_bytes() -> dict[str, object]:
    """Each Postgres this host was given, and its database's size, read at most once a minute
    and off the health path's own checks: health is probed every second. A failed read is
    shown as its error."""
    if time.time() - cast(float, SIZES["at"]) > 60:
        import psycopg

        try:
            SIZES.update(read_sizes(), at=time.time())
        except (psycopg.Error, OSError) as error:
            SIZES.update(error=repr(error), at=time.time())
    return SIZES


def read_sizes() -> dict[str, object]:
    import psycopg

    sizes: dict[str, object] = {"error": None}
    for name, url in (
        ("runtime", "DATABASE_URL"),
        ("traces", "SOUK_TRACE_DATABASE_URL"),
    ):
        if url in os.environ:
            # A size read waits on a table's lock; health must not wait with it.
            with psycopg.connect(
                os.environ[url], connect_timeout=5, options="-c statement_timeout=2s"
            ) as db:
                row = db.execute(
                    "SELECT pg_database_size(current_database())"
                ).fetchone()
                sizes[name] = cast(tuple[int], row)[0]
                # The largest tables: total and index bytes, live and dead rows.
                sizes[name + "_tables"] = {
                    r[0]: r[1:]
                    for r in db.execute(
                        "SELECT relname, pg_total_relation_size(relid),"
                        " pg_indexes_size(relid), n_live_tup, n_dead_tup"
                        " FROM pg_stat_user_tables ORDER BY 2 DESC LIMIT 12"
                    )
                }
    return sizes


class Engines:
    """Each Souk's engine and runner, built on its first use. `souk in engines` says the Souk
    exists and its engine hasn't failed to build; `built` holds those built, None for a failure."""

    def __init__(self, host: "Host") -> None:
        self.host = host
        self.built: dict[str, Engine | None] = {}

    def __contains__(self, souk: str) -> bool:
        if souk in self.built:
            return self.built[souk] is not None
        return souk in self.host.store.instances()

    def __getitem__(self, souk: str) -> Engine:
        if (engine := self.get(souk)) is None:
            raise KeyError(souk)
        return engine

    def get(self, souk: str) -> Engine | None:
        host = self.host
        # Under the store's lock, which callers may already hold: one build per Souk.
        with host.store.lock:
            if souk not in self.built:
                instance = host.store.instances().get(souk)
                if instance is None:
                    return None
                try:
                    engine = Engine(
                        host.store,
                        souk,
                        sandbox=host.sandbox,
                        clock=host.clock,
                        auth=host.auth,
                        template=instance["template"],
                        deliver=False,
                    )
                except Exception:
                    # One Souk whose log can't be read must not keep every other one down.
                    logging.exception("Souk failed to load: %s", souk)
                    # A frozen store refuses recovery's writes: the build waits for the thaw.
                    if not host.store.frozen:
                        self.built[souk] = None
                    return None
                engine.on_end = host.touch
                engine.relay_deliver = host.deliver_relay
                engine.relay_spawn = host.spawn_relay
                engine.on_activate_model_key = lambda m, k, sid=souk: (
                    host.activate_model_key(sid, m, k)
                )
                host.runners[souk] = host.runner_factory(engine)
                self.built[souk] = engine
                # Its clock visit delivers what waits, outside the store's lock.
                host.touch(souk)
            return self.built[souk]


class Host:
    # The enclave's sealing key (sealing.py); None outside a CVM, where nothing is sealed.
    sealing: "SealingKey | None" = None
    # Signed change records (records.py); None outside a CVM.
    records: "Records | None" = None
    # The sealed store copy this host started from (pg_backup.restore_store), or None.
    restored_from: dict[str, int] | None = None
    last_run_at: float | None
    clock_inflight: set[str]
    touched: set[str]
    # Popped with None when it is empty.
    runnable: dict[str | None, None]
    wake_at: dict[str, float]
    ticked: float | None
    slot: Callable[[], AbstractContextManager[object]]
    runners: "dict[str, AgentRunner]"
    folder_templates: dict[str, dict[str, str]]
    dev_routes: dict[tuple[str, str], DevRoute]
    engines: "Engines"
    noticed: dict[str, int]
    stats_minute: int | None
    cgroup_root: Path | None
    retire_hour: int | None
    pool_tick: int | None
    pool_line: str | None

    def activate_model_key(self, souk: str, model: str, key: str) -> None:
        if self.models is not None:
            self.models.set_model_key(souk, model, key)

    def _init_operator_config(self) -> None:
        self.eval_clock_token = os.environ.get("SOUK_EVAL_CLOCK_TOKEN", "")
        self.operator_token_sha256 = os.environ.get("SOUK_OPERATOR_TOKEN_SHA256", "")
        # open: the token reads every Souk (Dev). consent: only Souks whose debug_read grant
        # is live, each read recorded for their members.
        self.operator_read = os.environ.get("SOUK_OPERATOR_READ", "consent")
        if self.operator_read not in ("open", "consent"):
            raise ValueError("SOUK_OPERATOR_READ must be open or consent")
        # The release scripts refuse this too; the host is the last place a wrong value stops.
        if self.operator_read == "open" and self.environment not in {"dev", "preview"}:
            raise ValueError(
                "SOUK_OPERATOR_READ=open is allowed only on Dev and previews"
            )
        # Hashes of the tokens that read /api/operator/stats, and nothing else.
        self.stats_token_sha256 = os.environ.get("SOUK_STATS_TOKEN_SHA256", "")
        # Hashes of non-reading operational tokens (/api/operator/network-invites and handover only).
        self.ops_token_sha256 = os.environ.get("SOUK_OPS_TOKEN_SHA256", "")
        # The model router, whose counts the stats and health flags read once a minute.
        self.model_router = os.environ.get("SOUK_MODEL_ROUTER", "")
        # Dev only: the CVM's cgroup tree, read-only, for each service's memory and CPU.
        root = os.environ.get("SOUK_CGROUP_ROOT")
        self.cgroup_root = Path(root) if root else None

    def _init_dev_routes(self) -> None:
        self.dev_routes = {}
        if not self.test_deployment:
            return
        # A POST route's body is the request's JSON object.
        self.dev_routes["POST", "/api/dev/clock"] = lambda _path, body: (
            self.advance_clock(cast(JSON, body)["advance"])
        )
        # A page only this host serves, for the journey that fetches through the browser CVM.
        self.dev_routes["GET", "/api/dev/web-fetch/"] = lambda path, _body: (
            hashlib.sha256(path.path.rsplit("/", 1)[1].encode()).hexdigest().encode()
        )
        # Stand-ins for the outside services kits reach, for any program to use here.
        for kit in KITS_AVAILABLE:
            module = importlib.import_module("souk_" + kit)
            if hasattr(module, "dev_routes"):
                self.dev_routes.update(module.dev_routes(self))

    def __init__(
        self,
        store: "Store",
        templates: str | PathLike[str] | None,
        runner_factory: "Callable[[Engine], AgentRunner]",
        *,
        sandbox: "Sandbox | None" = None,
        pool: "GVisorSandboxProvider | None" = None,
        sender: MailSender | None = None,
        environment: str | None = None,
        traces: "PostgresSink | None" = None,
        models: "AgentRuntime | None" = None,
        archive: "DebugArchive | None" = None,
        concurrency: int = 1,
        interval: float = 1,
        clock: Callable[[], float] = time.time,
        waking: "Future[set[str]] | None" = None,
    ):
        self.store = store
        # For the health route: when this process started and its last run finished.
        self.started_at, self.last_run_at = time.time(), None
        self.environment = environment or os.environ.get("SOUK_ENV", "prod")
        self.origin = os.environ.get("SOUK_PUBLIC_ORIGIN", "").rstrip("/")
        # Stored, because Anvil keeps its time when this process restarts.
        self.clock_offset = store.clock_offset()
        self.clock_lock = Lock()
        self.clock_pool = ThreadPoolExecutor(
            max_workers=CLOCK_WORKERS, thread_name_prefix="souk-clock"
        )
        # One thread for notice mail, so a slow relay never holds up a Souk's clock.
        self.mailer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="souk-mail")
        self.clock_inflight = set()
        self.clock_inflight_lock = Lock()
        self.clock = lambda: clock() + self.clock_offset
        # The loops visit only Souks with something to do. A Souk whose log grew, or whose
        # visit didn't finish, is in touched for the clock and runnable for the workers;
        # wake_at holds when each Souk's next timer, deadline, notice or cron slot comes due.
        self.due_lock = Lock()
        self.touched, self.runnable, self.wake_at = set(), {}, {}
        # The clock pass before this one, for Souks it passed over.
        self.ticked = None
        store.touch = self.touch
        # The operator endpoint's saved traces, and the SHA-256 of the token that reads them.
        self.traces = traces
        # Where a driven run's record goes, as a model run's does through its runner.
        self.archive = archive
        self._init_operator_config()
        self.runner_factory, self.sandbox = runner_factory, sandbox
        # Holds each Souk's own model keys (the runtime); None where no runtime runs Amins.
        self.models = models
        # The gVisor provider; None on E2B, whose sandboxes the host can't see.
        self.pool = pool
        # Started with a handover pending (serve.py); a cancel then restarts it.
        self.booted_frozen = False
        # POSTs admitted past the freeze check and still running; a freeze waits for them.
        self.requests = Condition()
        self.in_flight = 0
        # The new CVM whose freeze is draining, if any.
        self.draining: str | None = None
        # Where a handover's sending stands on this host (handover.sending), shown in health.
        self.handover: str | None = None
        # When each of those stages began, for Dev's health.
        self.handover_times: dict[str, float] = {}
        # When this host's start reached each step, and first answered healthy, for Dev's health.
        self.boot_times: dict[str, float] = {}
        # The new CVM this host is handing over to, from the release's request until a cancel.
        self.handing: str | None = None
        # Held around each run_next: with no sandbox room the worker waits and the run stays queued.
        self.slot = pool.slot if pool else nullcontext
        self.runners = {}
        # A checkout's templates folder, read at start (tests, previews, local hosts); None
        # in a CVM, whose image holds no program and whose templates an operator publishes.
        self.folder_templates = (
            {
                path.parent.name: template_bundle(path.parent)
                for path in sorted(Path(templates).glob("*/souk.py"))
            }
            if templates
            else {}
        )
        self.auth = Auth(
            store, sender=sender, environment=self.environment, clock=self.clock
        )
        self.engines = Engines(self)
        self._init_dev_routes()
        self._boot_workers(store, waking, interval, concurrency)

    def _boot_workers(
        self,
        store: "Store",
        waking: "Future[set[str]] | None",
        interval: float,
        concurrency: int,
    ) -> None:
        # When the start reached each step, for Dev's health.
        self.boot_times["kits"] = round(time.time(), 1)
        # Only Souks with work are looked at; the others' engines wait for their first use. A
        # start queries them beside the runtime's start (serve.py).
        souks = waking.result() if waking else store.host.waking()
        for id in souks:
            self.touch(id)
        self.boot_times["engines"] = round(time.time(), 1)
        self.boot_times[f"waking {len(souks)}"] = self.boot_times["engines"]
        # The last event each Souk's notices looked at: a restart mails nothing from before.
        self.noticed = store.host.heads()
        self.interval = interval
        self.stats_minute = self.pool_tick = self.pool_line = None
        # Not at start: serve.py sets the records and the freeze after this returns.
        self.retire_hour = int(time.monotonic() // 3600)
        self.wake, self.stopped = Event(), Event()
        self.workers = [
            Thread(target=self._work, name="souk-agent", daemon=True)
            for _ in range(concurrency)
        ]
        self.advancer = Thread(target=self._advance, name="souk-clock", daemon=True)
        for worker in self.workers:
            worker.start()
        self.advancer.start()

    @property
    def test_deployment(self) -> bool:
        return self.environment in {"dev", "staging", "preview"}

    @property
    def has_chain(self) -> bool:
        """Whether a template it offers settles on a chain."""
        return any(
            "chain" in declared_kits(bundle["souk.py"])
            for bundle in self.offered_templates().values()
        )

    @property
    def templates(self) -> dict[str, dict[str, str]]:
        """Each template name's bundle: the folder's, replaced by one an operator published."""
        published = {
            row["name"]: json.loads(row["bundle"])
            for row in self.store.db.execute(
                "SELECT name, bundle FROM templates WHERE bundle IS NOT NULL"
            )
        }
        return self.folder_templates | published

    def offered_templates(self) -> dict[str, dict[str, str]]:
        """The templates this host lists and shows: those whose kits can run here, such as
        a chain template naming the test chain only on Dev and Staging."""
        return {
            name: bundle
            for name, bundle in self.templates.items()
            if not self.unmet(bundle["souk.py"])
        }

    def unmet(self, source: str) -> str | None:
        """Why a program's kits can't run on this host, or None."""
        for kit in declared_kits(source):
            module = importlib.import_module("souk_" + kit)
            unmet: Callable[..., str | None] = getattr(module, "unmet", lambda *_: None)
            if why := unmet(source, self.environment):
                return why
        return None

    def finish_ending(self, engine: Engine) -> None:
        """An allowed delete waiting on a run; api.Host removes the Souk."""
        raise NotImplementedError

    def spawn_relay(
        self,
        from_souk: str,
        from_revision: str,
        call_id: str,
        *,
        name: str,
        prefix: str,
        ref: str,
        admit: Mapping[str, Sequence[str]],
        payload: JSON,
        listed: bool,
        at: float,
    ) -> JSON:
        """Spawn a child Souk from an embedded bundle prefix; api.Host implements it."""
        raise NotImplementedError

    def _parent_of(self, souk: str) -> str | None:
        launch = self.store.row("souks", souk, "launch") or {}
        parent = launch.get("parent_souk")
        return parent if isinstance(parent, str) and parent else None

    def _relay_peer_allowed(
        self, from_souk: str, to_souk: str, peers: tuple[str, ...] | None
    ) -> bool:
        if peers is None:
            return True
        if from_souk in peers:
            return True
        if "@parent" in peers and self._parent_of(to_souk) == from_souk:
            return True
        return "@children" in peers and self._parent_of(from_souk) == to_souk

    def _relay_files(
        self,
        from_souk: str,
        to_souk: str,
        files: Sequence[Mapping[str, object]],
    ) -> list[dict[str, object]]:
        import views

        out: list[dict[str, object]] = []
        for ref in files:
            resolved = views.attachment(
                self.store, from_souk, ref.get("message_id"), ref.get("file_index")
            )
            if "upload_id" in resolved:
                out.append(
                    self.store.blobs.grant_to_souk(
                        str(resolved["upload_id"]),
                        to_souk=to_souk,
                        owner=f"relay:{from_souk}",
                    )
                )
            else:
                if self.store.is_ephemeral(from_souk):
                    raise ValueError("cannot grant an ephemeral upload to another Souk")
                out.append(
                    {
                        "filename": str(resolved["filename"]),
                        "mime_type": str(resolved["mime_type"]),
                        "data_base64": str(resolved["data_base64"]),
                    }
                )
        return out

    def deliver_relay(
        self,
        from_souk: str,
        from_revision: str,
        seq: str,
        to_souk: str,
        kind: str,
        ref: str,
        payload: JSON,
        depth: int,
        at: float,
        *,
        files: Sequence[Mapping[str, object]] = (),
        target_revision: str | None = None,
        target_ephemeral: bool | None = None,
    ) -> JSON:
        """Deliver an opt-in relay Input (and optional zero-copy file grants) to another Souk."""
        from souk_relay import MAX_RELAY_HOPS, REFUSED, peers_of

        if to_souk == "@parent":
            parent = self._parent_of(from_souk)
            if parent is None:
                raise ValueError(REFUSED)
            to_souk = parent
        if to_souk == from_souk:
            raise ValueError("cannot relay to self")
        if depth > MAX_RELAY_HOPS:
            raise ValueError("relay depth limit reached")
        target = self.engines.get(to_souk)
        if target is None:
            raise ValueError(REFUSED)
        target_rev, target_source = target.program()
        if "relay" not in declared_kits(target_source):
            raise ValueError(REFUSED)
        if not self._relay_peer_allowed(from_souk, to_souk, peers_of(target_source)):
            raise ValueError(REFUSED)
        if target_revision is not None and target_rev != target_revision:
            raise ValueError("target souk revision mismatch")
        if (
            target_ephemeral is not None
            and self.store.is_ephemeral(to_souk) != target_ephemeral
        ):
            raise ValueError("target souk ephemeral mode mismatch")
        relayed_files = self._relay_files(from_souk, to_souk, files) if files else []
        data: JSON = {
            "from_souk": from_souk,
            "from_revision": from_revision,
            "seq": seq,
            "kind": kind,
            "ref": ref,
            "depth": depth,
            "payload": payload,
        }
        target.enqueue_relay(data, at, files=relayed_files)
        self.touch(to_souk)
        self.wake.set()
        return {
            "delivered": True,
            "to_souk": to_souk,
            "kind": kind,
            "ref": ref,
            "file_count": len(relayed_files),
        }

    def retire_journeys(self) -> None:
        """Dev: a failed journey's idle Souks; api.Host removes them."""
        raise NotImplementedError

    def touch(self, souk: str) -> None:
        with self.due_lock:
            self.touched.add(souk)
            # A dict keeps arrival order: workers take the Souk that has waited longest.
            self.runnable.setdefault(souk)

    def _work(self) -> None:
        idle = 0
        while not self.stopped.is_set():
            self.wake.clear()
            # One run, then the Souk goes to the back: a busy Souk can't hold up the others,
            # and one that came in while others ran isn't passed over by later arrivals.
            # Taken before the attempt, so a run queued during it brings the Souk back.
            with self.due_lock:
                souk = next(iter(self.runnable), None)
                waiting = len(self.runnable)
                self.runnable.pop(souk, None)
            ran = False
            if souk is not None:
                try:
                    if engine := self.engines.get(souk):
                        ran = self._run_one(engine)
                except Exception:
                    logging.exception("Souk worker failed: %s", souk)
                    self.touch(souk)
            # Nothing ran through a whole turn of the queue: wait for an event or a backoff.
            idle = 0 if ran else idle + 1
            if idle >= waiting:
                idle = 0
                self.wake.wait(self.interval)

    def _run_one(self, engine: Engine) -> bool:
        ran = False
        with self.slot():
            # A Souk deleted since it was taken has no runner.
            runner = self.runners.get(engine.souk)
            if runner and not self.stopped.is_set():
                ran = engine.run_next(runner)
                if ran:
                    self.last_run_at = time.time()
                # A queued run can come due with no new event: its retry's backoff ends.
                if ran or engine.queued():
                    with self.due_lock:
                        self.runnable.setdefault(engine.souk)
        return bool(ran)

    def _due(self, now: float) -> set[str]:
        with self.due_lock:
            return self.touched | {s for s, at in self.wake_at.items() if at <= now}

    def _advance(self) -> None:
        while not self.stopped.is_set():
            with self.clock_lock:
                now = self.clock()
                since, self.ticked = self.ticked, now
            for souk in self._due(now):
                with self.clock_inflight_lock:
                    # Still due on the next pass.
                    if souk in self.clock_inflight:
                        continue
                    self.clock_inflight.add(souk)
                self.clock_pool.submit(self._advance_one, souk, now, since)
            try:
                self.mail_notices()
                self.report_stats()
                self.report_pool()
                self.retire_journeys()
            except Exception:
                # Notices and reporting read rows: one bad row must not stop the clock.
                logging.exception("Souk host reporting failed")
            self.stopped.wait(self.interval)

    def _advance_one(self, souk: str, now: float, since: float | None) -> None:
        try:
            # Built here, off the due lock that a transaction's touch takes.
            engine = self.engines.get(souk)
            if engine is None:
                with self.due_lock:
                    self.touched.discard(souk)
                    self.wake_at.pop(souk, None)
            # Busy Souks wait for the next pass, without tying up a clock worker.
            elif engine.delivery_lock.acquire(blocking=False):
                try:
                    self._visit(engine, now, since)
                finally:
                    engine.delivery_lock.release()
        except Exception:
            logging.exception("Souk advancement failed: %s", souk)
        finally:
            with self.clock_inflight_lock:
                self.clock_inflight.remove(souk)

    def _visit(self, engine: Engine, now: float, since: float | None) -> None:
        """One Souk's clock work, under its delivery lock, then when it next has any."""
        # A Souk deleted since this pass began must not write to its log again.
        if self.engines.built.get(engine.souk) is not engine:
            return
        # Before the work, so whatever is logged during it brings the clock back.
        with self.due_lock:
            self.touched.discard(engine.souk)
        if engine.store.row("souks", engine.souk, "ending"):
            self.finish_ending(engine)
            return
        done = False
        try:
            engine.advance(now, since)
            wake = engine.next_wake(now)
            done = True
        finally:
            if not done:
                self.touch(engine.souk)
        with self.due_lock:
            if wake is None:
                self.wake_at.pop(engine.souk, None)
            else:
                self.wake_at[engine.souk] = wake
        self.notice(engine)

    def notice(self, engine: Engine) -> None:
        """Marks the opted-in members a card or reply since the last visit is for as
        waiting; mail_notices mails them later."""
        since = self.noticed.get(engine.souk, 0)
        # Under the store's lock, so no other thread's open transaction is read.
        with engine.store.lock:
            head = engine.head_seq()
            rows = engine.scoped.execute(
                "SELECT kind, payload FROM events WHERE souk=? AND seq>? AND seq<=? AND"
                " (kind='Output' OR (kind='State' AND"
                " json_extract(payload, '$.table')='questions'))",
                (since, head),
            ).fetchall()
        people: set[str] = set()
        for row in rows:
            payload = json.loads(row["payload"])
            body = payload.get("body", {})
            if row["kind"] == "Output":
                people.update(payload.get("recipients", ()))
            elif not body.get("answers") and not body.get("expired"):
                people.update(body.get("members", ()))
        self.noticed[engine.souk] = max(since, head or 0)
        if people and self.origin:
            self.auth.mark_waiting(people)

    def mail_notices(self) -> None:
        if self.origin and (due := self.auth.due_notices(self.origin)):
            self.mailer.submit(self.auth.send_notices, due)

    def report_stats(self) -> None:
        # Enough to see an out-of-memory coming.
        minute = int(time.monotonic() // 60)
        if minute == self.stats_minute:
            return
        self.stats_minute = minute
        with self.store.lock:
            rows = sum(map(len, self.store.decoded.values()))
        logging.info(
            "souk_host_stats engines=%d decoded_rows=%d rss_mb=%d longest_lock_ms=%d",
            len(self.engines.built),
            rows,
            rss_mb(),
            self.store.lock.take_longest() * 1000,
        )
        if self.model_router:
            # A router that doesn't answer leaves model_stats_at stale; pool reporting goes on.
            try:
                stats.poll_router(self.model_router)
            except (OSError, HTTPException, ValueError, KeyError, TypeError):
                logging.exception("souk_model_stats_unread")
        if self.cgroup_root:
            line = json.dumps(cgroups(self.cgroup_root), separators=(",", ":"))
            logging.info("souk_cgroup_stats %s", line)

    def report_pool(self) -> None:
        tick = int(time.monotonic() // 5)
        if tick == self.pool_tick:
            return
        self.pool_tick = tick
        counts = self.store.host.run_counts()
        line = f"souk_pool queued={counts.get('queued', 0)} active={counts.get('active', 0)}"
        if self.pool is not None:
            sandboxes = self.pool.counts()
            # Live sandboxes, not active runs: a run that never opens one needs no replica.
            self.pool.demand = counts.get("queued", 0) + sum(sandboxes.values())
            line += " sandboxes=" + ",".join(f"{n}:{c}" for n, c in sandboxes.items())
            if self.pool.autoscaler is not None:
                # Each CVM's record: its id, state and timers (sandbox_pool.Autoscaler).
                cvms = cast(
                    "dict[str, Mapping[str, object]]", self.pool.autoscaler.cvms
                )
                states = [c["state"] for c in list(cvms.values())]
                stopped = states.count("stopped")
                line += f" cvms={len(states) - stopped} stopped={stopped}"
        # Only changes, so an idle host doesn't push crash context out of the capture.
        if line != self.pool_line:
            self.pool_line = line
            logging.info(line)

    @contextmanager
    def admitted(self) -> Iterator[bool]:
        """Whether a POST may run: not while a freeze drains or holds. A freeze waits for those
        admitted, so a write in flight finishes with its answer instead of meeting the read-only
        store halfway and leaving the member a gateway 502 (26 Nov, 08:41 and 11:02)."""
        with self.requests:
            admit = not (self.frozen or self.draining)
            self.in_flight += admit
        try:
            yield admit
        finally:
            with self.requests:
                self.in_flight -= admit
                self.requests.notify_all()

    def drain(self, instance: str, seconds: float = 60) -> None:
        """Refuses new POSTs and waits for those admitted; a POST that outlasts `seconds` fails
        the freeze instead of holding every write."""
        with self.requests:
            self.draining = instance
            if not self.requests.wait_for(lambda: not self.in_flight, seconds):
                raise TimeoutError(f"{self.in_flight} requests still running")

    def undrain(self, instance: str | None = None) -> None:
        """Admits POSTs again unless another freeze has begun draining since."""
        with self.requests:
            if instance is None or self.draining == instance:
                self.draining = None
            self.requests.notify_all()

    @property
    def frozen(self) -> bool:
        """A release's handover has frozen the store: no write is accepted (handover.py)."""
        return self.auth.frozen

    @frozen.setter
    def frozen(self, value: bool) -> None:
        # A frozen host backs up nothing and scales nothing: the new CVM owns both.
        self.auth.frozen = self.store.frozen = value
        if self.pool is not None and self.pool.autoscaler is not None:
            self.pool.autoscaler.paused = value

    def health(self) -> JSON:
        """Public: booleans, times, counts and the autoscaler's last error, so an outside check can say
        what is down."""
        now = time.time()
        commit = COMMIT.read_text().strip() if COMMIT.is_file() else ""
        try:
            active = self.store.host.active_runs()
            database = True
        except (sqlite3.Error, OSError):
            logging.exception("Souk health: the database didn't answer")
            active, database = None, False
        # The runtime's last model call: whether it went through, and when.
        model: Mapping[str, float] = getattr(self.models, "provider_call", None) or {}
        # The Dev/Staging test chain; every other chain is a program's own, not the host's.
        test_chain = os.environ.get("SOUK_TEST_CHAIN_RPC")
        chain = (
            chain_answers(test_chain) if self.test_deployment and test_chain else None
        )
        # Workers past the sandbox room wait for a slot, so they are not usable slots.
        slots = len(self.workers)
        if self.pool is not None:
            slots = min(slots, self.pool.capacity())
        scaler = self.pool and self.pool.autoscaler
        fields: JSON = dict(
            commit=commit if commit and not commit.startswith("$") else None,
            environment=self.environment,
            started_at=self.started_at,
            frozen=self.frozen,
            handover=self.handover,
            # Dev only: what a handover copies, when its steps and this host's start ran, and the
            # kernel's counters.
            database_bytes=database_bytes() if self.environment == "dev" else None,
            handover_times=handover.times(self) if self.environment == "dev" else None,
            system=system() if self.environment == "dev" else None,
            uptime_seconds=int(now - self.started_at),
            database=database,
            model_ok=model.get("ok"),
            model_at=model.get("at"),
            chain=chain,
            run_slots=slots,
            run_slots_free=None if active is None else max(0, slots - active),
            sandbox_pool_error=scaler.error if scaler else None,
            last_run_at=self.last_run_at,
            # Public: which backup the store came from, so a restore of an older copy shows.
            restored_from=self.restored_from,
            # Public: the certificate a browser CVM's CLIENT_CERTS must list for this host.
            browser_client_cert=getattr(
                sys.modules.get("browser_fetch"), "CLIENT_CERT", None
            ),
            # Public: the pinned browser CVM and when a fetch through it last succeeded.
            browser_fetch_ok=getattr(sys.modules.get("browser_fetch"), "LAST_OK", None),
            # Public: the kind of the last failed fetch and when, never its URL.
            browser_fetch_failed=getattr(
                sys.modules.get("browser_fetch"), "LAST_FAILED", None
            ),
            # Public: the certificate a sandbox CVM's compose must pin for this host.
            sandbox_client_cert=getattr(
                sys.modules.get("gvisor_sandbox"), "CLIENT_CERT", None
            ),
        )
        health = fields | stats.health(bool(self.model_router))
        health["ok"] = (
            database
            and not (
                model.get("ok") is False and now - model["at"] < MODEL_FAILURE_SECONDS
            )
            and chain is not False
            and health["sandbox_pool_error"] is None
        )
        if "healthy" not in self.boot_times:
            # What a starting host waited on, until it first answered healthy.
            unmet = [
                name
                for name, met in (
                    ("database", database),
                    ("model", model.get("ok") is not False),
                    ("chain", chain is not False),
                    ("sandbox_pool", health["sandbox_pool_error"] is None),
                )
                if not met
            ]
            key = "healthy" if health["ok"] else "waiting on " + ",".join(unmet)
            # The first time each was seen; under the marks' lock, as web.py's marks are.
            with handover.MARKS:
                self.boot_times = {key: round(now, 1)} | self.boot_times
        return health

    def advance_clock(
        self, seconds: object, *, before: Callable[[int], object] | None = None
    ) -> dict[str, float]:
        if type(seconds) is not int or seconds < 0:
            raise ValueError("advance must be a nonnegative whole number of seconds")
        with self.clock_lock:
            _ = self.clock() + seconds  # Reject overflow before moving external clocks.
            if before:
                before(seconds)
            self.clock_offset += seconds
            self.store.set_clock_offset(self.clock_offset)
            now = self.clock()
            if seconds:
                since, self.ticked = self.ticked, now
                for souk in self._due(now):
                    if engine := self.engines.get(souk):
                        with engine.delivery_lock:
                            self._visit(engine, now, since)
                self.mail_notices()
                self.wake.set()
            return {"now": now}

    def close(self) -> None:
        self.stopped.set()
        self.wake.set()
        for worker in self.workers:
            worker.join()
        self.advancer.join()
        self.clock_pool.shutdown()
        self.mailer.shutdown()

    def server(
        self, address: tuple[str, int] = ("127.0.0.1", 0)
    ) -> "ConnectionLimitedHTTPServer":
        from web import ConnectionLimitedHTTPServer, Handler

        server = ConnectionLimitedHTTPServer(address, Handler)
        server.host = cast("APIHost", self)
        return server
