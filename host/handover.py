"""A release's handover (ADR 0016): the old CVM (A) copies its Postgres databases, store and
certificates to the new one (B) while it still serves. B starts on them, databases as standbys and
its host short of the store, and says it is ready; A freezes and seals what changed since (the
databases' WAL, the store's pages, Anvil) into the operations bucket; B replays exactly that,
takes the handover with a conditional write, promotes and places the store. Every object is put once, never overwritten, and the one
`decision` object says which of B's `taken` and A's `cancelled` won; both obey it."""

import gzip
import hashlib
import importlib
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Collection, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from functools import cache
from http.client import HTTPException
from io import BytesIO
from pathlib import Path
from threading import Lock, Thread, Timer
from typing import TYPE_CHECKING, Any, BinaryIO, cast
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pg_backup

if TYPE_CHECKING:
    from store import Store

    from host import Host


def key() -> bytes:
    return pg_backup.backup_key("souk/handover/v1", b"souk handover")


def data() -> Path:
    return Path(os.environ["SOUK_DATA"])


def spool() -> Path:
    return Path(os.environ.get("SOUK_HANDOVER_SPOOL", "/spool/handover"))


def tls() -> Path:
    return Path(os.environ.get("SOUK_HANDOVER_TLS", "/etc/letsencrypt"))


def ingress() -> Path:
    """Shared with the ingress: `close` ends A's listening, `standby` holds B's."""
    return Path(os.environ.get("SOUK_HANDOVER_INGRESS", "/handover-ingress"))


def boot_id() -> str:
    """This kernel boot's, the same in every container: a signal from before a reset of the CVM
    is not this boot's."""
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def pgdata() -> Path:
    """On B: each database's data directory, by name, before its Postgres starts."""
    return Path(os.environ.get("SOUK_HANDOVER_PGDATA", "/pg"))


def put(
    client: Any, bucket: str, sealing: bytes, instance: str, name: str, source: BinaryIO
) -> str:
    """Seals `source` to handover/<instance>/<name>, puts it once, returns the sealed bytes' sha256."""
    object_key = f"handover/{instance}/{name}"
    # The spool is a volume: a database's copy can outgrow the tmpfs /tmp.
    with tempfile.TemporaryFile(dir=spool()) as sealed:
        pg_backup.seal(source, sealed, sealing, {"object": object_key})
        sealed.seek(0)
        digest = hashlib.file_digest(sealed, "sha256").hexdigest()
        sealed.seek(0)
        client.put_object(Bucket=bucket, Key=object_key, Body=sealed, IfNoneMatch="*")
    return digest


def get(
    client: Any,
    bucket: str,
    sealing: bytes,
    instance: str,
    name: str,
    out: BinaryIO,
    digest: str | None = None,
) -> str | None:
    """Opens handover/<instance>/<name> into `out` and returns the sealed bytes' sha256; None if
    it isn't there yet."""
    object_key = f"handover/{instance}/{name}"
    try:
        body = client.get_object(Bucket=bucket, Key=object_key)["Body"]
    except client.exceptions.NoSuchKey:
        return None
    with tempfile.TemporaryFile(dir=spool()) as sealed:
        while chunk := body.read(pg_backup.CHUNK):
            sealed.write(chunk)
        sealed.seek(0)
        found = hashlib.file_digest(sealed, "sha256").hexdigest()
        if digest and found != digest:
            raise ValueError(f"{object_key} does not match its recorded hash")
        sealed.seek(0)
        pg_backup.open_sealed(sealed, out, sealing, object_key)
    return found


def decide(
    client: Any, bucket: str, sealing: bytes, instance: str, outcome: str
) -> str:
    """Creates the decision unless one exists, then returns the one stored."""
    try:
        put(client, bucket, sealing, instance, "decision", BytesIO(outcome.encode()))
    except client.exceptions.ClientError as error:
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if error.response["Error"]["Code"] != "PreconditionFailed" and status != 412:
            raise
    stored = BytesIO()
    if not get(client, bucket, sealing, instance, "decision", stored):
        raise RuntimeError("the decision is missing after it was created")
    return stored.getvalue().decode()


def put_once(
    client: Any, bucket: str, sealing: bytes, instance: str, name: str, source: BinaryIO
) -> None:
    """B's own signals: a reboot of the same instance says them again."""
    try:
        put(client, bucket, sealing, instance, name, source)
    except client.exceptions.ClientError as error:
        if error.response["Error"]["Code"] != "PreconditionFailed":
            raise


def announce(client: Any, bucket: str, sealing: bytes, instance: str) -> None:
    """B says it waits. Its id is known only inside it until its boot finishes, which is after
    the handover, so the release can't name it to A."""
    put_once(client, bucket, sealing, instance, "request", BytesIO(instance.encode()))


def waiting(client: Any, bucket: str, instance: str) -> None:
    """Raises unless `instance` asked for a handover and has none yet. A request left by a
    cancelled handover's CVM is never answered: an earlier version froze for the one request it
    found, which was such a stale one, and the new CVM waited for nothing (25 Nov)."""
    keys = {
        o["Key"]
        for o in client.list_objects_v2(
            Bucket=bucket, Prefix=f"handover/{instance}/"
        ).get("Contents", [])
    }
    if f"handover/{instance}/request" not in keys:
        raise ValueError(f"{instance} has not asked for a handover")
    if f"handover/{instance}/final" in keys:
        raise ValueError(f"{instance} already has a handover")


def answered(host: "Host | None", marker: str, instance: str, seconds: int) -> None:
    """Waits for the compose's handover-copy service to name this instance in `marker`."""
    # A tenth of a second: the WAL's request waits here inside the write freeze.
    for _ in range(seconds * 10):
        done = spool() / marker
        if done.exists() and done.read_text() == instance:
            return
        cancelled(host, instance)
        time.sleep(0.1)
    raise TimeoutError(f"handover-copy wrote no {marker} within {seconds} s")


def request(name: str, instance: str) -> None:
    """Asks handover-copy, naming the new CVM."""
    spool().mkdir(parents=True, exist_ok=True)
    # Whole or absent: handover-copy acts on the file's existence and reads the name from it.
    (spool() / f"{name}.tmp").write_text(instance)
    (spool() / f"{name}.tmp").replace(spool() / name)


def ask(
    host: "Host | None", name: str, marker: str, instance: str, seconds: int
) -> None:
    request(name, instance)
    answered(host, marker, instance, seconds)


def cancelled(host: "Host | None", instance: str) -> None:
    """A cancel ends A's sending wherever it is; a later handover doesn't revive this one."""
    if host is not None and host.handing != instance:
        raise RuntimeError("the handover was cancelled")


def databases(copies: Path) -> list[str]:
    """The databases handover-copy copied, by name."""
    return sorted(p.name.removeprefix("base-") for p in copies.glob("base-*"))


def anvil_state() -> bytes:
    request = Request(
        os.environ["SOUK_TEST_CHAIN_RPC"],
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "anvil_dumpState"}).encode(),
        {"Content-Type": "application/json"},
    )
    with urlopen(request, timeout=120) as response:
        return json.load(response)["result"].encode()


def begin(host: "Host", instance: str) -> None:
    """On A: starts handing over to `instance`, the new CVM the release names, once it has asked.
    A serves while its databases are copied and freezes only once B is ready."""
    from debug_archive import s3_client

    if not re.fullmatch(r"[0-9a-f]{40}", instance):
        raise ValueError("instance must be a dstack instance id")
    waiting(s3_client(), os.environ["OPERATION_BUCKET"], instance)
    with host.store.lock:
        host.handing, host.handover = instance, "copying databases"
        host.handover_times = {"copying databases": round(time.time(), 1)}
    Thread(target=sending, args=(host, instance), daemon=True).start()


def freeze(host: "Host", instance: str) -> None:
    # New writes wait outside (503, not applied) while those already running finish.
    stage(host, "draining")
    try:
        host.drain(instance)
        mark(host, "drained")
        # Under the lock, so a cancel finds either an unfrozen host or a frozen one, never between.
        with host.store.lock:
            cancelled(host, instance)
            marker = data() / "handover.json"
            with marker.open("w") as out:
                out.write(json.dumps({"instance": instance}))
                out.flush()
                os.fsync(out.fileno())
            # The directory too: a cancel after a crash must find the marker, not "no handover".
            directory = os.open(data(), os.O_RDONLY)
            os.fsync(directory)
            os.close(directory)
            host.frozen = True
            host.store.db.execute("PRAGMA query_only=ON")
            # The dump service's hourly copies stop while this file exists.
            (spool() / "frozen").touch()
    finally:
        # Frozen now refuses them, or a cancel let them in again.
        host.undrain(instance)


def send(host: "Host", instance: str) -> dict[str, object]:
    """On A: the databases' copies while serving; once B is ready, the freeze, then the
    rest (the WAL since the copies, the store's pages, Anvil), then watch for the decision."""
    from debug_archive import s3_client

    client, bucket, sealing = s3_client(), os.environ["OPERATION_BUCKET"], key()
    started = time.monotonic()
    # handover-copy writes everything for this instance into its own directory.
    copies = spool() / instance
    ask(host, "base-request", "copied", instance, 3600)
    stage(host, "putting the copies")
    bases, names = {}, databases(copies)
    for db in names:
        for name, file in (
            (f"{db}-base", "base.tar.gz"),
            (f"{db}-base-wal", "pg_wal.tar.gz"),
        ):
            with (copies / f"base-{db}" / file).open("rb") as source:
                bases[name] = put(client, bucket, sealing, instance, name, source)
        shutil.rmtree(copies / f"base-{db}")
    # The certificates too: B's ingress starts with them, its host still waiting.
    with (copies / "tls").open("rb") as source:
        bases["tls"] = put(client, bucket, sealing, instance, "tls", source)
    (copies / "tls").unlink()
    stage(host, "copying the store")
    # The store too, while serving: at the freeze only its changed pages go.
    # Kept until the freeze, which compares the live file with it.
    base = data() / "handover-store-base"
    base.unlink(missing_ok=True)
    # Under the store's lock (Connection.backup takes it): writes wait a few seconds.
    host.store.db.backup(base)
    # So that the freeze hashes only the blocks that changed since.
    known = block_digests(base)
    with base.open("rb") as source:
        bases["store-base"] = put(
            client, bucket, sealing, instance, "store-base", source
        )
    put(client, bucket, sealing, instance, "bases", BytesIO(json.dumps(bases).encode()))
    # B loads them as standbys and starts everything else, replaying each WAL segment as it
    # closes; then only the freeze's delta is left.
    stage(host, "waiting for B to be ready")
    shipped: dict[str, str] = {}
    while not get(client, bucket, sealing, instance, "ready", BytesIO()):
        if time.monotonic() > started + 3600:
            raise TimeoutError("B was not ready within an hour")
        if get(client, bucket, sealing, instance, "failed", BytesIO()):
            raise RuntimeError("B failed before it was ready")
        cancelled(host, instance)
        ship(client, bucket, sealing, instance, names, shipped)
        time.sleep(0.5)
    # Asked of the guest agent while A serves.
    source = own_instance()
    freeze(host, instance)
    frozen_at = time.monotonic()
    final = send_final(
        host, instance, client, bucket, sealing, base, known, names, shipped, source
    )
    # How long writes waited on this side; the release reports the whole freeze.
    logging.info(
        "souk_handover_final instance=%s copies=%.1f frozen=%.1f objects=%s",
        instance,
        frozen_at - started,
        time.monotonic() - frozen_at,
        ",".join(final["objects"]),
    )
    watch(host)
    stage(host, "done")
    return final


def ship(
    client: Any,
    bucket: str,
    sealing: bytes,
    instance: str,
    names: list[str],
    shipped: dict[str, str],
) -> None:
    """Each WAL segment handover-copy has closed since the copies, put once as it closes."""
    for db in names:
        # A restarted handover-copy dropped this directory and its slot: raises while A serves.
        for path in sorted((spool() / instance / f"wal-{db}").iterdir()):
            name = f"{db}-segment-{path.name}"
            closed = re.fullmatch("[0-9A-F]{24}", path.name)
            # Readable once handover-copy's loop has opened it up; else the next pass or the tail.
            if closed and name not in shipped and os.access(path, os.R_OK):
                packed = BytesIO(gzip.compress(path.read_bytes(), 1))
                shipped[name] = put(client, bucket, sealing, instance, name, packed)


def send_final(
    host: "Host",
    instance: str,
    client: Any,
    bucket: str,
    sealing: bytes,
    base: Path,
    known: list[bytes],
    names: list[str],
    shipped: dict[str, str],
    source: str,
) -> dict[str, Any]:
    """On a frozen A: what changed since the copies, each put as soon as it exists, then `final`
    naming them all. Writes wait on all of it."""
    copies = spool() / instance

    def put_file(path: Path) -> str:
        with path.open("rb") as opened:
            digest = put(client, bucket, sealing, instance, path.name, opened)
        # Each object's size and when its put ended, for Dev's health.
        mark(host, f"put {path.name} {path.stat().st_size}")
        return digest

    # Not in the spool, where handover-copy (root without DAC_OVERRIDE) clears leftovers.
    with (
        tempfile.TemporaryDirectory(dir=data()) as work,
        ThreadPoolExecutor(8) as pool,
    ):
        work = Path(work)
        # The WAL's request first: handover-copy streams it while the store's pages are read.
        request("dump-request", instance)
        stage(host, "dumping")
        puts: dict[str, Future[str]] = {}
        # Frozen, so the file is what B gets: its pages changed since the copy.
        with host.store.lock:
            whole = store_delta(
                data() / "host.sqlite3", base, work / "store-delta", known
            )
            last = host.store.host.heads()
        mark(host, "compared")
        base.unlink()
        puts["store-delta"] = pool.submit(put_file, work / "store-delta")
        answered(None, "dumped", instance, 600)
        stage(host, "putting")
        # After the WAL, as before: background threads may still touch the chain.
        if os.environ.get("SOUK_TEST_CHAIN_RPC"):

            def put_anvil() -> str:
                (work / "anvil").write_bytes(anvil_state())
                mark(host, "anvil dumped")
                return put_file(work / "anvil")

            puts["anvil"] = pool.submit(put_anvil)
        # Where each database's WAL ends: B promotes only once it has replayed that far.
        lsn = {db: (copies / f"end-{db}").read_text().strip() for db in names}
        for db in names:
            # Compressed: pg_receivewal's last segment is 16 MB, mostly zeros.
            with tarfile.open(work / f"{db}-wal", "w:gz", compresslevel=1) as tar:
                # What B hasn't been sent: segments closed since the last ship, and the last.
                for path in (copies / f"wal-{db}").iterdir():
                    if f"{db}-segment-{path.name}" not in shipped:
                        tar.add(path, arcname=path.name)
            puts[f"{db}-wal"] = pool.submit(put_file, work / f"{db}-wal")
        shutil.rmtree(copies)
        digests = {name: puts[name].result() for name in sorted(puts)}
        mark(host, "put")
        final: dict[str, Any] = {
            "objects": digests,
            "blocks": whole,
            "sequences": last,
            "lsn": lsn,
            "segments": shipped,
            "from": source,
        }
        put(
            client,
            bucket,
            sealing,
            instance,
            "final",
            BytesIO(json.dumps(final).encode()),
        )
    return final


def stage(host: "Host", name: str) -> None:
    """A cancel says so in health; the sending thread's later steps don't overwrite it."""
    if host.handover != "cancelled":
        host.handover = name
        mark(host, name)


MARKS = Lock()


def mark(host: "Host", name: str) -> None:
    # A new dict: health serialises the old one from another thread. The put pool marks too.
    with MARKS:
        host.handover_times = host.handover_times | {name: round(time.time(), 1)}


def sending(host: "Host", instance: str) -> None:
    """send() in its own thread, where an error reaches no one: health shows the stage it ended
    at (Dev logs no containers), and the error still ends the thread."""
    try:
        send(host, instance)
    finally:
        if host.handover != "done":
            stage(host, f"failed while {host.handover}")


def resume_frozen(store: "Store") -> bool:
    """On A's start: a handover in progress freezes the store before anything can write."""
    if not (data() / "handover.json").exists():
        return False
    store.db.execute("PRAGMA query_only=ON")
    spool().mkdir(parents=True, exist_ok=True)
    (spool() / "frozen").touch()
    return True


def watch(host: "Host") -> None:
    Thread(
        target=wait_for_taken, args=(host,), name="souk-handover", daemon=True
    ).start()


def wait_for_taken(host: "Host") -> None:
    """Once B takes the handover and answers at the public name, closes A's ingress for good."""
    from debug_archive import s3_client

    boto_core_error: type[BaseException] = cast(
        Any, importlib.import_module("botocore.exceptions")
    ).BotoCoreError
    instance = json.loads((data() / "handover.json").read_text())["instance"]
    client, bucket, sealing = s3_client(), os.environ["OPERATION_BUCKET"], key()
    while True:
        stored = BytesIO()
        try:
            if get(client, bucket, sealing, instance, "decision", stored):
                break
            if get(client, bucket, sealing, instance, "failed", BytesIO()):
                logging.warning("souk_handover_b_failed instance=%s", instance)
                try:
                    cancel(host)
                    return
                except ValueError:
                    # B took it before it failed: A stays frozen and keeps watching for B.
                    pass
        except (
            cast(type[BaseException], client.exceptions.ClientError),
            boto_core_error,
            OSError,
        ) as error:
            logging.warning("souk_handover_decision_unread error=%r", error)
        time.sleep(2)
    if stored.getvalue() != b"taken":
        return
    url = os.environ["SOUK_PUBLIC_ORIGIN"] + "/api/health"
    # Often: until A closes, the gateway sends some connections to A, whose writes wait.
    while started_at(url) in (None, host.started_at):
        time.sleep(0.2)
    ingress().mkdir(parents=True, exist_ok=True)
    (ingress() / "close").touch()
    logging.info("souk_handover_ingress_closed")


def started_at(url: str) -> float | None:
    """The `started_at` of whichever host answers `url`; an unhealthy host's 503 says it too."""
    try:
        # Shorter than 10 s, which a dropped SYN held; longer than a test chain's 3 s health check.
        with urlopen(url, timeout=5) as response:
            return json.load(response)["started_at"]
    except HTTPError as error:
        # The body can be cut too: any failure here only means another look.
        try:
            return json.loads(error.read())["started_at"]
        except (OSError, HTTPException, ValueError, KeyError):
            return None
    except (OSError, HTTPException, ValueError, KeyError):
        return None


def own_instance() -> str:
    """This CVM's dstack instance id."""
    from sealing import dstack

    return dstack("Info", {})["instance_id"]


def cancel(host: "Host") -> dict[str, object]:
    from debug_archive import s3_client

    with host.store.lock:
        marker = data() / "handover.json"
        if marker.exists():
            instance = json.loads(marker.read_text())["instance"]
        elif host.handing:
            instance = host.handing
        else:
            # A restarted before its freeze: its slots and copies still go.
            (spool() / "drop-slots").touch()
            raise ValueError("no handover to cancel")
        # A request handover-copy hasn't answered must not outlive the handover.
        for request in ("base-request", "dump-request"):
            (spool() / request).unlink(missing_ok=True)
        outcome = decide(
            s3_client(), os.environ["OPERATION_BUCKET"], key(), instance, "cancelled"
        )
        if outcome != "cancelled":
            raise ValueError("the handover was taken; this host stays frozen")
        host.handing, host.handover = None, "cancelled"
        # A freeze still waiting on writes in flight stops refusing new ones.
        host.undrain()
        # The copies' replication slots would hold the databases' WAL for ever, and the store's
        # copy its 382 MB.
        (spool() / "drop-slots").touch()
        (data() / "handover-store-base").unlink(missing_ok=True)
        if not marker.exists():
            return {"cancelled": True}
        # This host is the writer again: the dump service resumes its hourly copies.
        (spool() / "frozen").unlink()
        marker.unlink()
        if host.booted_frozen:
            # Booted frozen, it skipped recovery and its records: start again clean.
            Timer(1, os.kill, (os.getpid(), signal.SIGTERM)).start()
            return {"cancelled": True, "restarting": True}
        host.store.db.execute("PRAGMA query_only=OFF")
        host.frozen = False
    return {"cancelled": True}


def fetch(
    client: Any,
    bucket: str,
    sealing: bytes,
    instance: str,
    name: str,
    digest: str,
    out: Path,
) -> None:
    with out.open("wb") as opened:
        if not get(client, bucket, sealing, instance, name, opened, digest):
            raise FileNotFoundError(f"handover object {name} is missing")


PAGE = 4096
BLOCK = 256 * PAGE


def store_delta(live: Path, base: Path, out: Path, known: list[bytes]) -> str:
    """The pages of `live` that differ from its copy `base`, as 8-byte page numbers each
    followed by the page, after an 8-byte page count; returns live's digest (blocks_digest),
    hashing only the blocks that changed, given `known`, base's block digests. SQLite's backup
    copies page for page, so the copy and the file share their layout. Read once, in blocks
    compared whole, since this runs inside the write freeze."""
    digests: list[bytes] = []
    offset = 0
    with live.open("rb") as now, base.open("rb") as was, out.open("wb") as delta:
        delta.write(bytes(8))
        while block := now.read(BLOCK):
            old = was.read(BLOCK)
            if block == old:
                digests.append(known[len(digests)])
            else:
                digests.append(hashlib.sha256(block).digest())
                for at in range(0, len(block), PAGE):
                    if block[at : at + PAGE] != old[at : at + PAGE]:
                        number = (offset + at) // PAGE
                        delta.write(number.to_bytes(8, "big") + block[at : at + PAGE])
            offset += len(block)
        delta.seek(0)
        delta.write((offset // PAGE).to_bytes(8, "big"))
    return blocks_digest(digests)


def block_digests(
    path: Path, known: Sequence[bytes] = (), changed: Collection[int] = frozenset()
) -> list[bytes]:
    """The sha256 of each BLOCK of `path`; one in `known` and not `changed` is not read again."""
    with path.open("rb") as file:
        size = file.seek(0, 2)
        digests: list[bytes] = []
        for index in range(-(-size // BLOCK)):
            if index < len(known) and index not in changed:
                digests.append(known[index])
            else:
                file.seek(index * BLOCK)
                digests.append(hashlib.sha256(file.read(BLOCK)).digest())
    return digests


def blocks_digest(digests: list[bytes]) -> str:
    """A store file's digest from its blocks' digests, which both sides make before the freeze."""
    return hashlib.sha256(b"".join(digests)).hexdigest()


def apply_delta(store: Path, delta: Path) -> set[int]:
    """Writes the changed pages; returns the blocks they and a change of length touched."""
    with delta.open("rb") as changes, store.open("r+b") as file:
        size = file.seek(0, 2)
        length = int.from_bytes(changes.read(8), "big") * PAGE
        file.truncate(length)
        touched: set[int] = {min(size, length) // BLOCK} if size != length else set()
        while number := changes.read(8):
            at = int.from_bytes(number, "big") * PAGE
            touched.add(at // BLOCK)
            file.seek(at)
            file.write(changes.read(PAGE))
    return touched


def timed(name: str) -> None:
    """Dev's health shows when each step of B's receive ended (no container logs on Dev)."""
    path = data() / "handover-times.json"
    times: dict[str, float] = json.loads(path.read_text()) if path.exists() else {}
    # Whole or absent: a reset of B must not leave it cut short.
    path.with_suffix(".tmp").write_text(
        json.dumps(times | {name: round(time.time(), 1)})
    )
    path.with_suffix(".tmp").replace(path)


def times(host: "Host") -> dict[str, object]:
    """A's stage times, B's receive times and this process's start, as UTC seconds. A host
    without a data directory (tests) has no receive times."""
    path = data() / "handover-times.json" if "SOUK_DATA" in os.environ else None
    return {
        "sending": host.handover_times,
        "received": json.loads(path.read_text()) if path and path.exists() else None,
        "process": process_started(),
        "boot": host.boot_times,
    }


@cache
def process_started() -> float:
    """When this process began, from the kernel: imports are much of a host's start."""
    stat = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    boot = next(
        int(line.split()[1])
        for line in Path("/proc/stat").read_text().splitlines()
        if line.startswith("btime")
    )
    return round(boot + int(stat[19]) / os.sysconf("SC_CLK_TCK"), 1)


def database(name: str) -> str:
    """runtime-base, runtime-base-wal and runtime-wal are all the runtime database's."""
    return name.removesuffix("-wal").removesuffix("-base")


def unpack(archive: Path, into: Path) -> None:
    """A tar from pg_basebackup into a data directory."""
    into.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        tar.extractall(into, filter="data")
    archive.unlink()


def receive() -> None:
    """On B, before its databases, host and ingress start: loads A's copies, taken while A serves,
    as standbys, with the store's copy beside them and the certificates in place."""
    target, loaded = data() / "host.sqlite3", data() / "handover-loaded"
    # Loaded once: after a reset of B, Docker restarts its databases and host before this runs
    # again, so the copies under them stay; the takeover's steps are each safe to repeat.
    if target.exists() or loaded.exists():
        return
    from debug_archive import s3_client

    client, bucket, sealing = s3_client(), os.environ["OPERATION_BUCKET"], key()
    instance = own_instance()
    # receive runs before handover-copy has made the spool directory, which the host writes too.
    spool().mkdir(parents=True, exist_ok=True)
    spool().chmod(0o777)
    # The ingress stays closed while this CVM is a standby, however long that takes.
    ingress().mkdir(parents=True, exist_ok=True)
    (ingress() / "standby").touch()
    announce(client, bucket, sealing, instance)
    bases = wait_for(client, bucket, sealing, instance, "bases")
    timed("bases")
    staged = data() / "handover-store"
    fetch(
        client, bucket, sealing, instance, "store-base", bases.pop("store-base"), staged
    )
    check = sqlite3.connect(staged).execute("PRAGMA integrity_check").fetchone()[0]
    if check != "ok":
        raise RuntimeError(f"the store's copy fails integrity_check: {check}")
    archive = spool() / "tls.tar"
    fetch(client, bucket, sealing, instance, "tls", bases.pop("tls"), archive)
    unpack(archive, tls())
    # A reboot of B loads the copies again from the start.
    for db in {database(name) for name in bases}:
        # Each is a volume's mount point: its contents go, not the directory.
        for child in (pgdata() / db).iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    for name, digest in bases.items():
        db = database(name)
        archive = spool() / f"{name}.tar"
        fetch(client, bucket, sealing, instance, name, digest, archive)
        unpack(archive, pgdata() / db / ("pg_wal" if name.endswith("-wal") else ""))
    for db in {database(name) for name in bases}:
        # Each Postgres starts as a standby: it replays what it is given and takes no writes
        # until the takeover promotes it.
        (pgdata() / db / "standby.signal").touch()
        # Owned by the Postgres image's postgres user.
        for path in [pgdata() / db, *(pgdata() / db).rglob("*")]:
            os.chown(path, 70, 70)
        (pgdata() / db).chmod(0o700)
    # On disk before the marker that a reset of B trusts.
    os.sync()
    loaded.touch()
    timed("loaded")


def wait_for(
    client: Any, bucket: str, sealing: bytes, instance: str, name: str
) -> dict[str, Any]:
    deadline = time.monotonic() + int(os.environ.get("SOUK_HANDOVER_WAIT", "3600"))
    found = BytesIO()
    while not get(client, bucket, sealing, instance, name, found):
        if time.monotonic() > deadline:
            raise TimeoutError(f"no {name} arrived")
        # Short: the wait for `final` is inside the write freeze.
        time.sleep(0.2)
    return json.loads(found.getvalue())


def connect(db: str) -> Any:
    """B's own Postgres for `db`, as its superuser, over loopback."""
    import psycopg

    port = dict(
        pair.split(":") for pair in os.environ["SOUK_HANDOVER_DATABASES"].split()
    )[db]
    password = os.environ["POSTGRES_PASSWORD"]
    return psycopg.connect(
        f"postgresql://{db}:{password}@127.0.0.1:{port}/{db}", autocommit=True
    )


ALEMBIC = ["alembic", "-c", "/app/runtime/alembic.ini"]


def migrations_due() -> bool:
    """Whether this image's runtime migrations are ahead of A's database. Asked of the standby
    before the freeze; A never migrates while it serves."""
    heads = subprocess.run(
        [*ALEMBIC, "heads"],
        cwd="/app/runtime",
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    with connect("runtime") as db:
        current = db.execute("SELECT version_num FROM alembic_version").fetchall()
    for (revision,) in current:
        # A release behind A's database (a rollback) can't run on it: refused before the
        # freeze, while A still serves.
        if subprocess.run([*ALEMBIC, "show", revision], cwd="/app/runtime").returncode:
            raise RuntimeError(f"A's database is at {revision}, unknown to this image")
    return sorted(line.split()[0] for line in heads.splitlines() if line) != sorted(
        row[0] for row in current
    )


def migrate() -> None:
    """runtime-migrate: on a handover's standby the takeover migrates, after promoting it."""
    import psycopg

    with psycopg.connect(os.environ["DATABASE_URL"]) as db:
        if db.execute("SELECT pg_is_in_recovery()").fetchone() == (True,):
            return
    os.execvp(ALEMBIC[0], [*ALEMBIC, "upgrade", "head"])


def stand_by(store: Path) -> None:
    """On B's host: all of its start that needs no state is done; the takeover places the store."""
    # The store's copy into this process's page cache: the takeover changes it in place, and the
    # host's first reads of it were from disk, under the memory cap of the services that wrote it.
    with (data() / "handover-store").open("rb") as copy:
        while copy.read(1 << 20):
            pass
    request("standby", boot_id())
    while not store.exists():
        time.sleep(0.05)


def place_wal(archive: Path, wal: Path) -> None:
    """A's WAL since the copies into a running standby's pg_wal, each segment by rename so it
    never reads one half written; the last, still `.partial`, under its full name."""
    with tarfile.open(archive) as tar:
        for member in tar:
            if not member.isfile():
                continue
            name = Path(member.name).name.removesuffix(".partial")
            # pg_wal is its own volume: written there, then renamed.
            temp = wal / f".{name}.handover"
            with temp.open("wb") as out:
                shutil.copyfileobj(cast(BinaryIO, tar.extractfile(member)), out)
            os.chown(temp, 70, 70)
            os.replace(temp, wal / name)


def place_segment(
    client: Any, bucket: str, sealing: bytes, instance: str, name: str
) -> str:
    """One of A's closed WAL segments into its running standby's pg_wal, by rename; returns
    its sealed sha256, which `final` names."""
    packed = BytesIO()
    digest = get(client, bucket, sealing, instance, name, packed)
    if digest is None:
        raise FileNotFoundError(f"handover object {name} is missing")
    db, segment = name.split("-segment-")
    temp = pgdata() / db / "pg_wal" / f".{segment}.handover"
    temp.write_bytes(gzip.decompress(packed.getvalue()))
    os.chown(temp, 70, 70)
    os.replace(temp, temp.with_name(segment))
    return digest


def segment_lsn(segment: str) -> str:
    """Where a 16 MB WAL segment begins, from its file name."""
    return f"{int(segment[8:16], 16):X}/{int(segment[16:], 16) << 24:X}"


def follow(
    client: Any,
    bucket: str,
    sealing: bytes,
    instance: str,
    standbys: list[str],
    placed: dict[str, str],
) -> bool:
    """Places each segment A has shipped and this CVM hasn't; says whether there were any."""
    listed = client.list_objects_v2(Bucket=bucket, Prefix=f"handover/{instance}/")
    names = sorted(
        name
        for item in listed.get("Contents", [])
        if "-segment-" in (name := item["Key"].rsplit("/", 1)[1])
        and name not in placed
        and name.split("-segment-")[0] in standbys
    )
    for name in names:
        placed[name] = place_segment(client, bucket, sealing, instance, name)
    return bool(names)


def load_anvil(state: str) -> None:
    chain = Request(
        os.environ["SOUK_TEST_CHAIN_RPC"],
        json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "anvil_loadState", "params": [state]}
        ).encode(),
        {"Content-Type": "application/json"},
    )
    with urlopen(chain, timeout=120) as response:
        if json.load(response).get("result") is not True:
            raise RuntimeError("Anvil did not load A's state")


def take() -> None:
    """taking(), and if it fails, `failed` in the bucket: a frozen A that sees it before any
    decision cancels, so writes don't wait out the release's timeout. Then, if it took over, `clear`."""
    from debug_archive import s3_client

    taken = None
    try:
        taken = taking()
    finally:
        if taken is None:
            put_once(
                s3_client(),
                os.environ["OPERATION_BUCKET"],
                key(),
                own_instance(),
                "failed",
                BytesIO(b"failed"),
            )
    if taken:
        clear(
            s3_client(),
            os.environ["OPERATION_BUCKET"],
            own_instance(),
        )


def clear(client: Any, bucket: str, instance: str) -> None:
    """Deletes every handover object but this instance's markers and each instance's `decision`,
    which a CVM that outlived its handover must still find. Once B has its state the copies serve
    no one (each Dev handover left 3.7 GB, 30 Nov), and a B that took over clears what earlier and
    abandoned handovers left. An environment's releases run one at a time, so no other handover
    is under way."""
    from debug_archive import s3_list_keys

    keep = {
        f"handover/{instance}/{n}"
        for n in ("request", "bases", "ready", "decision", "final")
    }
    names = [
        key
        for key in s3_list_keys(client, bucket, "handover/")
        if key not in keep and not key.endswith("/decision")
    ]
    for name in names:
        client.delete_object(Bucket=bucket, Key=name)
    logging.info("souk_handover_cleared deleted=%d", len(names))


def _wait_wal_lsn(
    db: str, lsn: str, deadline: float, interval: float, message: str
) -> None:
    with connect(db) as conn:
        query = "SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn"
        while not conn.execute(query, (lsn,)).fetchone()[0]:
            if time.monotonic() > deadline:
                raise TimeoutError(message)
            time.sleep(interval)


def ready(
    client: Any, bucket: str, sealing: bytes, instance: str
) -> tuple[list[str], dict[str, str], dict[str, Any]]:
    """On B, once its host waits: replays what A has shipped, says it is ready, and follows A's
    segments until A's `final`. Returns the standbys, the segments placed, and `final`."""
    # A database promoted before a reset of B already holds all of A's WAL.
    standbys: list[str] = []
    for db in os.environ["SOUK_HANDOVER_DATABASES"].split():
        db = db.split(":")[0]
        with connect(db) as conn:
            if conn.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                standbys.append(db)
    standby = spool() / "standby"
    while not (standby.exists() and standby.read_text() == boot_id()):
        time.sleep(0.2)
    # Ready only once the standbys have replayed what A has shipped, short of its last segment,
    # so the freeze waits on seconds of WAL.
    placed: dict[str, str] = {}
    deadline = time.monotonic() + 600
    while follow(client, bucket, sealing, instance, standbys, placed):
        if time.monotonic() > deadline:
            raise TimeoutError("B did not catch up with A's shipped WAL")
        # Each database's last placed segment: everything before it is replayed.
        last = {name.partition("-segment-")[0]: name for name in sorted(placed)}
        for db, name in last.items():
            segment = name.partition("-segment-")[2]
            _wait_wal_lsn(
                db,
                segment_lsn(segment),
                deadline,
                0.2,
                f"{db} did not replay A's shipped WAL",
            )
    timed("caught up")
    put_once(client, bucket, sealing, instance, "ready", BytesIO(b"ready"))
    timed("ready")
    deadline = time.monotonic() + int(os.environ.get("SOUK_HANDOVER_WAIT", "3600"))
    found, following = BytesIO(), True
    while not get(client, bucket, sealing, instance, "final", found):
        if time.monotonic() > deadline:
            raise TimeoutError("no final arrived")
        # Until a pass finds nothing: A freezes on `ready`, and `final` names any later ones.
        if following:
            following = follow(client, bucket, sealing, instance, standbys, placed)
        time.sleep(0.2)
    final = json.loads(found.getvalue())
    timed("final")
    return standbys, placed, final


def check_store(
    staged: Path, delta: Path, known: list[bytes], final: dict[str, Any]
) -> None:
    """A's changed pages onto the copy, which passed integrity_check: then A's file byte for
    byte, holding each Souk's events up to the handover's."""
    touched = apply_delta(staged, delta)
    if "blocks" in final:
        built = blocks_digest(block_digests(staged, known, touched))
        expected = final["blocks"]
    else:
        # An A from before block digests hashes its whole file.
        with staged.open("rb") as file:
            built = hashlib.file_digest(file, "sha256").hexdigest()
        expected = final["store"]
    if built != expected:
        raise RuntimeError("the store with A's changed pages is not A's store")
    last = dict(
        sqlite3.connect(staged)
        .execute("SELECT souk, max(seq) FROM events GROUP BY souk")
        .fetchall()
    )
    if last != final["sequences"]:
        raise RuntimeError("the restored store's sequences differ from the handover's")
    timed("checked")


def taking() -> bool:
    """On B, beside its standby databases and waiting host: says B is ready, then at A's freeze
    applies what changed, takes the handover and promotes. Everything that can fail on A's
    objects comes before the decision; the store's placing, last, starts B's host. Says whether
    this boot took it: every boot runs this, a frozen A's too."""
    target = data() / "host.sqlite3"
    if target.exists():
        # A reset just after the store was placed left these.
        (ingress() / "standby").unlink(missing_ok=True)
        (data() / "handover-loaded").unlink(missing_ok=True)
        return False
    from debug_archive import s3_client

    client, bucket, sealing = s3_client(), os.environ["OPERATION_BUCKET"], key()
    instance = own_instance()
    due = migrations_due()
    staged = data() / "handover-store"
    # So that the freeze hashes only the blocks A's pages change.
    known = block_digests(staged)
    standbys, placed, final = ready(client, bucket, sealing, instance)
    with tempfile.TemporaryDirectory(dir=data()) as work:
        work = Path(work)
        # An A from before segment shipping sends its whole WAL in the tail.
        shipped = final.get("segments", {})
        shipped = {
            n: d for n, d in shipped.items() if n.split("-segment-")[0] in standbys
        }
        missing = [n for n in shipped if n not in placed]
        with ThreadPoolExecutor(len(final["objects"]) + len(missing)) as pool:

            def fetch_object(name: str) -> None:
                digest = final["objects"][name]
                fetch(client, bucket, sealing, instance, name, digest, work / name)

            def place(name: str) -> None:
                placed[name] = place_segment(client, bucket, sealing, instance, name)

            fetched = pool.map(fetch_object, final["objects"])
            list(pool.map(place, missing))
            list(fetched)
        for name, digest in shipped.items():
            if placed[name] != digest:
                raise ValueError(f"{name} does not match its recorded hash")
        timed("fetched")
        # The standbys replay A's last WAL while the store is checked.
        for db in standbys:
            place_wal(work / f"{db}-wal", pgdata() / db / "pg_wal")
        check_store(staged, work / "store-delta", known, final)
        deadline = time.monotonic() + 120
        for db in standbys:
            lsn = final["lsn"][db]
            _wait_wal_lsn(
                db, lsn, deadline, 0.05, f"{db} did not replay A's WAL to {lsn}"
            )
        timed("wal replayed")
        if "anvil" in final["objects"]:
            # B's own Anvil, empty until now: loaded before the decision, nothing to undo.
            load_anvil((work / "anvil").read_text())
        timed("replayed")
        if decide(client, bucket, sealing, instance, "taken") != "taken":
            raise RuntimeError("the handover was cancelled")
        timed("taken")

        def promote(db: str) -> None:
            with connect(db) as conn:
                if not conn.execute("SELECT pg_promote(true, 60)").fetchone()[0]:
                    raise RuntimeError(f"{db} did not promote")

        with ThreadPoolExecutor(len(standbys) or 1) as pool:
            list(pool.map(promote, standbys))
        timed("promoted")
        if due:
            subprocess.run(
                [*ALEMBIC, "upgrade", "head"], cwd="/app/runtime", check=True
            )
            timed("migrated")
        # The store last, in one rename: its presence starts the host and says this CVM has
        # its state.
        os.chown(staged, 10001, 10001)
        staged.chmod(0o600)
        # On disk before the rename that a reset of B trusts.
        with staged.open("rb+") as file:
            os.fsync(file.fileno())
        os.replace(staged, target)
    (ingress() / "standby").unlink()
    (data() / "handover-loaded").unlink()
    timed("placed")
    return True


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    {"receive": receive, "take": take, "migrate": migrate}[sys.argv[1]]()
