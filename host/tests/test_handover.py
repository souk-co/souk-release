"""A release's handover: A freezes and seals its state, B restores exactly that or nothing."""

import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tarfile
import time
import types
from pathlib import Path
from threading import Event, Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import debug_archive
import handover
import pytest
import sealing
import web
from api import Host
from helpers import ScriptedAgent
from sandbox import Sandbox
from store import Store

import host as host_module

A, B = "a" * 40, "b" * 40
TOKEN = "operator-token"
SOUKS = Path(__file__).resolve().parents[2] / "templates"


class FakeS3:
    class exceptions:
        class NoSuchKey(Exception):
            pass

        class ClientError(Exception):
            def __init__(self, response, operation):
                super().__init__(operation)
                self.response = response

    def __init__(self):
        self.objects = {}
        # As S3's 1000, which the handover's own listings never reach.
        self.page = 1000

    def put_object(self, Bucket, Key, Body, IfNoneMatch=None):
        if IfNoneMatch == "*" and Key in self.objects:
            raise self.exceptions.ClientError(
                {"Error": {"Code": "PreconditionFailed"}}, "PutObject"
            )
        self.objects[Key] = Body if isinstance(Body, bytes) else Body.read()

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken="0"):
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        start = int(ContinuationToken)
        end = start + self.page
        page = {"Contents": [{"Key": k} for k in keys[start:end]]}
        if end < len(keys):
            page |= dict(IsTruncated=True, NextContinuationToken=str(end))
        return page

    def delete_object(self, Bucket, Key):
        del self.objects[Key]

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey()
        return {"Body": io.BytesIO(self.objects[Key])}


class Models:
    provider_call = None


@pytest.fixture
def world(tmp_path, monkeypatch):
    s3 = FakeS3()
    monkeypatch.setattr(debug_archive, "s3_client", lambda: s3)
    monkeypatch.setattr(handover, "key", lambda: b"k" * 32)
    monkeypatch.setattr(handover, "watch", lambda host: None)
    monkeypatch.setattr(handover.os, "chown", lambda *args: None)
    monkeypatch.setattr(sealing, "dstack", lambda *args: {"instance_id": A})
    for name, path in {
        "SOUK_DATA": "a",
        "SOUK_HANDOVER_SPOOL": "spool/handover",
        "SOUK_HANDOVER_ANVIL": "anvil",
    }.items():
        monkeypatch.setenv(name, str(tmp_path / path))
    monkeypatch.setenv("OPERATION_BUCKET", "bucket")
    monkeypatch.setattr(host_module, "database_bytes", dict)
    monkeypatch.delenv("SOUK_TEST_CHAIN_RPC", raising=False)
    (tmp_path / "a").mkdir()
    (tmp_path / "spool/handover").mkdir(parents=True)
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls/cert.pem").write_text("certificate")
    host = Host(
        Store(tmp_path / "a/host.sqlite3"),
        SOUKS,
        lambda e: ScriptedAgent([]),
        sandbox=Sandbox(local_unconfined=True),
        environment="dev",
        models=Models(),
    )
    host.operator_token_sha256 = hashlib.sha256(TOKEN.encode()).hexdigest()
    for seq in (1, 2):
        host.store.db.execute(
            "INSERT INTO events (souk, seq, thread, kind, payload, author, at)"
            " VALUES ('s1', ?, 't', 'Message', '{}', 'a', 1)",
            (seq,),
        )
    server = host.server()
    thread = Thread(target=server.serve_forever)
    thread.start()

    def post(path, body=None, token=TOKEN):
        request = Request(
            f"http://127.0.0.1:{server.server_port}{path}",
            json.dumps(body if body is not None else {}).encode(),
            {"Authorization": "Bearer " + token} if token else {},
        )
        try:
            with urlopen(request, timeout=30) as response:
                return response.status, json.loads(response.read()), response.headers
        except HTTPError as error:
            return error.code, json.loads(error.read()), error.headers

    yield host, s3, post, tmp_path
    server.shutdown()
    thread.join()
    server.server_close()
    host.close()


def tar_of(path, files):
    with tarfile.open(path, "w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))


def copy_service(spool):
    """The compose's handover-copy: a base copy of each database while A serves, then the WAL
    since and the certificate tree once A is frozen, in the instance's own directory."""

    def answer(request, marker):
        while not (spool / request).exists():
            time.sleep(0.01)
        instance = (spool / request).read_text()
        yield spool / instance
        (spool / marker).write_text(instance)
        (spool / request).unlink()

    def run():
        for copies in answer("base-request", "copied"):
            for db in ("runtime", "traces"):
                (copies / f"base-{db}").mkdir(parents=True)
                tar_of(copies / f"base-{db}/base.tar.gz", {"PG_VERSION": db.encode()})
                tar_of(
                    copies / f"base-{db}/pg_wal.tar.gz",
                    {"000000010000000000000001": b"1"},
                )
                # The WAL streams on from the copy: one segment closes while A serves.
                (copies / f"wal-{db}").mkdir()
                (copies / f"wal-{db}/000000010000000000000002").write_bytes(b"2")
            with tarfile.open(copies / "tls", "w") as tar:
                tar.add(spool.parent.parent / "tls", arcname=".")
        for copies in answer("dump-request", "dumped"):
            for db in ("runtime", "traces"):
                (copies / f"wal-{db}/000000010000000000000003.partial").write_bytes(
                    b"3"
                )
                (copies / f"end-{db}").write_text("0/3000060\n")

    Thread(target=run, daemon=True).start()


def sealed_open(s3, name):
    opened = io.BytesIO()
    assert handover.get(s3, "bucket", b"k" * 32, B, name, opened)
    return opened.getvalue()


def wait_for(s3, name):
    found, deadline = io.BytesIO(), time.monotonic() + 30
    while not handover.get(s3, "bucket", b"k" * 32, B, name, found):
        assert time.monotonic() < deadline, f"A never put {name}"
        time.sleep(0.05)
    return json.loads(found.getvalue()) if found.getvalue()[:1] == b"{" else None


def hand_over(world):
    """A copies while serving; once B says it is ready, A freezes and puts the rest."""
    host, s3, post, tmp_path = world
    copy_service(tmp_path / "spool/handover")
    handover.announce(s3, "bucket", b"k" * 32, B)
    assert post("/api/operator/handover", {"instance": B})[0] == 202
    wait_for(s3, "bases")
    assert not host.frozen and host.handover == "waiting for B to be ready"
    # Closed segments go while A serves.
    wait_for(s3, "traces-segment-000000010000000000000002")
    # A write after the store's copy reaches B in the changed pages at the freeze.
    host.store.db.execute(
        "INSERT INTO events (souk, seq, thread, kind, payload, author, at)"
        " VALUES ('s1', 3, 't', 'Message', '{}', 'a', 1)"
    )
    handover.put_once(s3, "bucket", b"k" * 32, B, "ready", io.BytesIO(b"ready"))
    return wait_for(s3, "final")


def start_b(tmp_path, monkeypatch, wait="0"):
    monkeypatch.setenv("SOUK_DATA", str(tmp_path / "b"))
    (tmp_path / "b").mkdir(exist_ok=True)
    monkeypatch.setattr(sealing, "dstack", lambda *args: {"instance_id": B})
    monkeypatch.setenv("SOUK_HANDOVER_WAIT", wait)
    monkeypatch.setenv("SOUK_HANDOVER_TLS", str(tmp_path / "tls-b"))
    (tmp_path / "spool-b").mkdir(exist_ok=True)
    monkeypatch.setenv("SOUK_HANDOVER_SPOOL", str(tmp_path / "spool-b/handover"))
    monkeypatch.setenv("SOUK_HANDOVER_PGDATA", str(tmp_path / "pg-b"))
    monkeypatch.setenv("SOUK_HANDOVER_INGRESS", str(tmp_path / "ingress-b"))
    monkeypatch.setenv("SOUK_HANDOVER_DATABASES", "runtime:5432 traces:5433")
    for db in ("runtime", "traces"):
        (tmp_path / "pg-b" / db).mkdir(parents=True, exist_ok=True)
    asked = []

    class Postgres:
        """B's standby: replayed as far as asked, and promoted when asked."""

        def __init__(self, db):
            self.db = db

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=()):
            asked.append((self.db, sql, params))
            return self

        def fetchone(self):
            return (True,)

    monkeypatch.setattr(handover, "connect", Postgres)
    monkeypatch.setattr(handover, "migrations_due", lambda: False)
    return asked


def take_b(tmp_path):
    """B's host waits; the takeover follows."""
    (tmp_path / "spool-b/handover/standby").write_text(handover.boot_id())
    handover.take()


def test_send_then_receive_round_trips_the_databases_store_and_the_rest(
    world, monkeypatch
):
    host, s3, post, tmp_path = world
    final = hand_over(world)
    assert final["from"] == A
    assert set(final["objects"]) == {"store-delta", "runtime-wal", "traces-wal"}
    assert set(final["segments"]) == {
        "runtime-segment-000000010000000000000002",
        "traces-segment-000000010000000000000002",
    }
    # The tail holds only what wasn't shipped.
    with tarfile.open(fileobj=io.BytesIO(sealed_open(s3, "runtime-wal"))) as tar:
        assert tar.getnames() == ["000000010000000000000003.partial"]
    assert final["sequences"] == {"s1": 3}
    assert final["lsn"] == {"runtime": "0/3000060", "traces": "0/3000060"}
    assert not any(b"certificate" in body for body in s3.objects.values())
    assert not (tmp_path / "spool/handover" / B).exists()
    asked = start_b(tmp_path, monkeypatch)
    # A reboot of B loads the copies again into emptied data directories.
    (tmp_path / "pg-b/runtime/stale").write_text("from an earlier attempt")
    handover.receive()
    # The copies are standbys, the certificates in place, the store not yet.
    for db in ("runtime", "traces"):
        pg = tmp_path / "pg-b" / db
        assert (pg / "PG_VERSION").read_text() == db
        assert (pg / "standby.signal").exists()
        assert [p.name for p in (pg / "pg_wal").iterdir()] == [
            "000000010000000000000001"
        ]
    assert not (tmp_path / "pg-b/runtime/stale").exists()
    assert (tmp_path / "tls-b/cert.pem").read_text() == "certificate"
    assert not (tmp_path / "b/host.sqlite3").exists()
    # The ingress stays closed while B is a standby.
    assert (tmp_path / "ingress-b/standby").exists()
    # A reset of B restarts its databases before receive runs again: the copies stay.
    (tmp_path / "pg-b/runtime/kept").write_text("under a running standby")
    handover.receive()
    assert (tmp_path / "pg-b/runtime/kept").exists()
    s3.objects["handover/abandoned/runtime-base"] = b"an earlier release's copy"
    s3.objects["handover/earlier/decision"] = b"an earlier release's decision"
    take_b(tmp_path)
    # Only B's markers and each decision stay: the copies, its own and earlier ones, go.
    assert set(s3.objects) == {
        "handover/earlier/decision",
        *(
            f"handover/{B}/{n}"
            for n in ("request", "bases", "ready", "decision", "final")
        ),
    }
    assert not (tmp_path / "ingress-b/standby").exists()
    b = sqlite3.connect(tmp_path / "b/host.sqlite3")
    assert b.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert b.execute("SELECT max(seq) FROM events WHERE souk='s1'").fetchone()[0] == 3
    for db in ("runtime", "traces"):
        # The WAL since, its last segment under its full name, then replayed and promoted.
        assert sorted(
            p.name for p in (tmp_path / "pg-b" / db / "pg_wal").iterdir()
        ) == [
            "000000010000000000000001",
            "000000010000000000000002",
            "000000010000000000000003",
        ]
        assert (
            tmp_path / "pg-b" / db / "pg_wal/000000010000000000000002"
        ).read_bytes() == b"2"
        query = "SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn"
        # Ready only once the shipped segments are replayed; promoted after the tail is.
        assert asked.index((db, query, ("0/2000000",))) < asked.index(
            (db, query, ("0/3000060",))
        )
        replayed = (db, query, ("0/3000060",))
        promoted = (db, "SELECT pg_promote(true, 60)", ())
        assert asked.index(replayed) < asked.index(promoted)
    assert oct((tmp_path / "b/host.sqlite3").stat().st_mode & 0o777) == "0o600"


def test_clear_reads_every_page():
    s3 = FakeS3()
    s3.page = 3
    s3.objects = {f"handover/old{i}/runtime-base": b"" for i in range(7)}
    s3.objects |= {f"handover/{B}/request": b"", f"handover/{B}/traces-base": b""}
    handover.clear(s3, "bucket", B)
    assert set(s3.objects) == {f"handover/{B}/request"}


def test_a_cancel_while_copying_leaves_a_serving_and_drops_the_slots(world):
    host, s3, post, tmp_path = world
    copy_service(tmp_path / "spool/handover")
    handover.announce(s3, "bucket", b"k" * 32, B)
    assert post("/api/operator/handover", {"instance": B})[0] == 202
    assert post("/api/operator/handover", {"instance": B})[0] == 409
    wait_for(s3, "bases")
    assert post("/api/operator/handover/cancel")[1] == {"cancelled": True}
    assert (tmp_path / "spool/handover/drop-slots").exists()
    handover.put_once(s3, "bucket", b"k" * 32, B, "ready", io.BytesIO(b"ready"))
    time.sleep(2.5)
    assert not host.frozen and host.handover == "cancelled" and host.handing is None
    assert f"handover/{B}/final" not in s3.objects


def test_after_the_freeze_no_write_lands_and_reads_still_work(world):
    host, s3, post, tmp_path = world
    token = host.auth.issue("p@example.test")
    assert post("/api/operator/handover", {"instance": B}, token=None)[0] == 401
    # B has not asked yet, and a request left by a cancelled handover's CVM is not B's.
    handover.announce(s3, "bucket", b"k" * 32, "c" * 40)
    assert post("/api/operator/handover", {"instance": B})[0] == 400 and not host.frozen
    hand_over(world)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        host.store.db.execute("DELETE FROM events")
    status, body, headers = post("/api/auth/code", {"email": "x@example.test"})
    assert status == 503 and headers["Retry-After"] == "1" and body["applied"] is False
    assert post("/api/operator/handover", {"instance": B})[0] == 409
    assert host.auth.authorize(token.removeprefix("Bearer ")) is not None
    assert host.health()["frozen"] is True
    assert host.health()["handover"] in {
        "dumping",
        "putting",
        "done",
    }


def test_a_write_in_flight_at_the_freeze_finishes_with_its_answer(world, monkeypatch):
    """The freeze waits for a write already past its check: query_only under a running write
    cut its connection, which the member saw as the gateway's 502 (26 Nov, 08:41 and 11:02)."""
    host, s3, post, tmp_path = world
    entered, release = Event(), Event()

    def answer(handler, path, authorization, read):
        read()
        entered.set()
        release.wait(10)
        host.store.db.execute(
            "INSERT INTO events (souk, seq, thread, kind, payload, author, at)"
            " VALUES ('s1', 9, 't', 'Message', '{}', 'a', 1)"
        )
        return 200, {"written": True}, None

    monkeypatch.setattr(web.Handler, "answer", answer)
    answers = []
    writer = Thread(target=lambda: answers.append(post("/api/souk_send", {})))
    writer.start()
    assert entered.wait(10)
    host.handing = B
    freezing = Thread(target=handover.freeze, args=(host, B))
    freezing.start()
    time.sleep(0.3)
    # Waiting for the write; a new one is refused, not applied.
    assert freezing.is_alive() and not host.frozen
    status, body, _ = post("/api/souk_send", {})
    assert status == 503 and body["applied"] is False
    release.set()
    writer.join(10)
    freezing.join(10)
    assert answers[0][:2] == (200, {"written": True})
    assert host.frozen and host.draining is None


def test_a_cancel_while_draining_admits_writes_again(world, monkeypatch):
    """A write that never ends holds the drain; a cancel lets new writes in at once, and the
    drain's bound fails the freeze."""
    host, s3, post, tmp_path = world
    with host.admitted():
        host.handing = B
        freezing = Thread(target=lambda: pytest.raises(TimeoutError, host.drain, B, 1))
        freezing.start()
        time.sleep(0.2)
        assert post("/api/souk_send", {})[0] == 503
        host.undrain()
        assert post("/api/souk_send", {})[0] != 503
        freezing.join(5)


def test_a_failed_send_shows_in_health(world, monkeypatch):
    host = world[0]

    host.frozen = True

    def send(host, instance):
        handover.stage(host, "dumping")
        raise TimeoutError("no dump")

    monkeypatch.setattr(handover, "send", send)
    with pytest.raises(TimeoutError):
        handover.sending(host, B)
    assert host.health()["handover"] == "failed while dumping"


def test_once_taken_a_cancel_fails_and_a_stays_frozen(world, monkeypatch):
    host, s3, post, tmp_path = world
    hand_over(world)
    start_b(tmp_path, monkeypatch)
    handover.receive()
    take_b(tmp_path)
    monkeypatch.setenv("SOUK_DATA", str(tmp_path / "a"))
    status, body, _ = post("/api/operator/handover/cancel")
    assert status == 400 and "taken" in body["error"]
    assert host.frozen and (tmp_path / "a/handover.json").exists()


def test_a_cancel_before_b_takes_it_leaves_b_nothing_to_place(world, monkeypatch):
    host, s3, post, tmp_path = world
    hand_over(world)
    # The dump service skips its hourly copies while A is frozen, and resumes after a cancel.
    assert (tmp_path / "spool/handover/frozen").exists()
    assert post("/api/operator/handover/cancel")[1] == {"cancelled": True}
    assert not host.frozen and not (tmp_path / "a/handover.json").exists()
    assert not (tmp_path / "spool/handover/frozen").exists()
    assert host.health()["handover"] == "cancelled"
    host.store.db.execute("DELETE FROM events WHERE seq=2")
    asked = start_b(tmp_path, monkeypatch)
    handover.receive()
    with pytest.raises(RuntimeError, match="cancelled"):
        take_b(tmp_path)
    assert not (tmp_path / "b/host.sqlite3").exists()
    # B's standbys stay standbys.
    assert not any("pg_promote" in sql for _, sql, _ in asked)


def test_a_tampered_object_fails_its_hash(world, monkeypatch):
    host, s3, post, tmp_path = world
    hand_over(world)
    key = f"handover/{B}/store-delta"
    s3.objects[key] = s3.objects[key][:-1] + bytes([s3.objects[key][-1] ^ 1])
    start_b(tmp_path, monkeypatch)
    handover.receive()
    with pytest.raises(ValueError, match="hash"):
        take_b(tmp_path)
    assert not (tmp_path / "b/host.sqlite3").exists()
    # B says it failed, and A, frozen with no decision, cancels and takes writes again.
    monkeypatch.setenv("SOUK_DATA", str(tmp_path / "a"))
    monkeypatch.setenv("SOUK_HANDOVER_SPOOL", str(tmp_path / "spool/handover"))
    # CI's host tests run without botocore.
    errors = types.ModuleType("botocore.exceptions")
    errors.BotoCoreError = OSError
    monkeypatch.setitem(sys.modules, "botocore", types.ModuleType("botocore"))
    monkeypatch.setitem(sys.modules, "botocore.exceptions", errors)
    handover.wait_for_taken(host)
    assert not host.frozen and host.handover == "cancelled"


def test_a_cvm_that_already_serves_does_not_wait(world, monkeypatch):
    tmp_path = world[3]
    start_b(tmp_path, monkeypatch, wait="1000")
    (tmp_path / "b/host.sqlite3").write_text("a store")
    handover.receive()
    # A frozen A's restart, say, while B's copies are in the bucket.
    s3 = world[1]
    s3.objects[f"handover/{B}/runtime-base"] = b"B's copy"
    handover.take()
    assert (tmp_path / "b/host.sqlite3").read_text() == "a store"
    assert f"handover/{B}/runtime-base" in s3.objects


def test_a_restarted_a_starts_frozen(world):
    host, s3, post, tmp_path = world
    store = Store(tmp_path / "again.sqlite3")
    assert not handover.resume_frozen(store)
    (tmp_path / "a/handover.json").write_text(json.dumps({"instance": B}))
    assert handover.resume_frozen(store)
    assert (tmp_path / "spool/handover/frozen").exists()
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        store.db.execute("CREATE TABLE t (x)")


def test_a_release_behind_as_database_is_refused_before_it_is_ready(monkeypatch):
    """A rollback's image doesn't know A's migration: B fails while A still serves."""

    class Postgres:
        def __init__(self, db):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql):
            return self

        def fetchall(self):
            return [("0500_from_the_future",)]

    def run(args, **kwargs):
        known = args[-1] != "0500_from_the_future"
        return subprocess.CompletedProcess(args, 0 if known else 1, "0402_x (head)\n")

    monkeypatch.setattr(handover, "connect", Postgres)
    monkeypatch.setattr(handover.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="unknown to this image"):
        handover.migrations_due()


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b[:5000] + b"x" * 4096 + b[9096:],
        lambda b: b + b"y" * 3 * handover.BLOCK,
        lambda b: b[: handover.BLOCK + 3 * handover.PAGE],
        lambda b: b[: -handover.PAGE] + b"z" * 2 * handover.PAGE,
    ],
    ids=["page", "grown", "shrunk", "last block"],
)
def test_the_store_digest_from_changed_blocks_is_the_whole_files(tmp_path, change):
    """A and B hash only the blocks the freeze changed, yet agree with hashing every block."""
    pages = 2 * handover.BLOCK // handover.PAGE + 5
    base = bytes(range(256)) * 16 * pages
    live = change(base)
    for name, body in (("base", base), ("live", live), ("staged", base)):
        (tmp_path / name).write_bytes(body)
    known = handover.block_digests(tmp_path / "base")
    whole = handover.block_digests(tmp_path / "live")
    digest = handover.store_delta(
        tmp_path / "live", tmp_path / "base", tmp_path / "delta", known
    )
    assert digest == handover.blocks_digest(whole)
    touched = handover.apply_delta(tmp_path / "staged", tmp_path / "delta")
    assert (tmp_path / "staged").read_bytes() == live
    assert handover.block_digests(tmp_path / "staged", known, touched) == whole


def test_b_takes_an_a_that_hashes_its_whole_store(world, monkeypatch):
    """An A from before block digests names its whole file's sha256."""
    host, s3, post, tmp_path = world
    final = hand_over(world)
    final["store"] = hashlib.sha256(
        (tmp_path / "a/host.sqlite3").read_bytes()
    ).hexdigest()
    del final["blocks"], s3.objects[f"handover/{B}/final"]
    put = io.BytesIO(json.dumps(final).encode())
    handover.put_once(s3, "bucket", b"k" * 32, B, "final", put)
    start_b(tmp_path, monkeypatch)
    handover.receive()
    take_b(tmp_path)
    assert (tmp_path / "b/host.sqlite3").read_bytes() == (
        tmp_path / "a/host.sqlite3"
    ).read_bytes()


def test_b_refuses_a_store_that_is_not_as(world, monkeypatch):
    host, s3, post, tmp_path = world
    final = hand_over(world)
    final["blocks"] = "0" * 64
    del s3.objects[f"handover/{B}/final"]
    put = io.BytesIO(json.dumps(final).encode())
    handover.put_once(s3, "bucket", b"k" * 32, B, "final", put)
    start_b(tmp_path, monkeypatch)
    handover.receive()
    with pytest.raises(RuntimeError, match="not A's store"):
        take_b(tmp_path)
    assert not (tmp_path / "b/host.sqlite3").exists()


def test_a_cancel_with_no_handover_names_this_cvm(world):
    """So the release tells A's answer from B's (handover-release's cancel)."""
    post = world[2]
    status, body, _ = post("/api/operator/handover/cancel")
    assert status == 400
    assert body == {"error": "no handover to cancel", "instance": A}
