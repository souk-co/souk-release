"""Each run's full trace, each Souk's log and the host's logs, kept for debugging as an eval
round keeps them. `evals/run.py replay dev` plays a saved Souk back.

Dev and Staging write to a Postgres in their CVM, previews to S3 and eval stacks to a local
directory the harness collects. A failed write is logged and dropped; at most MAX_PENDING_JOBS archive jobs are retained. A full queue
drops new jobs with a warning without blocking runs.
"""

import gzip
import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import BoundedSemaphore, Event, Lock, Thread
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, LiteralString, cast

from store import Store

if TYPE_CHECKING:
    from engine import Engine
    from shapes import JSON, RunRow

LOG_FLUSH_SECONDS = 60
EVENTS_PER_FILE = 500
# Each job holds one run's trace or one log batch; a queue this long means the sink is down.
MAX_PENDING_JOBS = 256


class DebugArchive:
    def __init__(
        self,
        write: Callable[[str, bytes], None],
        clock: Callable[[], float] = time.time,
        read: Callable[[str], bytes | None] | None = None,
    ) -> None:
        self.write, self.clock, self.read = write, clock, read
        self.pending = BoundedSemaphore(MAX_PENDING_JOBS)
        self.uploads = ThreadPoolExecutor(1, thread_name_prefix="souk-debug-archive")
        self.lines: list[str] = []
        self.lock, self.stopped = Lock(), Event()
        self.store: Store | None = None
        self.saved: dict[str, int] = {}
        # Hosts sharing a bucket (concurrent previews) flush in the same second.
        self.host = uuid.uuid4().hex[:8]
        self.traces: PostgresSink | None = None
        self.flusher = Thread(target=self.flush_every_minute, daemon=True)
        self.flusher.start()

    def _submit(self, fn: Callable[[], None]) -> None:
        if not self.pending.acquire(blocking=False):
            logging.warning("souk_debug_archive_queue_full")
            return

        def run():
            try:
                fn()
            except Exception:
                logging.exception("souk_debug_archive_failed")
            finally:
                self.pending.release()

        try:
            self.uploads.submit(run)
        except RuntimeError:
            self.pending.release()
            logging.exception("souk_debug_archive_failed")

    def watch(self, store: Store) -> None:
        self.store = store

    def upload(self, key: str, text: str) -> None:
        try:
            self.write(key, gzip.compress(text.encode()))
        except Exception:
            logging.warning("souk_debug_archive_failed key=%s", key, exc_info=True)

    def save_run(
        self,
        engine: "Engine",
        request: "RunRow",
        prompt: str,
        trajectory: "list[object]",
        failure: str | None,
    ) -> None:
        """On the upload thread: reading the journal takes the store lock."""

        def save():
            run = request["id"]
            journal = {
                call: row
                for call, row in engine.rows("tool_journal").items()
                if call.startswith(run + ":")
            }
            self.upload(
                f"debug/runs/{engine.souk}/{run.replace(':', '-')}.json.gz",
                json.dumps(
                    dict(
                        souk=engine.souk,
                        saved_at=self.clock(),
                        run=request,
                        prompt=prompt,
                        trajectory=trajectory,
                        tool_journal=journal,
                        failure=failure,
                    ),
                    default=str,
                ),
            )

        self._submit(save)

    def save_souks(self):
        assert self.store is not None
        with self.store.lock:
            instances = self.store.instances()
        for souk, instance in instances.items():
            try:
                self.save_souk(souk, instance)
            except Exception:
                logging.warning(
                    "souk_debug_archive_failed souk=%s", souk, exc_info=True
                )

    def resume_point(self, souk: str) -> int:
        """Where the last process stopped, so a restart doesn't upload a whole log again."""
        body = self.read(f"debug/souks/{souk}/meta.json.gz") if self.read else None
        return json.loads(gzip.decompress(body))["events"] if body else 0

    def save_souk(self, souk: str, instance: Mapping[str, Any]) -> None:
        """Only rows newer than the last saved. A failed write leaves `saved`, to retry next minute."""
        assert self.store is not None
        if souk not in self.saved:
            self.saved[souk] = self.resume_point(souk)
        last_at = None
        while True:
            with self.store.lock:
                rows = self.store.log_page(souk, self.saved[souk], EVENTS_PER_FILE)
            if not rows:
                break
            self.write(
                f"debug/souks/{souk}/events/{rows[0]['seq']:09d}.json.gz",
                gzip.compress(json.dumps(rows, default=str).encode()),
            )
            last_at = max(row["at"] for row in rows)
            self.saved[souk] = rows[-1]["seq"]
        if last_at is None:
            return
        with self.store.lock:
            people = (
                self.store.scoped(souk)
                .execute(
                    "SELECT m.id, p.email FROM members m JOIN persons p ON p.id=m.id"
                    " WHERE m.souk=?"
                )
                .fetchall()
            )
        self.upload(
            f"debug/souks/{souk}/meta.json.gz",
            json.dumps(
                dict(
                    souk=souk,
                    name=instance["name"],
                    template=instance["template"],
                    events=self.saved[souk],
                    last_at=last_at,
                    # Enough to tell members apart in a replay; the address stays on the host.
                    people={r["id"]: r["email"].split("@")[0] for r in people},
                )
            ),
        )

    def add_log(self, line: object) -> None:
        with self.lock:
            self.lines.append(str(line))

    def flush_logs(self):
        with self.lock:
            lines, self.lines = self.lines, []
        if lines:
            at = datetime.fromtimestamp(self.clock(), UTC)
            key = f"debug/logs/{at:%Y-%m-%d/%H%M%S}-{self.host}.jsonl.gz"
            self._submit(lambda: self.upload(key, "".join(lines)))

    def flush(self):
        self.flush_logs()
        if self.store:
            self._submit(self.save_souks)

    def flush_every_minute(self):
        while not self.stopped.wait(LOG_FLUSH_SECONDS):
            self.flush()

    def close(self):
        self.stopped.set()
        self.flusher.join()
        self.flush()
        self.uploads.shutdown(wait=True)


def s3_writer(bucket: str, client: Any) -> Callable[[str, bytes], None]:
    def write(key: str, body: bytes) -> None:
        client.put_object(Bucket=bucket, Key=key, Body=body)

    return write


def s3_list_keys(client: Any, bucket: str, prefix: str) -> list[str]:
    names: list[str] = []
    page: dict[str, str] = {}
    while True:
        listed = client.list_objects_v2(Bucket=bucket, Prefix=prefix, **page)
        names += [o["Key"] for o in listed.get("Contents", [])]
        if not listed.get("IsTruncated"):
            return names
        page = {"ContinuationToken": listed["NextContinuationToken"]}


def s3_reader(bucket: str, client: Any) -> Callable[[str], bytes | None]:
    def read(key: str) -> bytes | None:
        try:
            return client.get_object(Bucket=bucket, Key=key)["Body"].read()
        except client.exceptions.NoSuchKey:
            return None

    return read


def directory_writer(root: str | os.PathLike[str]) -> Callable[[str, bytes], None]:
    def write(key: str, body: bytes) -> None:
        path = Path(root) / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    return write


def s3_client() -> Any:
    import importlib

    botocore_session: Any = importlib.import_module("botocore.session")

    return botocore_session.get_session().create_client(
        "s3",
        region_name=os.environ["OPERATION_OBJECT_STORE_REGION"],
        endpoint_url=os.environ["OPERATION_OBJECT_STORE_ENDPOINT"],
        aws_access_key_id=os.environ["OPERATION_OBJECT_STORE_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["OPERATION_OBJECT_STORE_SECRET_ACCESS_KEY"],
    )


def s3_sink():
    client = s3_client()
    bucket = os.environ["OPERATION_BUCKET"]
    return SimpleNamespace(
        write=s3_writer(bucket, client), read=s3_reader(bucket, client)
    )


def directory_sink():
    return SimpleNamespace(write=directory_writer(os.environ["SOUK_TRACE_DIR"]))


RETENTION_DAYS = 90
# The most rows `souk` answers with, log rows and run events together.
SOUK_ROWS = 50_000
# Above this the oldest half is deleted and the tables rewritten, so traces can't fill the CVM
# disk the host's own data is on. A DELETE alone frees no disk.
TRACE_DB_CAP_BYTES = 10 * 2**30
# shortcut: words are searched in an event's first 500 kB, under Postgres's 1 MB tsvector cap;
# index the rest when a search misses a word beyond it.
WORDS = "to_tsvector('simple', left({}::text, 500000))"
SCHEMA = f"""
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE TABLE IF NOT EXISTS runs (
  run text PRIMARY KEY, souk text NOT NULL, started_at timestamptz NOT NULL, status text NOT NULL,
  failure text, saved_at timestamptz NOT NULL, request jsonb NOT NULL, prompt text NOT NULL,
  tool_journal jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS runs_souk_started_at ON runs (souk, started_at);
CREATE TABLE IF NOT EXISTS run_events (
  run text NOT NULL REFERENCES runs ON DELETE CASCADE, seq int NOT NULL, event jsonb NOT NULL,
  PRIMARY KEY (run, seq));
CREATE INDEX IF NOT EXISTS run_events_words ON run_events USING gin ({WORDS.format("event")});
CREATE INDEX IF NOT EXISTS run_events_trgm ON run_events USING gin ((event::text) gin_trgm_ops);
-- A Souk's log rows carry its ID and seq; the host's own log rows have neither.
CREATE TABLE IF NOT EXISTS logs (
  souk text, seq bigint, at timestamptz NOT NULL, entry jsonb NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS logs_souk_seq ON logs (souk, seq) WHERE souk IS NOT NULL;
CREATE INDEX IF NOT EXISTS logs_souk_at ON logs (souk, at);
CREATE INDEX IF NOT EXISTS logs_at ON logs USING brin (at);
CREATE INDEX IF NOT EXISTS logs_words ON logs USING gin ({WORDS.format("entry")});
CREATE INDEX IF NOT EXISTS logs_trgm ON logs USING gin ((entry::text) gin_trgm_ops);
CREATE TABLE IF NOT EXISTS souks (souk text PRIMARY KEY, meta jsonb NOT NULL);
"""


class PostgresSink:
    """The archive as rows in the CVM's trace database, searched through the host's operator
    endpoint. Rows older than RETENTION_DAYS are deleted hourly."""

    def __init__(self, url: str, clock: Callable[[], float] = time.time) -> None:
        self.url, self.clock = url, clock
        with self.connect() as db:
            db.execute(SCHEMA)
        # In the background: pruning gigabytes of traces would hold up the host's start.
        Thread(target=self.bound_hourly, daemon=True).start()

    def connect(self):
        import psycopg

        return psycopg.connect(self.url, options="-c statement_timeout=60s")

    def bound_hourly(self):
        while True:
            try:
                self.keep_bounded()
            except Exception:
                logging.exception("souk_trace_db_prune_failed")
            time.sleep(3600)

    def keep_bounded(self, cap: int = TRACE_DB_CAP_BYTES) -> None:
        cutoff = self.clock() - RETENTION_DAYS * 86400
        with self.connect() as db:
            db.execute(
                "DELETE FROM runs WHERE started_at < to_timestamp(%s)", (cutoff,)
            )
            db.execute("DELETE FROM logs WHERE at < to_timestamp(%s)", (cutoff,))
            db.execute(
                "DELETE FROM souks WHERE (meta->>'last_at')::float < %s", (cutoff,)
            )
        size = self.size()
        logging.info("souk_trace_db_bytes=%d", size)
        if size <= cap:
            return
        logging.warning("souk_trace_db_over_cap bytes=%d", size)
        with self.connect() as db:
            db.execute(
                "DELETE FROM runs WHERE started_at <="
                " (SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY started_at) FROM runs)"
            )
            db.execute(
                "DELETE FROM logs WHERE at <="
                " (SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY at) FROM logs)"
            )
        with self.connect() as db:
            db.autocommit = True
            db.execute("VACUUM FULL runs, run_events, logs")
        logging.info("souk_trace_db_bytes=%d", self.size())

    def size(self):
        with self.connect() as db:
            return db.execute("SELECT pg_database_size(current_database())").fetchall()[
                0
            ][0]

    def write(self, key: str, body: bytes) -> None:
        from psycopg.types.json import Jsonb

        # Postgres text can't hold NUL; keep it as its JSON escape, visibly.
        text = re.sub(
            r"(?<!\\)((?:\\\\)*)\\u0000", r"\1\\\\u0000", gzip.decompress(body).decode()
        )
        with self.connect() as db:
            if match := re.fullmatch(r"debug/runs/[^/]+/[^/]+\.json\.gz", key):
                trace = json.loads(text)
                run = trace["run"]
                db.execute("DELETE FROM runs WHERE run=%s", (run["id"],))
                db.execute(
                    "INSERT INTO runs VALUES (%s,%s,to_timestamp(%s),%s,%s,to_timestamp(%s),%s,%s,%s)",
                    (
                        run["id"],
                        trace["souk"],
                        run["at"],
                        "failed" if trace["failure"] else "done",
                        trace["failure"],
                        trace["saved_at"],
                        Jsonb(run),
                        trace["prompt"],
                        Jsonb(trace["tool_journal"]),
                    ),
                )
                db.cursor().executemany(
                    "INSERT INTO run_events VALUES (%s,%s,%s)",
                    [
                        (run["id"], i, Jsonb(e))
                        for i, e in enumerate(trace["trajectory"])
                    ],
                )
            elif match := re.fullmatch(
                r"debug/souks/([^/]+)/events/\d+\.json\.gz", key
            ):
                db.cursor().executemany(
                    "INSERT INTO logs VALUES (%s,%s,to_timestamp(%s),%s)"
                    " ON CONFLICT (souk, seq) WHERE souk IS NOT NULL DO NOTHING",
                    [(match[1], r["seq"], r["at"], Jsonb(r)) for r in json.loads(text)],
                )
            elif match := re.fullmatch(r"debug/souks/([^/]+)/meta\.json\.gz", key):
                db.execute(
                    "INSERT INTO souks VALUES (%s,%s) ON CONFLICT (souk) DO UPDATE SET meta=excluded.meta",
                    (match[1], Jsonb(json.loads(text))),
                )
            elif match := re.fullmatch(
                r"debug/logs/(\d{4}-\d\d-\d\d/\d{6})-[0-9a-f]+\.jsonl\.gz", key
            ):
                # A batch flushes each minute; its rows take the flush's time.
                at = datetime.strptime(match[1], "%Y-%m-%d/%H%M%S").replace(tzinfo=UTC)
                db.cursor().executemany(
                    "INSERT INTO logs VALUES (NULL,NULL,%s,%s)",
                    [(at, Jsonb(json.loads(line))) for line in text.splitlines()],
                )
            else:
                raise ValueError(f"no trace table for {key}")

    def read(self, key: str) -> bytes | None:
        souk = re.fullmatch(r"debug/souks/([^/]+)/meta\.json\.gz", key)
        if not souk:
            raise ValueError(f"only a Souk's meta is read back, not {key}")
        with self.connect() as db:
            row = db.execute(
                "SELECT meta FROM souks WHERE souk=%s", (souk[1],)
            ).fetchone()
        return gzip.compress(json.dumps(row[0]).encode()) if row else None

    def search(
        self,
        table: str,
        words: str | None = None,
        regex: str | None = None,
        souk: str | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = 100,
    ) -> "JSON":
        """Rows of `runs` (one per trace event) or `logs` matching every condition given, newest first."""
        # The answer is built in memory, so it is bounded; page with `until`.
        if not 1 <= limit <= 1000:
            raise ValueError("limit is 1 to 1000")
        column, at, source = {
            "runs": ("event", "r.started_at", "run_events e JOIN runs r USING (run)"),
            "logs": ("entry", "at", "logs"),
        }[table]
        conditions: list[str] = []
        values: list[str | float] = []
        for given, sql in (
            (words, f"{WORDS.format(column)} @@ websearch_to_tsquery('simple', %s)"),
            (regex, f"{column}::text ~ %s"),
            (souk, "souk = %s"),
            (since, f"{at} >= to_timestamp(%s)"),
            (until, f"{at} < to_timestamp(%s)"),
        ):
            if given is not None:
                conditions.append(sql)
                values.append(given)
        fields = (
            "souk, run, extract(epoch FROM r.started_at)::float AS started_at, status, seq, event"
            if table == "runs"
            else "souk, seq, extract(epoch FROM at)::float AS at, entry"
        )
        import psycopg.rows

        with self.connect() as db:
            rows = (
                db.cursor(row_factory=psycopg.rows.dict_row)
                .execute(
                    # Built only from this method's own literals; the values are parameters.
                    cast(
                        LiteralString,
                        f"SELECT {fields} FROM {source}"
                        + (" WHERE " + " AND ".join(conditions) if conditions else "")
                        + f" ORDER BY {at} DESC, seq LIMIT %s",
                    ),
                    (*values, limit + 1),
                )
                .fetchall()
            )
        return dict(rows=rows[:limit], more=len(rows) > limit)

    def forget(self, souk: str) -> None:
        with self.connect() as db:
            for table in ("souks", "logs", "runs"):
                db.execute(f"DELETE FROM {table} WHERE souk=%s", (souk,))

    def souks(self) -> "list[JSON]":
        with self.connect() as db:
            return [
                r[0]
                for r in db.execute(
                    "SELECT meta FROM souks ORDER BY (meta->>'last_at')::float DESC"
                )
            ]

    def souk(self, souk: str) -> "JSON":
        """A Souk's log and its runs' traces, as the files `replay` reads."""
        with self.connect() as db:
            # Built in memory like a search, so bounded the same way.
            [(rows,)] = db.execute(
                "SELECT (SELECT count(*) FROM logs WHERE souk=%s)"
                " + (SELECT count(*) FROM run_events e JOIN runs r USING (run) WHERE r.souk=%s)",
                (souk, souk),
            ).fetchall()
            if rows > SOUK_ROWS:
                raise ValueError(
                    f"{rows} trace rows are too many to send whole; read them with logs and runs"
                )
            events = [
                r[0]
                for r in db.execute(
                    "SELECT entry FROM logs WHERE souk=%s ORDER BY seq", (souk,)
                )
            ]
            runs = db.execute(
                "SELECT json_build_object('souk', souk, 'saved_at', extract(epoch FROM saved_at),"
                " 'run', request, 'prompt', prompt, 'tool_journal', tool_journal, 'failure', failure,"
                " 'trajectory', (SELECT coalesce(json_agg(event ORDER BY seq), '[]')"
                " FROM run_events e WHERE e.run = r.run))"
                " FROM runs r WHERE souk=%s ORDER BY started_at",
                (souk,),
            ).fetchall()
        return dict(events=events, runs=[r[0] for r in runs])


def postgres_sink():
    return PostgresSink(os.environ["SOUK_TRACE_DATABASE_URL"])


# SOUK_TRACE_SINK names one. A sink is built from the environment and has write(key, body), body
# being gzipped JSON or JSON lines, and optionally read(key) -> body or None. Add one here.
SINKS = {"s3": s3_sink, "directory": directory_sink, "postgres": postgres_sink}


def from_env():
    """SOUK_TRACE_SINK picks the sink (`off` saves nothing). Dev, Staging and Production name `postgres`,
    previews `s3`; unset, eval stacks use SOUK_TRACE_DIR and anything else saves nothing."""
    name = os.environ.get("SOUK_TRACE_SINK") or (
        "directory" if os.environ.get("SOUK_TRACE_DIR") else "off"
    )
    if name == "off":
        return None
    if name not in SINKS:
        raise ValueError(f"SOUK_TRACE_SINK must be off or one of {sorted(SINKS)}")
    try:
        sink = SINKS[name]()
        archive = DebugArchive(sink.write, read=getattr(sink, "read", None))
        # The host's operator endpoint reads a sink that can search.
        archive.traces = sink if isinstance(sink, PostgresSink) else None
        return archive
    except Exception:
        logging.exception("souk_debug_archive_unavailable")
        return None
