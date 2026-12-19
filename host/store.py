"""Append-only facts and rebuildable SQLite projections."""

import base64
import json
import logging
import os
import re
import sqlite3
import time
import traceback
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from os import PathLike
from pathlib import Path
from threading import RLock, current_thread
from typing import TYPE_CHECKING, Literal, cast, overload

import stats
from Crypto.Cipher import ChaCha20_Poly1305
from shapes import (
    JSON,
    Cleared,
    CreditsResult,
    CurrentRow,
    DecisionRow,
    EndingRow,
    EventRow,
    InputPayload,
    Instance,
    JournalRow,
    LaunchRow,
    MemberRow,
    MemberState,
    MessagePayload,
    PendingCallRow,
    PendingRow,
    QuestionRow,
    Row,
    RunRow,
    SlotRow,
    Snapshot,
    SoukRow,
    StoredRecord,
    ThreadRow,
    TimerRow,
)
from souk_sdk import EVENTS
from uploads import BlobStore

if TYPE_CHECKING:
    from records import Records

# The shape of the snapshot view() gives a program; recorded with each evaluation.
VIEW_VERSION = 5

PROJECTIONS = (
    "souks",
    "members",
    "threads",
    "decisions",
    "questions",
    "pending_calls",
    "tool_journal",
    "timers",
    "runs",
)


# The only State tables any reader of the in-memory log uses, kits included.
CACHED_TABLES = {"members", "threads", "questions", "tool_journal"}


def dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


@overload
def program_event(
    event: MessagePayload, message_id: int | None = None
) -> MessagePayload: ...
@overload
def program_event(
    event: InputPayload, message_id: int | None = None
) -> InputPayload: ...
@overload
def program_event(
    event: StoredRecord, message_id: int | None = None
) -> StoredRecord: ...
@overload
def program_event(event: JSON, message_id: int | None = None) -> JSON: ...
def program_event(
    event: MessagePayload | InputPayload | StoredRecord | JSON,
    message_id: int | None = None,
) -> MessagePayload | InputPayload | StoredRecord | JSON:
    # A stored record is program data: only a list of objects is read as files.
    if not isinstance(files := event.get("files"), list):
        return event
    entries = cast("list[object]", files)
    return event | {
        "files": [
            {
                # A carried copy already points at the row that holds the bytes.
                "message_id": f.get("message_id", message_id or event.get("id")),
                "file_index": f.get("file_index", i),
                **{
                    k: f[k]
                    for k in ("filename", "mime_type", "name", "sha256")
                    if k in f
                },
            }
            for i, raw in enumerate(entries)
            if isinstance(raw, dict)
            for f in (cast(JSON, raw),)
        ]
    }


@overload
def without_bytes(event: MessagePayload) -> MessagePayload: ...
@overload
def without_bytes(event: StoredRecord) -> StoredRecord: ...
def without_bytes(
    event: MessagePayload | StoredRecord,
) -> MessagePayload | StoredRecord | JSON:
    # A stored event is program data, so it need not be the host's shape.
    raw_event = cast(object, event)
    files = cast(JSON, raw_event).get("files") if isinstance(raw_event, dict) else None
    if not isinstance(files, list):
        return event
    entries = cast("list[object]", files)
    return event | {
        "files": [
            {k: v for k, v in cast(JSON, f).items() if k != "data_base64"}
            if isinstance(f, dict)
            else f
            for f in entries
        ]
    }


def _fold_credits(state: Snapshot, j: JournalRow) -> None:
    # Bonds and accounts as the credits kit folds them, in commit order, for
    # s.vouches, s.stakes and s.balances, from its results decoded from SQLite.
    delta = cast(CreditsResult, j["result"]).get("delta", {})
    for key, value in delta.get("accounts", {}).items():
        state["accounts"][key] = state["accounts"].get(key, 0) + value
    for key, value in delta.get("bonds", {}).items():
        old = state["bonds"].get(key, {**value, "amount": 0})
        state["bonds"][key] = {
            **old,
            **value,
            "amount": old["amount"] + value["amount"],
        }


def fold_member(members: dict[str, MemberRow], change: MemberState) -> None:
    """A member State into a fold: a copy of their row, or no row once they left."""
    if change["body"] is None:
        members.pop(change["id"], None)
    else:
        members[change["id"]] = change["body"].copy()


def in_memory(event: EventRow) -> EventRow | None:
    """A log row as readers of the cached log see it, or None when none reads it."""
    kind = event["kind"]
    payload = cast(object, event["payload"])
    if kind == "Evaluation" or (
        event["kind"] == "State" and event["payload"]["table"] not in CACHED_TABLES
    ):
        return None
    if event["kind"] == "Message":
        return {**event, "payload": without_bytes(event["payload"])}
    if event["kind"] == "Stored" and isinstance(payload, dict) and "event" in payload:
        stored = event["payload"]
        return {**event, "payload": {**stored, "event": without_bytes(stored["event"])}}
    return event


class Rows(list[sqlite3.Row]):
    def fetchone(self) -> sqlite3.Row | None:
        return self[0] if self else None

    def fetchall(self) -> list[sqlite3.Row]:
        return list(self)


class Connection:
    """The one SQLite connection, shared by threads: every statement runs under the
    store lock and returns fetched rows, so no cursor is ever stepped concurrently."""

    def __init__(self, db: sqlite3.Connection, lock: "TimedLock"):
        self._db, self._lock = db, lock

    def execute(
        self, sql: str, params: Sequence[object] | Mapping[str, object] = ()
    ) -> Rows:
        with self._lock:
            return Rows(self._db.execute(sql, params).fetchall())

    def executemany(self, sql: str, params: Iterable[Sequence[object]]) -> None:
        with self._lock:
            self._db.executemany(sql, params)

    def executescript(self, script: str) -> None:
        with self._lock:
            self._db.executescript(script)

    def iterdump(self) -> list[str]:
        with self._lock:
            return list(self._db.iterdump())

    def backup(self, path: str | PathLike[str]) -> None:
        """A consistent copy of the whole database; writers wait while it runs."""
        target = sqlite3.connect(path)
        with self._lock:
            self._db.backup(target)
        target.close()

    @property
    def in_transaction(self) -> bool:
        return self._db.in_transaction

    def close(self) -> None:
        with self._lock:
            self._db.close()


# A hold this long is logged with its holder's stack.
LONG_HOLD = 0.5


class TimedLock:
    """The store's RLock, remembering the longest hold since it was last read."""

    def __init__(self) -> None:
        self.lock, self.depth, self.since, self.longest = RLock(), 0, 0.0, 0.0

    def __enter__(self) -> None:
        self.lock.acquire()
        self.depth += 1
        if self.depth == 1:
            self.since = time.monotonic()

    def __exit__(self, *exc: object) -> None:
        self.depth -= 1
        held = 0.0 if self.depth else time.monotonic() - self.since
        self.longest = max(self.longest, held)
        self.lock.release()
        if held > LONG_HOLD:
            # Who held it: every writer waited that long.
            frames = traceback.extract_stack(limit=12)[:-1]
            logging.warning(
                "souk_store_lock_held ms=%d thread=%s at=%s",
                held * 1000,
                current_thread().name,
                " < ".join(f"{f.name}:{f.lineno}" for f in reversed(frames)),
            )

    def take_longest(self) -> float:
        longest, self.longest = self.longest, 0.0
        return longest


class Scoped:
    """One Souk's handle on the Souk-keyed tables (ADR 0036): it binds the Souk itself, at the
    statement's first `souk=?` (or `souk=:souk`), or first in an insert's `(souk, ...)` columns."""

    def __init__(self, db: Connection, souk: str):
        self.db, self.souk = db, souk

    def execute(
        self, sql: str, params: Sequence[object] | Mapping[str, object] = ()
    ) -> Rows:
        if isinstance(params, Mapping):
            if ":souk" not in sql:
                raise ValueError(f"no :souk in {sql}")
            return self.db.execute(sql, {**params, "souk": self.souk})
        found = re.search(r"\bsouk=\?|^\s*INSERT\b[^(]*\(souk\b", sql)
        if found is None:
            raise ValueError(f"no souk=? in {sql}")
        if sql.count("?") != len(params) + 1:
            raise ValueError(f"{len(params)} parameters for {sql}")
        at = sql[: found.start()].count("?")
        return self.db.execute(sql, (*params[:at], self.souk, *params[at:]))


class HostQueries:
    """Every statement that reads or changes Souk-keyed tables across Souks, each on purpose
    (ADR 0036). The store test (tests/store_scope.py) allows unscoped statements only here."""

    def __init__(
        self,
        db: Connection,
        *,
        ram_keys: Mapping[str, bytes] | None = None,
        unseal: Callable[[str, str], dict[str, object]] | None = None,
        seal_row: Callable[[str, str, object], str] | None = None,
    ):
        self.db = db
        self._ram_keys: Mapping[str, bytes] = ram_keys if ram_keys is not None else {}
        self._unseal = unseal
        self._seal_row = seal_row

    def heads(self) -> dict[str, int]:
        """Each Souk's last event: the host's notices start after it on a restart."""
        rows = self.db.execute("SELECT souk, max(seq) FROM events GROUP BY souk")
        return {r[0]: r[1] for r in rows}

    def waking(self) -> set[str]:
        """Start: the Souks a restart must look at, for what Engine.recover, Engine.next_wake
        and the workers act on; every other Souk's engine waits for its first use. A Souk
        has schedules unless its clock found its current revision has none."""
        kinds = ",".join("?" * len(EVENTS))
        found = {
            r[0]
            for r in self.db.execute(
                "SELECT souk FROM runs WHERE body->>'state' IN ('queued','active','driven')"
                " UNION SELECT souk FROM tool_journal WHERE body->>'state'='started'"
                " UNION SELECT souk FROM pending_calls"
                " WHERE body->>'state' IN ('pending','authorized')"
                " UNION SELECT souk FROM questions"
                " WHERE body->>'until' IS NOT NULL AND NOT body->>'expired'"
                " UNION SELECT souk FROM timers WHERE NOT body->>'fired'"
                " UNION SELECT souk FROM souks WHERE id IN ('pending','ending') AND body!='{}'"
                " UNION SELECT c.souk FROM souks c JOIN instances i ON i.id=c.souk"
                " WHERE c.id='current' AND i.unscheduled IS NOT c.body->>'program_sha'"
                # Decisions move forward: an event waits if past its Souk's last decision.
                " UNION SELECT souk FROM decisions"
                " WHERE body->>'applied' < json_array_length(body,'$.actions')"
                " OR body->>'notice_checked' = 0"
                " UNION SELECT i.id FROM instances i WHERE EXISTS (SELECT 1 FROM events e"
                f" WHERE e.souk=i.id AND e.kind IN ({kinds}) AND e.seq > coalesce("
                "(SELECT max(CAST(id AS INTEGER)) FROM decisions WHERE souk=i.id), 0))",
                tuple(EVENTS),
            )
        }
        found.update(self._ram_keys.keys())
        return found

    def memberships(self, person: str) -> list[str]:
        """The Souks a person is a member of: their own list."""
        return [
            r[0]
            for r in self.db.execute(
                "SELECT m.souk FROM members m JOIN instances i ON i.id=m.souk"
                " WHERE m.id=? ORDER BY i.rowid",
                (person,),
            )
        ]

    def _ephemeral_runs(self) -> list[dict[str, object]]:
        if not self._ram_keys or self._unseal is None:
            return []
        out: list[dict[str, object]] = []
        for souk in list(self._ram_keys):
            for r in self.db.execute("SELECT body FROM runs WHERE souk=?", (souk,)):
                out.append(self._unseal(souk, r[0]))
        return out

    def run_counts(self) -> dict[str, int]:
        """Queued and active runs on the host: the pool report and its sandbox demand."""
        rows = self.db.execute(
            "SELECT json_extract(body, '$.state'), count(*) FROM runs"
            " WHERE json_extract(body, '$.state') IN ('queued', 'active') GROUP BY 1"
        )
        counts: dict[str, int] = {r[0]: r[1] for r in rows}
        for run in self._ephemeral_runs():
            st = run.get("state")
            if st in ("queued", "active"):
                counts[st] = counts.get(st, 0) + 1
        return counts

    def full_slots(self, slots: int) -> set[str]:
        """People whose counted active runs, in any Souk, fill their share of the host's slots."""
        counts: dict[str, int] = {
            row[0]: row[1]
            for row in self.db.execute(
                "SELECT json_extract(body,'$.charged'), count(*) FROM runs"
                " WHERE json_extract(body,'$.state')='active'"
                " AND json_extract(body,'$.charged') IS NOT NULL"
                " GROUP BY 1"
            )
        }
        for run in self._ephemeral_runs():
            if run.get("state") == "active" and isinstance(run.get("charged"), str):
                person = cast("str", run["charged"])
                counts[person] = counts.get(person, 0) + 1
        return {person for person, n in counts.items() if n >= slots}

    def debug_granted(self, now: float) -> set[str]:
        """Souks whose debug_read grant is live: what an operator may read."""
        return {
            r[0]
            for r in self.db.execute(
                "SELECT souk FROM tool_journal WHERE json_extract(body,'$.tool')='debug_read'"
                " AND json_extract(body,'$.state')='done'"
                " AND json_extract(body,'$.result.until')>?",
                (now,),
            )
        }

    def idle_souks(self, before: float) -> list[sqlite3.Row]:
        """Operator stats: each Souk's size and last activity, for Souks idle since before."""
        return self.db.execute(
            "SELECT i.id AS souk_id, i.name, i.template, i.listed, i.created_at,"
            " max(e.at) AS last_activity_at, count(e.seq) AS events,"
            " coalesce(sum(length(e.payload)), 0) AS bytes"
            " FROM instances i LEFT JOIN events e ON e.souk=i.id GROUP BY i.id"
            " HAVING coalesce(max(e.at), i.created_at) < ? ORDER BY bytes DESC",
            (before,),
        )

    def journey_souks(self, before: float) -> list[str]:
        """Dev's retention: Souks a journey login created and only journey logins ever joined,
        with no event since before and no active run."""
        journey = "'journey-" + "[0-9a-f]" * 32 + "-*@example.com'"
        return [
            r[0]
            for r in self.db.execute(
                "SELECT i.id FROM instances i JOIN persons p ON p.id=i.created_by"
                f" WHERE p.email GLOB {journey}"
                " AND coalesce((SELECT max(at) FROM events WHERE souk=i.id), i.created_at) < ?"
                " AND NOT EXISTS (SELECT 1 FROM events e LEFT JOIN persons q"
                " ON q.id=json_extract(e.payload,'$.id') WHERE e.souk=i.id AND e.kind='State'"
                " AND json_extract(e.payload,'$.table')='members'"
                f" AND coalesce(q.email, '') NOT GLOB {journey})"
                " AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.souk=i.id"
                " AND json_extract(r.body,'$.state')='active')",
                (before,),
            )
        ]

    def run_changes(self, since: float) -> list[sqlite3.Row]:
        """Operator runs outline: run and journal changes in every Souk since a time."""
        return self.db.execute(
            "SELECT souk, payload, at FROM events WHERE kind='State' AND at>=?"
            " AND json_extract(payload,'$.table') IN ('runs','tool_journal') ORDER BY seq",
            (since,),
        )

    def invitations(self, person: str) -> list[sqlite3.Row]:
        """A person's invites in every Souk: their own list."""
        return self.db.execute(
            "SELECT invites.* FROM invites JOIN persons ON persons.email=invites.email"
            " WHERE persons.id=?",
            (person,),
        )

    def invite_link(self, link_id: str) -> sqlite3.Row | None:
        """An invite link by its id, from the bearer token that names it and its Souk."""
        return self.db.execute(
            "SELECT * FROM invite_links WHERE id=?", (link_id,)
        ).fetchone()

    def active_runs(self) -> int:
        """Health: active runs on the host."""
        plain = int(
            self.db.execute(
                "SELECT count(*) FROM runs WHERE json_extract(body,'$.state')='active'"
            )[0][0]
        )
        eph = sum(1 for r in self._ephemeral_runs() if r.get("state") == "active")
        return plain + eph

    def reproject(self) -> None:
        """Start: every projection rebuilt from every Souk's log. A row is its last State
        event's body, or absent if that body is null, as Store.project leaves it event by
        event; written once per row, since on Dev's store (26 Nov) one statement per event
        took 15 s of a handover's write freeze."""
        # SQLite reads the fields: a body stays the JSON text dumps() wrote, never parsed
        # (-> gives JSON text for any value, 'null' for a removed row).
        rows = self.db.execute(
            "SELECT souk, json_extract(payload, '$.table'), json_extract(payload, '$.id'),"
            " payload -> '$.body', payload FROM events WHERE kind='State' ORDER BY rowid"
        )
        last: dict[str, dict[tuple[str, str], str]] = {t: {} for t in PROJECTIONS}
        for souk, table, id, body, raw_payload in rows:
            if table is None and self._unseal is not None and souk in self._ram_keys:
                unsealed = self._unseal(souk, raw_payload)
                table = unsealed.get("table")
                id = unsealed.get("id")
                raw_body = unsealed.get("body")
                body = (
                    "null"
                    if raw_body is None
                    else (
                        self._seal_row(souk, str(table), raw_body)
                        if self._seal_row is not None
                        else dumps(raw_body)
                    )
                )
            if not isinstance(table, str) or table not in last:
                raise ValueError("unknown projection")
            if id is None or body is None:
                raise ValueError("a State event needs an id and a body")
            # The id column's TEXT affinity: 5 and "5" were one row.
            key = (souk, id if isinstance(id, str) else str(id))
            # Moved to the end, as INSERT OR REPLACE gives the row a new rowid: rows keep the
            # order of their last event, which a read without ORDER BY sees.
            bodies = last[table]
            bodies.pop(key, None)
            bodies[key] = body
        for table, bodies in last.items():
            self.db.execute(f"DELETE FROM {table}")
            self.db.executemany(
                f"INSERT INTO {table} (souk, id, body) VALUES (?,?,?)",
                [(s, i, b) for (s, i), b in bodies.items() if b != "null"],
            )
        logging.info(
            "souk_store_loaded events=%d state_rows=%d",
            self.db.execute("SELECT COUNT(*) FROM events")[0][0],
            len(rows),
        )


SCHEMA = """
            CREATE TABLE IF NOT EXISTS instances (
                id TEXT PRIMARY KEY, template TEXT, name TEXT NOT NULL,
                created_by TEXT NOT NULL, created_at REAL NOT NULL,
                listed INTEGER NOT NULL DEFAULT 0,
                ephemeral INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS eval_clock (seconds REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS persons (
                id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS tokens (
                id TEXT PRIMARY KEY, person TEXT NOT NULL, digest TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, expires REAL,
                name TEXT, souks TEXT, access TEXT,
                session INTEGER NOT NULL DEFAULT 0, created REAL, last_used REAL);
            CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                id TEXT PRIMARY KEY, person TEXT NOT NULL, client_id TEXT NOT NULL,
                client_name TEXT NOT NULL, token_id TEXT NOT NULL, digest TEXT NOT NULL,
                expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS invites (
                souk TEXT, email TEXT, roles TEXT NOT NULL, inviter TEXT,
                PRIMARY KEY(souk, email));
            CREATE TABLE IF NOT EXISTS invite_links (
                id TEXT PRIMARY KEY, souk TEXT NOT NULL, inviter TEXT NOT NULL,
                digest TEXT NOT NULL, roles TEXT NOT NULL, email TEXT,
                uses_left INTEGER NOT NULL, expires REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL,
                also TEXT);
            CREATE TABLE IF NOT EXISTS events (
                souk TEXT, seq INTEGER, thread TEXT, kind TEXT, payload TEXT,
                author TEXT, at REAL, PRIMARY KEY(souk, seq));
            CREATE INDEX IF NOT EXISTS events_member_activity ON events(souk, at, author)
                WHERE kind='Message' AND author IS NOT NULL;
            CREATE INDEX IF NOT EXISTS events_state_at ON events(at)
                WHERE kind='State';
            DROP TRIGGER IF EXISTS events_no_update;
            CREATE TRIGGER events_no_update BEFORE UPDATE ON events
                WHEN NOT (
                    NEW.kind = OLD.kind
                    AND NEW.souk = OLD.souk
                    AND NEW.seq = OLD.seq
                    AND NEW.thread IS OLD.thread
                    AND NEW.author IS OLD.author
                    AND NEW.at = OLD.at
                    AND json_extract(NEW.payload, '$.redacted') = 1
                    AND (
                        (
                            OLD.kind = 'Message'
                            AND (
                                (
                                    json_extract(NEW.payload, '$.text') = ''
                                    AND json_extract(NEW.payload, '$.files') = '[]'
                                )
                                OR json_extract(NEW.payload, '$._ram_sealed') IS NOT NULL
                            )
                        )
                        OR (
                            OLD.kind = 'Evaluation'
                            AND (
                                (
                                    json_extract(NEW.payload, '$.argument.payload.text') = ''
                                    AND json_extract(NEW.payload, '$.argument.payload.files') = '[]'
                                )
                                OR json_extract(NEW.payload, '$._ram_sealed') IS NOT NULL
                            )
                        )
                    )
                )
                BEGIN SELECT RAISE(ABORT, 'append-only'); END;
            DROP TRIGGER IF EXISTS events_no_delete;
            -- A Souk's log can go only with the Souk itself: after its instance row is gone.
            CREATE TRIGGER events_no_delete BEFORE DELETE ON events
                WHEN EXISTS (SELECT 1 FROM instances WHERE id=OLD.souk)
                BEGIN SELECT RAISE(ABORT, 'append-only'); END;
            CREATE TABLE IF NOT EXISTS souks (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS members (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS threads (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS decisions (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS questions (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS pending_calls (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS tool_journal (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS timers (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE TABLE IF NOT EXISTS runs (souk TEXT, id TEXT, body TEXT,
                PRIMARY KEY(souk,id));
            CREATE INDEX IF NOT EXISTS runs_state_charged ON runs(
                json_extract(body, '$.state'), json_extract(body, '$.charged'));
            -- Sealed keys for a Souk's tools (tool_keys.py): never in its log or projections.
            CREATE TABLE IF NOT EXISTS tool_keys (souk TEXT, name TEXT, sealed BLOB,
                PRIMARY KEY(souk,name));
            CREATE TABLE IF NOT EXISTS tool_grants (souk TEXT, name TEXT, sealed BLOB,
                PRIMARY KEY(souk,name));
            -- Operators' reads under a Souk's debug_read grant: outside its log, which a
            -- repeated read would otherwise grow.
            CREATE TABLE IF NOT EXISTS debug_reads (souk TEXT, at REAL, route TEXT,
                query TEXT);
            CREATE INDEX IF NOT EXISTS debug_reads_souk ON debug_reads(souk, at);
            -- Templates an operator published: a starting copy for new Souks, never a
            -- Souk's program. A removed one keeps its row, bundle NULL, so versions only grow.
            CREATE TABLE IF NOT EXISTS templates (
                name TEXT PRIMARY KEY, bundle TEXT, sha256 TEXT, version INTEGER NOT NULL,
                at REAL NOT NULL);
"""


class Store:
    # Signed change records (records.py); serve.py sets it inside a CVM.
    records: "Records | None" = None
    # A handover froze it (handover.py): its backups stop.
    frozen = False

    def __init__(self, path: str | PathLike[str] = ":memory:", reproject: bool = True):
        # shortcut: one SQLite file per host; move to Postgres to run more than one host.
        db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        db.row_factory = sqlite3.Row
        self.lock = TimedLock()
        self.db = Connection(db, self.lock)
        # Each read Souk's log, extended from SQLite on read; readers must not mutate it. It
        # leaves out what no reader uses: all_events and event read those from disk.
        # shortcut: a log stays until restart once read; evict idle Souks if stats show the need.
        self.decoded: dict[str, list[EventRow]] = {}
        self.named: set[str] = set()
        self.read_to: dict[str, int] = {}
        # Per-Souk RAM-only keys for EPHEMERAL=True rooms: never derived from KMS,
        # never written to disk, and cryptographically shredded on delete or reboot.
        self._ram_keys: dict[str, bytes] = {}
        self._ephemeral_ids: set[str] = set()
        # The host's: called with each Souk whose log grows, so its loops visit only those.
        self.touch: Callable[[str], None] = lambda souk: None
        self.host = HostQueries(
            self.db,
            ram_keys=self._ram_keys,
            unseal=self._unseal_payload,
            seal_row=self._seal_row,
        )
        blob_root = (
            Path(path).resolve().parent / "blobs" if str(path) != ":memory:" else None
        )
        self.blobs = BlobStore(blob_root)
        had = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master")}
        self.db.executescript(SCHEMA)
        # Columns added to stores made before them: the template version a Souk was created
        # from, and the revision its clock last found without schedules (HostQueries.waking);
        # who let each person into the network and their runs today (auth.py), where
        # the default is for accounts from before the host asked for an invitation, which
        # keep what they had; and the opt-in email when something waits, off until asked.
        self.add_columns(
            "instances",
            "template_version INTEGER",
            "template_sha256 TEXT",
            "unscheduled TEXT",
            "ephemeral INTEGER NOT NULL DEFAULT 0",
        )
        self.add_columns(
            "persons",
            "invited_by TEXT DEFAULT 'existing'",
            "run_day INTEGER",
            "runs INTEGER",
            "notify INTEGER NOT NULL DEFAULT 0",
            "notify_token TEXT",
            "notified_at REAL",
            "notify_waiting REAL",
        )
        self.add_columns("invite_links", "also TEXT")
        # Purge any persisted EPHEMERAL Souks whose volatile RAM keys died across restart
        # so they can NEVER come back as plaintext zombies.
        self.purge_orphaned_ephemeral()
        # A handover's store is A's file byte for byte, its projections as A served them a
        # moment ago; only a projection new in this code has none yet.
        if reproject or not had >= set(PROJECTIONS):
            self.rebuild()

    def add_columns(self, table: str, *columns: str) -> None:
        have = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}
        with self.transaction():
            for column in columns:
                if column.split()[0] not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")

    def purge_orphaned_ephemeral(self) -> int:
        """Delete every persisted ephemeral Souk whose volatile RAM key is gone (e.g. after reboot)."""
        orphans = [
            str(r[0])
            for r in self.db.execute("SELECT id FROM instances WHERE ephemeral=1")
            if str(r[0]) not in self._ram_keys
        ]
        for sid in orphans:
            self.delete(sid)
        return len(orphans)

    def enable_ephemeral(self, souk: str) -> None:
        """Bind a Souk to a volatile in-RAM ChaCha20-Poly1305 key (no KMS, dies on reboot/delete)."""
        with self.lock:
            self._ephemeral_ids.add(souk)
            self._ram_keys.setdefault(souk, os.urandom(32))
            self.db.execute("UPDATE instances SET ephemeral=1 WHERE id=?", (souk,))

    def is_ephemeral(self, souk: str) -> bool:
        return souk in self._ram_keys or souk in self._ephemeral_ids

    def ram_key(self, souk: str) -> bytes | None:
        return self._ram_keys.get(souk)

    _SEALED_PROJECTIONS: frozenset[str] = frozenset(
        {"threads", "decisions", "questions", "pending_calls", "tool_journal", "runs"}
    )

    def _seal_blob(self, souk: str, data: object) -> str:
        key = self._ram_keys.get(souk)
        if key is None:
            if souk in self._ephemeral_ids:
                raise RuntimeError(
                    "ephemeral key unavailable; refusing plaintext write"
                )
            return dumps(data)
        nonce = os.urandom(12)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        sealed, tag = cipher.encrypt_and_digest(dumps(data).encode())
        return dumps({"_ram_sealed": base64.b64encode(nonce + sealed + tag).decode()})

    def _seal_payload(self, souk: str, kind: str, payload: Mapping[str, object]) -> str:
        del kind
        return self._seal_blob(souk, payload)

    def _unseal_payload(self, souk: str, raw: str) -> dict[str, object]:
        parsed = cast("dict[str, object]", json.loads(raw))
        token = parsed.get("_ram_sealed")
        if not isinstance(token, str):
            return parsed
        key = self._ram_keys.get(souk)
        if key is None:
            return {"_erased": True}
        wire = base64.b64decode(token, validate=True)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=wire[:12])
        plaintext = cipher.decrypt_and_verify(wire[12:-16], wire[-16:])
        return cast("dict[str, object]", json.loads(plaintext))

    def _seal_row(self, souk: str, table: str, body: object) -> str:
        if table in self._SEALED_PROJECTIONS:
            return self._seal_blob(souk, body)
        return dumps(body)

    def unseal_row(self, souk: str, table: str, raw: str) -> Row:
        if table in self._SEALED_PROJECTIONS:
            return cast("Row", self._unseal_payload(souk, raw))
        return cast("Row", json.loads(raw))

    def _encode_redacted(self, souk: str, payload: Mapping[str, object]) -> str:
        if not self.is_ephemeral(souk):
            return dumps(payload)
        sealed = cast("dict[str, object]", json.loads(self._seal_blob(souk, payload)))
        sealed["redacted"] = True
        return dumps(sealed)

    def _redact_evaluations(self, souk: str, message_id: int) -> None:
        eval_rows = (
            self.scoped(souk)
            .execute(
                "SELECT seq, payload FROM events WHERE souk=? AND seq>? AND kind='Evaluation'",
                (message_id,),
            )
            .fetchall()
        )
        for ev in eval_rows:
            parsed = self._unseal_payload(souk, ev["payload"])
            arg = parsed.get("argument")
            if not isinstance(arg, dict):
                continue
            arg_d = cast("dict[str, object]", arg)
            if arg_d.get("kind") != "Message":
                continue
            inner = arg_d.get("payload")
            if not isinstance(inner, dict):
                continue
            inner_d = cast("dict[str, object]", inner)
            if inner_d.get("id") != message_id:
                continue
            new_inner = dict(inner_d)
            new_inner["text"] = ""
            new_inner["files"] = []
            new_inner["redacted"] = True
            new_arg = dict(arg_d)
            new_arg["payload"] = new_inner
            new_eval = dict(parsed)
            new_eval["argument"] = new_arg
            new_eval["redacted"] = True
            self.scoped(souk).execute(
                "UPDATE events SET payload=? WHERE souk=? AND seq=?",
                (self._encode_redacted(souk, new_eval), ev["seq"]),
            )

    def redact_message(self, souk: str, message_id: int) -> bool:
        """Blank a Message event (and its Evaluation argument copy) in SQLite and delete its upload manifests.

        Does not scrub downstream Stored/ToolDone copies if a program explicitly copied message text there.
        """
        with self.transaction():
            row = (
                self.scoped(souk)
                .execute(
                    "SELECT seq, thread, kind, payload, author, at FROM events"
                    " WHERE souk=? AND seq=? AND kind='Message'",
                    (message_id,),
                )
                .fetchone()
            )
            if row is None:
                return False
            old = self._unseal_payload(souk, row["payload"])
            raw_files = old.get("files")
            upload_ids: list[str] = []
            if isinstance(raw_files, list):
                for item in cast("list[object]", raw_files):
                    if isinstance(item, dict):
                        uid = cast("dict[str, object]", item).get("upload_id")
                        if isinstance(uid, str):
                            upload_ids.append(uid)
            tombstone: dict[str, object] = {
                "kind": old.get("kind", "message"),
                "sender": old.get("sender"),
                "text": "",
                "files": [],
                "redacted": True,
                "at": old.get("at", row["at"]),
                "id": message_id,
                "thread": old.get("thread", row["thread"]),
                "souk": souk,
            }
            self.scoped(souk).execute(
                "UPDATE events SET payload=? WHERE souk=? AND seq=?",
                (self._encode_redacted(souk, tombstone), message_id),
            )
            self._redact_evaluations(souk, message_id)
            self.decoded.pop(souk, None)
            self.read_to.pop(souk, None)
        for uid in upload_ids:
            self.blobs.delete_upload(uid)
        return True

    def delete(self, souk: str) -> None:
        """Every row of one Souk, its log included."""
        with self.transaction():
            self._ram_keys.pop(souk, None)
            self._ephemeral_ids.discard(souk)
            self.blobs.erase_souk(souk)
            self.db.execute("DELETE FROM instances WHERE id=?", (souk,))
            for table in (
                "events",
                "invites",
                "invite_links",
                "tool_keys",
                "tool_grants",
                "debug_reads",
                *PROJECTIONS,
            ):
                self.scoped(souk).execute(f"DELETE FROM {table} WHERE souk=?")
            self.decoded.pop(souk, None)
            self.read_to.pop(souk, None)

    def scoped(self, souk: str) -> Scoped:
        return Scoped(self.db, souk)

    def instances(self) -> dict[str, Instance]:
        return {
            # A row of the instances table, from SQLite.
            r["id"]: cast(Instance, dict(r))
            for r in self.db.execute("SELECT * FROM instances")
        }

    @overload
    def rows(self, table: Literal["souks"], souk: str) -> dict[str, SoukRow]: ...
    @overload
    def rows(self, table: Literal["members"], souk: str) -> dict[str, MemberRow]: ...
    @overload
    def rows(self, table: Literal["threads"], souk: str) -> dict[str, ThreadRow]: ...
    @overload
    def rows(
        self, table: Literal["decisions"], souk: str
    ) -> dict[str, DecisionRow]: ...
    @overload
    def rows(
        self, table: Literal["questions"], souk: str
    ) -> dict[str, QuestionRow]: ...
    @overload
    def rows(
        self, table: Literal["pending_calls"], souk: str
    ) -> dict[str, PendingCallRow]: ...
    @overload
    def rows(
        self, table: Literal["tool_journal"], souk: str
    ) -> dict[str, JournalRow]: ...
    @overload
    def rows(self, table: Literal["timers"], souk: str) -> dict[str, TimerRow]: ...
    @overload
    def rows(self, table: Literal["runs"], souk: str) -> dict[str, RunRow]: ...
    @overload
    def rows(self, table: str, souk: str) -> Mapping[str, Row]: ...
    def rows(self, table: str, souk: str) -> Mapping[str, Row]:
        if table not in PROJECTIONS:
            raise ValueError("unknown projection")
        if table == "members":
            self.name_members(souk)
        return {
            r["id"]: self.unseal_row(souk, table, r["body"])
            for r in self.scoped(souk).execute(
                f"SELECT id, body FROM {table} WHERE souk=?"
            )
        }

    @overload
    def rows_with(
        self,
        table: Literal["decisions"],
        souk: str,
        field: str,
        value: str | None = None,
    ) -> dict[str, DecisionRow]: ...
    @overload
    def rows_with(
        self,
        table: Literal["tool_journal"],
        souk: str,
        field: str,
        value: str | None = None,
    ) -> dict[str, JournalRow]: ...
    @overload
    def rows_with(
        self, table: str, souk: str, field: str, value: str | None = None
    ) -> Mapping[str, Row]: ...
    def rows_with(
        self, table: str, souk: str, field: str, value: str | None = None
    ) -> Mapping[str, Row]:
        """Rows whose body sets a top-level field (to value, when one is given), decoding
        only those: reading one thread must not cost the Souk's whole history."""
        if table not in PROJECTIONS:
            raise ValueError("unknown projection")
        if table in self._SEALED_PROJECTIONS and self.is_ephemeral(souk):
            all_rows = self.rows(table, souk)
            return {
                rid: body
                for rid, body in all_rows.items()
                if field in body and (value is None or body[field] == value)
            }
        test = "IS NOT NULL" if value is None else "= ?"
        found = self.scoped(souk).execute(
            f"SELECT id, body FROM {table} WHERE souk=? AND json_extract(body, ?) {test}",
            ("$." + field, *(() if value is None else (value,))),
        )
        return {r["id"]: self.unseal_row(souk, table, r["body"]) for r in found}

    @overload
    def row(
        self, table: Literal["souks"], souk: str, id: Literal["current"]
    ) -> CurrentRow | None: ...
    @overload
    def row(
        self, table: Literal["souks"], souk: str, id: Literal["pending"]
    ) -> PendingRow | Cleared | None: ...
    @overload
    def row(
        self, table: Literal["souks"], souk: str, id: Literal["launch"]
    ) -> LaunchRow | None: ...
    @overload
    def row(
        self, table: Literal["souks"], souk: str, id: Literal["ending"]
    ) -> EndingRow | Cleared | None: ...
    @overload
    def row(
        self, table: Literal["souks"], souk: str, id: Literal["schedule_slot"]
    ) -> SlotRow | None: ...
    # By a program digest, a revision; any other name is one of the rows above.
    @overload
    def row(self, table: Literal["souks"], souk: str, id: str) -> SoukRow | None: ...
    @overload
    def row(
        self, table: Literal["members"], souk: str, id: str
    ) -> MemberRow | None: ...
    @overload
    def row(
        self, table: Literal["threads"], souk: str, id: str | None
    ) -> ThreadRow | None: ...
    @overload
    def row(
        self, table: Literal["decisions"], souk: str, id: str
    ) -> DecisionRow | None: ...
    @overload
    def row(
        self, table: Literal["questions"], souk: str, id: str
    ) -> QuestionRow | None: ...
    @overload
    def row(
        self, table: Literal["pending_calls"], souk: str, id: str
    ) -> PendingCallRow | None: ...
    @overload
    def row(
        self, table: Literal["tool_journal"], souk: str, id: str
    ) -> JournalRow | None: ...
    @overload
    def row(self, table: Literal["timers"], souk: str, id: str) -> TimerRow | None: ...
    @overload
    def row(self, table: Literal["runs"], souk: str, id: str) -> RunRow | None: ...
    @overload
    def row(self, table: str, souk: str, id: str) -> Row | None: ...
    def row(self, table: str, souk: str, id: str | None) -> Row | None:
        if table not in PROJECTIONS:
            raise ValueError("unknown projection")
        if table == "members":
            self.name_members(souk)
        row = (
            self.scoped(souk)
            .execute(f"SELECT body FROM {table} WHERE souk=? AND id=?", (id,))
            .fetchone()
        )
        return self.unseal_row(souk, table, row["body"]) if row else None

    def name_members(self, souk: str) -> None:
        """Until a member chooses a name, they are Member n, n their place in the Souk's join
        order (the creator is Member 1), past any name already taken. Stored in the member
        row, so a name stays once given. Reads call this; only a Souk with an unnamed member
        is scanned."""
        if souk in self.named:
            return
        with self.transaction():
            members = sorted(
                (
                    (json.loads(r["body"]), r["id"])
                    for r in self.scoped(souk).execute(
                        "SELECT id, body FROM members WHERE souk=?"
                    )
                ),
                key=lambda row: (row[0].get("joined_at", 0), row[1]),
            )
            # Members may rename themselves, so names are compared in any case.
            used = {m["name"].casefold() for m, _ in members if m.get("name")}
            for place, (member, person) in enumerate(members, 1):
                if member.get("name"):
                    continue
                while f"member {place}" in used:
                    place += 1
                used.add(f"member {place}")
                self.put(souk, "members", person, member | {"name": f"Member {place}"})
            self.named.add(souk)

    def member_names(
        self, souk: str, value: object, members: Mapping[str, MemberRow] | None = None
    ) -> dict[str, str]:
        """Names only for IDs already present in the visible structured value. A caller
        naming many values passes the members it read once."""
        found: set[str] = set()

        def visit(value: object) -> None:
            if isinstance(value, str):
                found.add(value)
            elif isinstance(value, dict):
                entries = cast("dict[object, object]", value)
                for key, item in entries.items():
                    visit(key)
                    visit(item)
            elif isinstance(value, (list, tuple)):
                items = cast("list[object] | tuple[object, ...]", value)
                for item in items:
                    visit(item)

        visit(value)
        if members is None:
            members = self.rows("members", souk)
        return {p: m["name"] for p, m in members.items() if p in found}

    def event(self, souk: str, seq: int) -> EventRow | None:
        row = (
            self.scoped(souk)
            .execute("SELECT * FROM events WHERE souk=? AND seq=?", (seq,))
            .fetchone()
        )
        # A log row, from SQLite.
        return (
            cast(
                EventRow,
                dict(row) | {"payload": self._unseal_payload(souk, row["payload"])},
            )
            if row
            else None
        )

    def events(self, souk: str) -> list[EventRow]:
        with self.lock:
            log = self.decoded.setdefault(souk, [])
            for r in self.scoped(souk).execute(
                "SELECT * FROM events WHERE souk=? AND seq>? ORDER BY seq",
                (self.read_to.get(souk, 0),),
            ):
                self.read_to[souk] = r["seq"]
                # A log row, from SQLite.
                row = cast(
                    EventRow,
                    dict(r) | {"payload": self._unseal_payload(souk, r["payload"])},
                )
                event = in_memory(row)
                if event is not None:
                    log.append(event)
            # A copy: a reader outside the lock must not see rows of a transaction that rolls back.
            return list(log)

    def all_events(self, souk: str) -> list[EventRow]:
        """Every row as written, straight from disk: for replay and audits."""
        return [
            # A log row, from SQLite.
            cast(
                EventRow,
                dict(r) | {"payload": self._unseal_payload(souk, r["payload"])},
            )
            for r in self.scoped(souk).execute(
                "SELECT * FROM events WHERE souk=? ORDER BY seq"
            )
        ]

    def log_page(self, souk: str, after: int, limit: int) -> list[EventRow]:
        """A page of the log as written, without attachments: for the debug archive."""
        if self.is_ephemeral(souk):
            return []
        return [
            # A log row, from SQLite; Message and Stored rows lack their files.
            cast(
                EventRow,
                dict(r) | {"payload": self._unseal_payload(souk, r["payload"])},
            )
            for r in self.scoped(souk).execute(
                "SELECT souk, seq, thread, kind, author, at,"
                " CASE kind WHEN 'Message' THEN json_remove(payload, '$.files')"
                " WHEN 'Stored' THEN json_remove(payload, '$.event.files')"
                " ELSE payload END AS payload"
                " FROM events WHERE souk=? AND seq>? ORDER BY seq LIMIT ?",
                (after, limit),
            )
        ]

    def clock_offset(self) -> float:
        row = self.db.execute("SELECT seconds FROM eval_clock").fetchone()
        return row[0] if row else 0

    def set_clock_offset(self, seconds: float) -> None:
        with self.transaction():
            self.db.execute("DELETE FROM eval_clock")
            self.db.execute("INSERT INTO eval_clock VALUES (?)", (seconds,))

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self.lock:
            nested = self.db.in_transaction
            if not nested:
                self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                if not nested:
                    self.db.execute("COMMIT")
            except BaseException:
                if not nested:
                    self.db.execute("ROLLBACK")
                    self.named.clear()
                    for souk, log in self.decoded.items():
                        row = (
                            self.scoped(souk)
                            .execute(
                                "SELECT COALESCE(MAX(seq),0) FROM events WHERE souk=?"
                            )
                            .fetchone()
                        )
                        assert row is not None
                        top = row[0]
                        while log and log[-1]["seq"] > top:
                            log.pop()
                        self.read_to[souk] = min(self.read_to.get(souk, 0), top)
                raise

    def append(
        self,
        souk: str,
        thread: str | None,
        kind: str,
        payload: Mapping[str, object],
        at: float = 0,
        author: str | None = None,
    ) -> int:
        with self.transaction():
            row = (
                self.scoped(souk)
                .execute("SELECT COALESCE(MAX(seq),0)+1 FROM events WHERE souk=?")
                .fetchone()
            )
            assert row is not None
            seq = row[0]
            self.scoped(souk).execute(
                "INSERT INTO events (souk, seq, thread, kind, payload, author, at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    seq,
                    thread,
                    kind,
                    self._seal_payload(souk, kind, payload),
                    author,
                    at,
                ),
            )
            self.project(souk, kind, payload)
            self.touch(souk)
            stats.event(souk)
            return seq

    def project(self, souk: str, kind: str, payload: Mapping[str, object]) -> None:
        if kind == "State":
            table, id, body = payload["table"], payload["id"], payload["body"]
            if table not in PROJECTIONS:
                raise ValueError("unknown projection")
            if body is None:
                self.scoped(souk).execute(
                    f"DELETE FROM {table} WHERE souk=? AND id=?", (id,)
                )
                return
            self.scoped(souk).execute(
                f"INSERT OR REPLACE INTO {table} (souk, id, body) VALUES (?,?,?)",
                (id, self._seal_row(souk, str(table), body)),
            )

    def put(
        self,
        souk: str,
        table: str,
        id: str,
        body: Row,
        thread: str | None = None,
        at: float = 0,
    ) -> int:
        if table == "members" and not body.get("name"):
            self.named.discard(souk)
        return self.append(
            souk, thread, "State", dict(table=table, id=id, body=body), at
        )

    def remove(self, souk: str, table: str, id: str, at: float = 0) -> int:
        """A State event with no body: replay drops the row too."""
        return self.append(souk, None, "State", dict(table=table, id=id, body=None), at)

    def rebuild(self) -> None:
        with self.transaction():
            self.named.clear()
            self.host.reproject()

    def view(self, souk: str) -> Snapshot:
        self.name_members(souk)
        # Programs get only a fold of events and recorded tool/question facts.
        state = Snapshot(
            members={},
            threads={},
            messages={},
            questions={},
            resident=[],
            resident_keys={},
            bonds={},
            accounts={},
        )
        # Resident records by seq, or by key for a keyed one, which a later store replaces.
        resident: dict[tuple[str, str] | int, StoredRecord] = {}
        journal: dict[str, JournalRow] = {}
        threads: dict[str, ThreadRow] = {}
        help_threads = {
            id for id, t in self.rows("threads", souk).items() if t.get("help")
        }
        for e in self.events(souk):
            stored_event = (
                cast(object, e["payload"].get("event"))
                if e["kind"] == "Stored"
                else None
            )
            if (
                e["thread"] in help_threads
                or (e["kind"] == "Message" and e["payload"].get("kind") == "help")
                or (
                    isinstance(stored_event, dict)
                    and cast(JSON, stored_event).get("kind") == "help"
                )
                or (
                    e["kind"] == "State"
                    and e["payload"]["table"] == "threads"
                    and e["payload"]["id"] in help_threads
                )
            ):
                continue
            if e["kind"] == "Message":
                # The row is the event the program was handed, so it carries the same ID.
                state["messages"][str(e["seq"])] = {
                    **program_event(e["payload"], e["seq"]),
                    "id": e["seq"],
                }
            elif (
                e["kind"] == "Stored"
                and e["payload"].get("resident")
                and isinstance(stored_event, dict)
            ):
                p = e["payload"]
                name = ("key", p["key"]) if "key" in p else e["seq"]
                resident.pop(name, None)
                resident[name] = program_event(p["event"])
            elif e["kind"] == "State":
                change = e["payload"]
                # A copy: the fold below edits members and threads, and body is the cached event's.
                if change["table"] == "members":
                    fold_member(state["members"], change)
                elif change["table"] == "threads":
                    threads[change["id"]] = change["body"].copy()
                elif change["table"] == "questions":
                    state["questions"][change["id"]] = change["body"].copy()
                elif change["table"] == "tool_journal":
                    journal.pop(change["id"], None)
                    journal[change["id"]] = change["body"]
        for name, record in resident.items():
            if isinstance(name, tuple):
                state["resident_keys"][name[1]] = len(state["resident"])
            state["resident"].append(record)
        for message in state["messages"].values():
            sender = message["sender"]
            member = state["members"].get(sender["person"])
            if member:
                message["sender"] = {**sender, "name": member["name"]}
        done: dict[str | None, list[JournalRow]] = {}
        for j in journal.values():
            if j["state"] == "done":
                done.setdefault(j["thread"], []).append(j)
                if j["tool"].startswith("credits."):
                    _fold_credits(state, j)
        for id, t in threads.items():
            shown = state["threads"][id] = {
                **t,
                "members": [state["members"][p] for p in t["members"]],
                "facts": {},
                "results": {},
            }
            for j in done.get(id, ()):
                shown["facts"][j["tool"]] = j["result"]
                shown["results"].setdefault(j["tool"], []).append(j["result"])
        return state
