"""ADR 0036's store check: every statement on a Souk-keyed table goes through Store.scoped(souk)
and names its Souk, or is one of HostQueries' intended crossings. SQLite's trace callback sees
each statement as it runs, so SQL built at run time is checked too."""

import re
import sys
from pathlib import Path

HOST = Path(__file__).resolve().parents[1]
STORE = str(HOST / "store.py")
TESTS = str(HOST / "tests")
LITERAL = re.compile(r"'(?:[^']|'')*'")
PREDICATE = re.compile(
    r"\bsouk\s*=\s*\?|\bsouk\s+IN\s*\(\s*\?|^\s*INSERT\b[^(]*\(\s*souk\b", re.I
)


def souk_tables(db):
    names = [
        r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    ]
    return {
        n
        for n in names
        if "souk" in {c[1] for c in db.execute(f"PRAGMA table_info({n})")}
    }


def touches(sql, tables):
    """The Souk-keyed tables a statement reads or writes, its literals blanked so a payload that
    quotes SQL counts for nothing."""
    if sql.startswith("--") or re.match(r"\s*(CREATE|DROP|ALTER|PRAGMA)\b", sql, re.I):
        return set()
    found = re.findall(r"\b(?:FROM|JOIN|INTO|UPDATE)\s+(\w+)", sql, re.I)
    return {t for t in found if t in tables}


def problem(sql, tables, frame):
    """Why a statement breaks the rule, or None. frame is the trace callback's caller."""
    sql = LITERAL.sub("?", sql)
    if not touches(sql, tables):
        return None
    while (
        frame
        and frame.f_code.co_filename == STORE
        and frame.f_code.co_qualname.startswith("Connection.")
    ):
        frame = frame.f_back
    if frame is None or frame.f_code.co_filename.startswith(TESTS):
        return None
    caller = frame.f_code.co_qualname
    outer = frame
    while outer:
        if outer.f_code.co_filename == STORE and outer.f_code.co_qualname.startswith(
            "HostQueries."
        ):
            return None
        outer = outer.f_back
    if not PREDICATE.search(sql):
        return f"no Souk predicate, outside HostQueries ({caller})"
    if not (frame.f_code.co_filename == STORE and caller == "Scoped.execute"):
        return (
            f"not through Store.scoped ({Path(frame.f_code.co_filename).name}:{caller})"
        )
    return None


def watch(store):
    """Install the check on a store; returns the list it appends (problem, statement) to."""
    found, raw = [], store.db._db
    tables = souk_tables(raw)

    def trace(sql):
        why = problem(sql, tables, sys._getframe(1))
        if why:
            found.append((why, sql[:300]))

    raw.set_trace_callback(trace)
    return found
