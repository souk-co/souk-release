"""Whether a failing thread is safe to move to a newer program revision."""

import os
from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal, cast

from lifecycles import OPEN
from sandbox import declared_kits
from shapes import JournalRow, PendingCallRow, RunRow, ThreadRow
from souk_sdk import WORKSPACE_TOOLS
from tools import RENAMED_NATIVES

if TYPE_CHECKING:
    from engine import Engine

# Tools that only message members, record findings or read: a thread that has used
# nothing else has never held value, so a newer program can't take control of any.
MESSAGING = {
    "post",
    "reply",
    "ask",
    "record",
    "set_timer",
    "runs",
    "diagnostics.export",
    "runtime.read_attachment",
    *("runtime." + name for name in RENAMED_NATIVES),
    *WORKSPACE_TOOLS,
}


def holds_value(bundle: Mapping[str, str]) -> bool:
    """A program can hold value through the credits kit; diagnostics only exports."""
    return any(k not in {"diagnostics"} for k in declared_kits(bundle["souk.py"]))


DEV_ENVS = frozenset({"dev", "staging", "preview"})


def is_dev_env() -> bool:
    return os.environ.get("SOUK_ENV") in DEV_ENVS


def held_reason(engine: "Engine", thread: str) -> str | None:
    """Fail closed. Value can sit where no thread-local tool call shows it (a chain
    escrow read at top level, a member's own contract call), so a Souk whose program
    can hold value keeps every thread pinned. Otherwise any tool beyond messaging,
    or a timer still to fire, keeps the thread pinned. Dev and Staging, which hold
    no real value, let a member move any failing thread."""
    if is_dev_env():
        return None
    # From SQLite: repin read this thread's row in the same transaction.
    pinned = cast(ThreadRow, engine.store.row("threads", engine.souk, thread))[
        "program_sha"
    ]
    if any(holds_value(engine.bundle(r)) for r in (pinned, engine.program()[0])):
        return "this Souk's program can hold value, so its threads stay pinned"
    for row in engine.rows("tool_journal").values():
        tool = row["tool"]
        if (
            row.get("thread") == thread
            and row["state"] != "denied"
            and not (tool in MESSAGING or tool.startswith("runtime.web_"))
        ):
            return f"this thread has used {tool}, so it may hold value"
    if any(
        t.get("thread") == thread and not t.get("fired")
        for t in engine.rows("timers").values()
    ):
        return "this thread has a timer still to fire"
    return None


def in_flight(engine: "Engine", thread: str) -> str | None:
    """Why a thread can't change revision now: work in it still unresolved, or None."""
    unresolved: tuple[
        tuple[Literal["pending_calls", "runs", "tool_journal"], str], ...
    ] = (
        ("pending_calls", "a pending approval"),
        ("runs", "a queued or active run"),
        ("tool_journal", "an unresolved tool call"),
    )
    for table, reason in unresolved:
        rows = cast(
            "dict[str, PendingCallRow | RunRow | JournalRow]", engine.rows(table)
        )
        if any(
            r["thread"] == thread and r["state"] in OPEN[table] for r in rows.values()
        ):
            return f"this thread has {reason}"
    return None
