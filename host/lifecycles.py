"""The states of runs, tool calls and approvals, and the moves the host allows between them."""

# The host enforces these transitions to prevent reopening completed work.
RESULTS = {"done", "failed", "unknown", "denied"}
LIFECYCLES: dict[str, dict[str, set[str]]] = {
    "runs": {
        "queued": {"active"},
        # driven: waiting for a member holding the run's driver role, never a model worker.
        "driven": {"done", "failed", "interrupted"},
        # queued again: a transient failure that left nothing behind is retried.
        "active": {"done", "failed", "interrupted", "queued"},
        "done": set(),
        "failed": set(),
        "interrupted": set(),
    },
    "tool_journal": {
        # unknown: the external effect may or may not have happened; failed: a program
        # tool, sandboxed code with no effect, raised.
        "started": {"done", "failed", "unknown"},
        **{state: set() for state in RESULTS},
    },
    "pending_calls": {
        # Any result: re-delivery can guard the call again before every approval is in.
        "pending": {"authorized", "rejected", *RESULTS},
        "authorized": {"rejected", *RESULTS},
        # A recovered decision can guard its call again; the row then records that result.
        "rejected": set(RESULTS),
        **{state: set() for state in RESULTS},
    },
}
# States that leave a thread's work unresolved, so the thread can't be repinned.
OPEN: dict[str, set[str]] = dict(
    runs={"queued", "active", "driven"},
    tool_journal={"started", "unknown"},
    pending_calls={"pending", "authorized"},
)
