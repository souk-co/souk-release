import json
import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from engine import Engine

import stats
from auth import RUN_SLOTS_PER_PERSON
from shapes import (
    JSON,
    CallResult,
    Driven,
    DrivenCall,
    DrivingRow,
    Runner,
    RunRequest,
    RunRow,
    RunsArgs,
    RuntimeRef,
)
from souk_sdk import RunFinished, RunInterrupted

# shortcut: a read returns about this many characters of steps, and a longer text shows its
# start; page within one text when an Amin needs all of it.
PAGE_CHARACTERS = 20_000
TEXT_CHARACTERS = 4_000
RUNS_PER_LIST = 100
NO_RUN = "no such run in this Souk"
DRIVER_TIMEOUT = "driver timeout"
# A run's reason when the host's own model provider can't be set up: rerunning cannot fix it.
MODEL_UNREACHABLE = (
    "this Souk's model is not reachable: the host's provider setup failed, so no run can"
    " start until its operators fix it, and its health check reports this to them"
)


class RunFailed(RuntimeError):
    """A run failure the host may rerun; backoff when the model provider is unavailable."""

    def __init__(self, message: str, *, backoff: bool = False) -> None:
        super().__init__(message)
        self.backoff = backoff


class RunDeadline(TimeoutError):
    """The host stopped waiting for a run past its deadline."""


class ModelRefused(RuntimeError):
    """A model, its key or the provider setup is unusable; the message is the reason members read."""


class KeyRefused(ValueError):
    """The provider's check of a Souk's key for a model did not pass."""


def failure_reason(error: BaseException) -> str:
    """A failed run's reason for members and the program, in words; the runtime's raw
    outcome stays in the host's log."""
    if isinstance(error, RunDeadline):
        return f"the run hit its total time limit and was stopped: {error}"
    if isinstance(error, (ModelRefused, RunFailed)) or type(error) is RuntimeError:
        return str(error)
    return f"the host failed running it ({type(error).__name__}: {error})"


def seq_order(id: str) -> tuple[int, str]:
    """Run and timer ids start with their event's seq; text order puts 100 before 99."""
    return int(id.split(":")[0]), id


def run_next(self: "Engine", runner: Runner) -> bool:
    claimed = self.claim_run()
    if claimed is None:
        return False
    r, request = claimed
    stats.count("runs", "started")

    def execute(tool_call_id: object, tool: str, args: JSON) -> CallResult:
        if not isinstance(tool_call_id, str) or not tool_call_id:
            raise ValueError("missing agent tool call ID")
        if tool not in r["tools"] and not (
            tool == "runtime.read_file" and "runtime.web_fetch" in r["tools"]
        ):
            raise PermissionError("tool outside run allowlist")
        result = self.guarded(
            r["thread"],
            tool,
            args,
            call_id=f"{r['id']}:{tool_call_id}",
            origin="agent",
        )
        self.deliver()
        return result

    failure, transient, final_text, expired = None, None, None, False
    # A rerun keeps only its own attempt's failure class.
    r.pop("error_class", None)
    try:
        final_text = runner.run(request, execute)
    except Exception as error:
        r["state"], failure = "failed", failure_reason(error)
        # The class alone: an outline for operators may carry it, never the message.
        r["error_class"] = type(error).__name__
        transient = error if isinstance(error, RunFailed) else None
        expired = isinstance(error, RunDeadline)
        stats.run_failed(error)
        raise
    else:
        r["state"], failure = "done", None
        stats.count("runs", "finished")
    finally:
        self.finish_run(r, failure, transient, final_text, expired)
    return True


def slots_full(self: "Engine", runs: Mapping[str, RunRow]) -> set[str]:
    """The people whose counted runs fill their share of the host's slots: more of theirs
    wait queued, so one person can't hold every slot."""
    if not any(r["state"] == "queued" and r.get("charged") for r in runs.values()):
        return set()
    return self.store.host.full_slots(RUN_SLOTS_PER_PERSON)


def claim_run(self: "Engine") -> tuple[RunRow, RunRequest] | None:
    with self.lock:
        runs = self.rows("runs")
        # A driven run holds its thread as an active one does.
        active = {
            r["thread"] for r in runs.values() if r["state"] in {"active", "driven"}
        }
        full = slots_full(self, runs)
        # The member served longest ago goes next, so one member's burst can't hold up
        # the others; within a member, oldest first. Rows come back sorted by their text
        # id, where run 100 precedes run 99.
        r = min(
            (
                r
                for r in runs.values()
                if r["state"] == "queued"
                and r["thread"] not in active
                and r.get("not_before", 0) <= self.clock()
                and r.get("charged") not in full
            ),
            key=lambda r: (self.served.get(r["sender"], 0), seq_order(r["id"])),
            default=None,
        )
        if r is None:
            return None
        # Built first: a run whose context can't be built must not be left active.
        request: RunRequest = {**r, "context": self.agent_context(r)}
        self.served[r["sender"]] = next(self.turns)
        r["state"] = "active"
        self.put("runs", r["id"], r, r["thread"])
        request["state"] = "active"

    return r, request


def queued(self: "Engine") -> bool:
    """Whether a run still waits here: behind its thread's active run, or for a retry's backoff."""
    return any(r.get("state") == "queued" for r in self.rows("runs").values())


def finish_run(
    self: "Engine",
    r: RunRow,
    failure: str | None,
    transient: RunFailed | None,
    final_text: str | None,
    expired: bool,
) -> None:
    # One transaction: a reader must never see the run done without its event.
    with self.delivery_lock, self.store.transaction():
        # The runner may have recorded runtime_ref meanwhile; keep it.
        # A row out of SQLite: the claimed run's own.
        row = cast(RunRow, self.store.row("runs", self.souk, r["id"]))
        row["state"] = r["state"]
        # A transient failure that left nothing behind is rerun before the program hears of it.
        untouched = (
            r["state"] == "failed"
            and transient is not None
            and not self.touched(r["id"])
        )
        attempts = int(row.get("retried") or 0)
        backoff = transient is not None and transient.backoff
        if untouched and (attempts < 3 if backoff else not attempts):
            row["state"], row["retried"], failure = "queued", attempts + 1, None
            if backoff:
                row["not_before"] = self.clock() + 30 * 4**attempts
        elif failure:
            failure += (
                f". It failed again after {attempts} rerun{'s' * (attempts > 1)};"
                if attempts
                else "."
            ) + " The host won't run it again; the program decides what follows."
        # A help run that ends without posting is handled as interrupted.
        if (
            r["state"] == "done"
            and self.helped(r["thread"])
            and not self.answered(r["id"])
        ):
            if final_text:
                self.guarded(
                    r["thread"],
                    "post",
                    dict(thread=r["thread"], text=final_text),
                    call_id=f"{r['id']}:final-text",
                    origin="agent",
                )
            if not self.answered(r["id"]):
                failure = "ended without answering"
                row["state"] = "failed"
        row["failure"] = failure
        row.pop("error_class", None)
        if "error_class" in r:
            row["error_class"] = r["error_class"]
        self.put("runs", r["id"], row, r["thread"])
        if expired:
            # A run past its deadline is the owner's to see, not only the program's.
            self.program_error(
                "run",
                self.program(r["thread"])[0],
                # A run past its deadline failed, and is never rerun, so it has a reason.
                cast(str, failure),
                r["thread"],
                run_id=r["id"],
            )
        if failure:
            # The program decides what a failed run means for its thread.
            self.receive(
                RunInterrupted(
                    r["id"],
                    row.get("runtime_ref"),
                    failure,
                    souk=self.souk,
                    thread=r["thread"],
                    at=self.clock(),
                ),
                deliver=False,
            )
        elif row["state"] == "done" and not self.helped(r["thread"]):
            self.receive(
                RunFinished(
                    r["id"],
                    r["prompt"],
                    text=final_text or None,
                    souk=self.souk,
                    thread=r["thread"],
                    at=self.clock(),
                ),
                deliver=False,
            )
    self.deliver()


def check_active(self: "Engine", run_id: str) -> None:
    # A run ended by its deadline may still have a tool call in flight.
    run = self.store.row("runs", self.souk, run_id)
    if run is not None and run["state"] not in {"active", "driven"}:
        raise PermissionError("this run has ended")


def notify_drivers(self: "Engine", run_id: str, role: str, at: float) -> None:
    """Members holding a run's driver role hear that it waits for them."""
    drivers = sorted(p for p, m in self.rows("members").items() if role in m["roles"])
    if drivers:
        self.log(
            "Output",
            dict(
                text=f"Run {run_id} waits for a member holding the {role} role to drive "
                "it: souk_drive_list, then souk_drive; from a terminal, souk.py drive "
                f"list, then souk.py drive show {self.souk} {run_id}.",
                recipients=drivers,
                driven_run=run_id,
            ),
            None,
            at,
        )


def expire_driven(self: "Engine", at: float) -> None:
    """A driven run past its until ends; the program decides what follows."""
    for id, row in self.rows("runs").items():
        if (
            row["state"] == "driven"
            and (until := row.get("until")) is not None
            and until <= at
        ):
            ended: RunRow = {**row, "state": "interrupted"}
            self.put("runs", id, ended, row["thread"], at)
            self.receive(
                RunInterrupted(
                    id,
                    reason=DRIVER_TIMEOUT,
                    souk=self.souk,
                    thread=row["thread"],
                    at=at,
                ),
                deliver=False,
            )


def driven_run(self: "Engine", run_id: str, person: str) -> RunRow:
    """The run waiting for this member to drive it."""
    run = self.store.row("runs", self.souk, run_id)
    if run is None or (driver := run.get("driver")) is None:
        raise PermissionError("no driven run with this ID in this Souk")
    if driver not in self.rows("members")[person]["roles"]:
        raise PermissionError(
            f"members holding the {driver} role drive this run; you don't"
        )
    if run["state"] != "driven":
        raise PermissionError(
            f"this run is no longer waiting for a driver: {run['state']}"
        )
    return run


def drive_call(
    self: "Engine", run_id: str, person: str, tool: str, args: JSON
) -> CallResult:
    """One of a driven run's tool calls, through the same allowlist and guard as the Amin's."""
    with self.delivery_lock:
        run = self.driven_run(run_id, person)
        if tool not in run["tools"]:
            raise PermissionError("tool outside run allowlist")
        if tool.startswith("runtime."):
            raise PermissionError(
                f"{tool} is refused in a driven run: it would run in the enclave's sandbox. "
                "Work on your own machine and bring what you find through the run's other tools"
            )
        # The call's place in the run is taken first, so two calls at once get two IDs.
        driven: Driven = run.get("driven") or {}
        calls = driven.get("calls", [])
        call_id = f"{run_id}:drive{len(calls) + 1}"
        driven = driven | {
            "calls": [*calls, DrivenCall(call=call_id, tool=tool, args=args)]
        }
        taking: RunRow = {**run, "driven": driven}
        self.put("runs", run_id, taking, run["thread"])
    # Outside the lock, as an Amin's call: an external effect must not hold up the Souk.
    result = self.guarded(run["thread"], tool, args, call_id=call_id, origin="agent")
    with self.delivery_lock:
        # A row out of SQLite: this call took its place in the run above.
        run = cast(RunRow, self.store.row("runs", self.souk, run_id))
        taken = cast(DrivingRow, run)["driven"]
        driven = {
            **taken,
            "calls": [
                {
                    **c,
                    "state": result.get("state"),
                    "reason": result.get("reason"),
                    "result": result.get("result"),
                }
                if c["call"] == call_id
                else c
                for c in taken["calls"]
            ],
        }
        took: RunRow = {**run, "driven": driven}
        self.put("runs", run_id, took, run["thread"])
    self.deliver()
    return result


def finish_driven(
    self: "Engine",
    run_id: str,
    person: str,
    transcript: object,
    receipt: object,
    bundle: object = None,
) -> RunRow:
    """A driven run ends as a finished run; the program gets its transcript, its calls and what
    the host found in its receipt. The receipt as given stays with the run."""
    with self.delivery_lock, self.store.transaction():
        run: RunRow = self.driven_run(run_id, person)
        driven: Driven = {
            **(run.get("driven") or Driven()),
            "driver": person,
            "transcript": transcript,
            "receipt": receipt,
            "receipt_bundle": bundle,
        }
        run = {**run, "state": "done", "driven": driven}
        self.put("runs", run_id, run, run["thread"])
        self.receive(
            RunFinished(
                run_id,
                run["prompt"],
                driven={
                    k: v
                    for k, v in driven.items()
                    if k not in ("context", "receipt_bundle")
                }
                | {
                    "calls": [
                        {k: c.get(k) for k in ("tool", "args", "state", "reason")}
                        for c in driven.get("calls", ())
                    ]
                },
                souk=self.souk,
                thread=run["thread"],
                at=self.clock(),
            ),
            deliver=False,
        )
    self.deliver()
    return run


def touched(self: "Engine", run: str) -> bool:
    """Whether a run left a journal row, pending call or question. A denial changed
    nothing, so a run that only met denials may run again."""
    for r in self.scoped.execute(
        "SELECT body FROM tool_journal WHERE souk=? AND id>=? AND id<?",
        (run + ":", run + ";"),
    ):
        row = self.store.unseal_row(self.souk, "tool_journal", r["body"])
        if row.get("state") != "denied":
            return True
    return any(
        self.scoped.execute(
            f"SELECT 1 FROM {table} WHERE souk=? AND id>=? AND id<? LIMIT 1",
            (run + ":", run + ";"),
        ).fetchone()
        for table in ("pending_calls", "questions")
    )


def set_run_ref(self: "Engine", run_id: str, ref: RuntimeRef) -> None:
    """Record which runtime run serves this Souk run, before it executes."""
    with self.lock:
        # A row out of SQLite: the runner records the run it is executing.
        row = cast(RunRow, self.store.row("runs", self.souk, run_id))
        row["runtime_ref"] = ref
        self.put("runs", run_id, row, row["thread"])


def set_run_routing(self: "Engine", run_id: str, evidence: JSON) -> None:
    if "attempts" in evidence:
        fields = {
            "provider",
            "model",
            "at",
            "policy",
            "waived_checks",
            "teep_report_id",
            "core_status",
            "outcome",
            "reason",
        }
        evidence = {
            **evidence,
            "attempts": [
                {k: v for k, v in attempt.items() if k in fields}
                for attempt in cast(list[JSON], evidence["attempts"])
            ],
        }
    with self.lock:
        row = self.store.row("runs", self.souk, run_id)
        if row is None:
            raise ValueError("no run for routing evidence")
        row.setdefault("routing", {})[str(evidence.get("token", "unavailable"))] = (
            evidence
        )
        self.put("runs", run_id, row, row["thread"])


def set_run_model_calls(self: "Engine", run_id: str, calls: list[JSON]) -> None:
    """Add an attempt's model call timings (runtime_natives.ModelTimes) to its run."""
    with self.lock:
        row = self.store.row("runs", self.souk, run_id)
        if row is None or not calls:
            return
        row["model_calls"] = row.get("model_calls", []) + calls
        self.put("runs", run_id, row, row["thread"])


def past_runs(engine: "Engine", args: RunsArgs) -> JSON:
    """The runs tool: this Souk's runs newest first, or one run as its Amin saw it.
    Only this engine's own rows are read, so another Souk's run is simply not found.
    A refusal is a result, since a failed external call would read as an unknown effect."""
    help_threads = {id for id, t in engine.rows("threads").items() if t.get("help")}
    runs = {
        id: r
        for id, r in engine.rows("runs").items()
        if r["thread"] not in help_threads and args.get("thread") in (None, r["thread"])
    }
    if (run := args.get("run")) is not None:
        return read_run(engine, runs.get(run), args.get("after") or 0)
    limit, before = args.get("limit") or 20, args.get("before")
    if not 1 <= limit <= RUNS_PER_LIST:
        return dict(error=f"limit is 1 to {RUNS_PER_LIST}")
    if before is not None and before not in runs:
        return dict(error=NO_RUN)
    order = sorted(
        (id for id in runs if before is None or seq_order(id) < seq_order(before)),
        key=seq_order,
        reverse=True,
    )
    page = order[:limit]
    times, reasons = run_times(engine), interruptions(engine)
    calls = call_counts(engine)
    listed: list[JSON] = []
    for id in page:
        started, ended = times.get(id, (None, None))
        listed.append(
            dict(
                run=id,
                thread=runs[id]["thread"],
                prompt=runs[id]["prompt"],
                state=runs[id]["state"],
                reason=reasons.get(id),
                started_at=started,
                seconds=None if started is None or ended is None else ended - started,
                calls=calls.get(id, {}),
                # A run on the environment's default model names none.
                **({"model": model} if (model := runs[id].get("model")) else {}),
            )
        )
    return dict(runs=listed, more=len(order) > limit)


def run_times(engine: "Engine") -> dict[str, tuple[float | None, float | None]]:
    """When each run last became active and when it then ended, from its logged states."""
    times: dict[str, tuple[float | None, float | None]] = {}
    for id, state, at in engine.scoped.execute(
        "SELECT json_extract(payload,'$.id'), json_extract(payload,'$.body.state'), at"
        " FROM events WHERE souk=? AND kind='State'"
        " AND json_extract(payload,'$.table')='runs' ORDER BY seq",
    ):
        started, ended = times.get(id, (None, None))
        if state == "queued":
            times[id] = (None, None)
        elif state in {"active", "driven"} and (started is None or ended is not None):
            times[id] = (at, None)
        elif state in {"done", "failed", "interrupted"}:
            times[id] = (started, at)
    return times


def interruptions(engine: "Engine") -> dict[str, str | None]:
    """Why each interrupted run stopped: the failure's kind only, since its message can carry
    runtime internals."""
    return {
        run: (reason or "").split(":")[0] or None
        for run, reason in engine.scoped.execute(
            "SELECT json_extract(payload,'$.run_id'), json_extract(payload,'$.reason')"
            " FROM events WHERE souk=? AND kind='RunInterrupted' ORDER BY seq",
        )
    }


def call_counts(engine: "Engine") -> dict[str, dict[str, dict[str, int]]]:
    """Each run's Amin calls by tool and outcome. A guarded call with no journal or pending
    row was denied in a log that kept no denied rows; calls outside the run's tools leave no
    host record."""
    journal, pending = engine.rows("tool_journal"), engine.rows("pending_calls")
    # Straight out of SQLite: each Amin call's ID and tool as its guard was asked.
    tools = dict(
        cast(
            list[tuple[str, str]],
            engine.scoped.execute(
                "SELECT json_extract(payload,'$.argument.call_id'),"
                " json_extract(payload,'$.argument.tool') FROM events"
                " WHERE souk=? AND kind='Evaluation'"
                " AND json_extract(payload,'$.function')='before_tool'"
                " AND json_extract(payload,'$.argument.origin')='agent'"
            ).fetchall(),
        )
    ) | {call: row["tool"] for call, row in journal.items()}
    counts: dict[str, dict[str, dict[str, int]]] = {}
    for call, tool in tools.items():
        # Agent calls are "<run>:<model call id>"; program calls have two parts.
        parts = call.split(":")
        if len(parts) < 3:
            continue
        state = (journal.get(call) or pending.get(call) or {}).get("state", "denied")
        by_state = counts.setdefault(":".join(parts[:2]), {}).setdefault(tool, {})
        by_state[state] = by_state.get(state, 0) + 1
    return counts


_TRACE_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----"
        ),
    ),
    (
        "TOKEN",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
            r"|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
    ),
    (
        "TOKEN",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
)
_BEARER_PATTERN = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{20,}")


def _redact_slot(slots: dict[str, dict[str, str]], kind: str, raw: str) -> str:
    bucket = slots.setdefault(kind, {})
    if raw not in bucket:
        bucket[raw] = f"[{kind}_{len(bucket) + 1}]"
    return bucket[raw]


def _redact_trace_text(text: str, slots: dict[str, dict[str, str]]) -> str:
    out = _BEARER_PATTERN.sub(
        lambda m: m.group(1) + _redact_slot(slots, "TOKEN", m.group(0)), text
    )
    for kind, pattern in _TRACE_REDACT_PATTERNS:
        out = pattern.sub(lambda m, k=kind: _redact_slot(slots, k, m.group(0)), out)
    return out


def _redact_trace_value(value: object, slots: dict[str, dict[str, str]]) -> object:
    if isinstance(value, str):
        return _redact_trace_text(value, slots)
    if isinstance(value, list):
        return [_redact_trace_value(item, slots) for item in cast(list[object], value)]
    if isinstance(value, dict):
        return {
            _redact_trace_text(str(k), slots): _redact_trace_value(v, slots)
            for k, v in cast(dict[object, object], value).items()
        }
    return value


def _journal_steps(engine: "Engine", run_id: str) -> list[JSON]:
    prefix = f"{run_id}:"
    rows = [
        (call_id, row)
        for call_id, row in engine.rows("tool_journal").items()
        if call_id.startswith(prefix)
    ]
    rows.sort(key=lambda item: (float(item[1].get("at") or 0), item[0]))
    steps: list[JSON] = []
    for call_id, row in rows:
        steps.append(
            dict(
                call=call_id,
                tool=row.get("tool"),
                args=row.get("args"),
                state=row.get("state"),
                result=row.get("result"),
            )
        )
    return steps


def export_traces(engine: "Engine", args: JSON) -> JSON:
    """Export this Souk's past runs or one run's steps, with optional consistent redaction."""
    run_args = cast(
        RunsArgs,
        {
            k: args[k]
            for k in ("run", "thread", "before", "limit", "after")
            if k in args and args[k] is not None
        },
    )
    out = past_runs(engine, run_args)
    run_id = run_args.get("run")
    if isinstance(run_id, str) and "error" not in out:
        row = engine.rows("runs").get(run_id)
        if row is not None:
            if harness := row.get("harness"):
                out["harness"] = harness
            if not row.get("driven") and not row.get("runtime_ref"):
                after = run_args.get("after") or 0
                journal = _journal_steps(engine, run_id)
                if journal and after == 0:
                    steps = list(cast(list[JSON], out.get("steps") or []))
                    steps.extend(cast(JSON, clipped(step)) for step in journal)
                    out["steps"] = steps
    redact = args.get("redact", True) is not False
    if redact:
        slots: dict[str, dict[str, str]] = {}
        out = cast(JSON, _redact_trace_value(out, slots))
    out["redacted"] = redact
    return out


def read_run(engine: "Engine", run: RunRow | None, after: int) -> JSON:
    if run is None:
        return dict(error=NO_RUN)
    revision = engine.program(run["thread"])[0]
    steps: list[JSON] = [
        dict(prompt=run["prompt"], text=engine.bundle(revision).get(run["prompt"]))
    ]
    ref = run.get("runtime_ref")
    if driven := run.get("driven"):
        steps += driven_steps(driven)
    if ref:
        if engine.run_trace is None:
            raise RuntimeError("this host keeps no runtime record of its runs")
        steps += amin_steps(engine.run_trace(ref["run_id"]))
    if not 0 <= after <= len(steps):
        return dict(error=f"after is 0 to {len(steps)}")
    page: list[object] = []
    size = 0
    for step in steps[after:]:
        step = clipped(step)
        size += len(json.dumps(step))
        if page and size > PAGE_CHARACTERS:
            break
        page.append(step)
    end = after + len(page)
    return dict(
        run=run["id"],
        thread=run["thread"],
        state=run["state"],
        **({"model": model} if (model := run.get("model")) else {}),
        steps=page,
        next=end if end < len(steps) else None,
    )


def driven_steps(driven: Driven) -> list[JSON]:
    """A driven run as its driver saw and worked it: context, each guarded call, transcript."""
    steps: list[JSON] = [dict(context=driven["context"])] if "context" in driven else []
    for c in driven.get("calls", ()):
        steps.append(
            dict(turn="", calls=[dict(id=c["call"], tool=c["tool"], args=c["args"])])
        )
        steps.append(
            dict(
                call=c["call"],
                tool=c["tool"],
                result=json.dumps({k: c.get(k) for k in ("state", "reason", "result")}),
            )
        )
    if "transcript" in driven:
        steps.append(dict(transcript=driven["transcript"]))
    return steps


def amin_steps(trajectory: object) -> list[JSON]:
    """The messages the Amin was given and wrote, in order. The runtime's system message and
    tool catalogue, and its request, response and timing records, are left out."""
    if not isinstance(trajectory, Sequence):
        return []
    items: dict[int, Mapping[str, object]] = {}
    for raw_event in cast(Sequence[object], trajectory):
        if not isinstance(raw_event, Mapping):
            continue
        event = cast(Mapping[str, object], raw_event)
        raw_payload = event.get("payload")
        if isinstance(raw_payload, str):
            loaded = json.loads(raw_payload)
            if not isinstance(loaded, Mapping):
                continue
            payload = cast(Mapping[str, object], loaded)
        elif isinstance(raw_payload, Mapping):
            payload = cast(Mapping[str, object], raw_payload)
        else:
            continue
        seq = payload.get("item_seq")
        content = payload.get("content")
        if (
            event.get("event_type") == "trace.item"
            and payload.get("item_kind") == "message"
            and isinstance(seq, int)
        ):
            items[seq] = (
                cast(Mapping[str, object], content)
                if isinstance(content, Mapping)
                else {}
            )
    steps: list[JSON] = []
    for _, message in sorted(items.items()):
        role = message.get("role")
        if role == "user":
            steps.append(dict(context=text_of(message.get("content"))))
        elif role == "assistant":
            step: JSON = dict(turn=text_of(message.get("content")))
            if reasoning := message.get("reasoning_content") or message.get(
                "reasoning"
            ):
                step["reasoning"] = text_of(reasoning)
            raw_calls = message.get("tool_calls")
            if isinstance(raw_calls, list):
                parsed = [
                    call_of(cast(Mapping[str, object], c))
                    for c in cast(list[object], raw_calls)
                    if isinstance(c, Mapping)
                ]
                if parsed:
                    step["calls"] = parsed
            steps.append(step)
        elif role == "tool":
            steps.append(
                dict(
                    call=message.get("tool_call_id"),
                    tool=message.get("name"),
                    result=text_of(message.get("content")),
                )
            )
    return steps


def text_of(content: object) -> str:
    """Text blocks as text; images and files only by their kind, never their bytes."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in cast(list[object], content):
            if isinstance(block, dict):
                entry = cast(Mapping[str, object], block)
                if entry.get("type") == "text":
                    parts.append(str(entry.get("text", "")))
                else:
                    parts.append(f"[{entry.get('type', 'block')}]")
            elif isinstance(block, str):
                parts.append(block)
            else:
                parts.append("[block]")
        return "\n".join(parts)
    return json.dumps(content)


def call_of(call: Mapping[str, object]) -> JSON:
    """A tool call in either provider form: parsed, or OpenAI's function with JSON text."""
    raw_fn = call.get("function")
    function: Mapping[str, object] = (
        cast(Mapping[str, object], raw_fn) if isinstance(raw_fn, Mapping) else {}
    )
    args: object = call.get("args", function.get("arguments"))
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    return dict(
        id=call.get("id"), tool=call.get("name") or function.get("name"), args=args
    )


def clipped(value: object) -> object:
    if isinstance(value, str) and len(value) > TEXT_CHARACTERS:
        rest = len(value) - TEXT_CHARACTERS
        return value[:TEXT_CHARACTERS] + f" [... {rest} more characters]"
    if isinstance(value, dict):
        return {
            key: clipped(item)
            for key, item in cast(Mapping[object, object], value).items()
        }
    if isinstance(value, list):
        return [clipped(item) for item in cast(list[object], value)]
    return value
