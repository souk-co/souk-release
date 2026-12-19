"""UTC minute slots for five-field cron schedules."""

from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast

from sandbox import EvaluationUnavailable
from shapes import JSON, Cron, SlotRow
from souk_sdk import Tick

if TYPE_CHECKING:
    from engine import Engine

PROGRAM_ERROR_LIMIT = 500


def matches(expr: str, slot: float) -> bool:
    fields = expr.upper().split()
    if len(fields) != 5:
        raise ValueError("cron requires five fields")
    dt = datetime.fromtimestamp(slot, UTC)
    values = (dt.minute, dt.hour, dt.day, dt.month, (dt.weekday() + 1) % 7)
    names = dict(zip(("SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"), range(7)))
    bounds = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
    hits: list[bool] = []
    for field, value, (low, high) in zip(fields, values, bounds):
        allowed: set[int] = set()
        for item in field.split(","):
            base, _, step = item.partition("/")
            stride = int(step) if step else 1
            if stride <= 0:
                raise ValueError("invalid cron step")
            for name, number in names.items():
                base = base.replace(name, str(number))
            if base == "*":
                start, end = low, high
            elif "-" in base:
                start, end = map(int, base.split("-"))
            else:
                start = end = int(base)
            if not low <= start <= end <= high:
                raise ValueError("invalid cron range")
            allowed.update(range(start, end + 1, stride))
        hits.append(value in allowed or (high == 7 and value == 0 and 7 in allowed))
    day = hits[2] and hits[4] if "*" in (fields[2], fields[4]) else hits[2] or hits[4]
    return hits[0] and hits[1] and hits[3] and day


# Each due schedule evaluates its program, so one Souk must not monopolize a clock worker.
MAX_SCHEDULES = 10
# Schedules are matched under the store lock every minute; five cron fields fit easily.
EXPR_LIMIT = 256


def schedules_problem(schedules: list[object]) -> str | None:
    """Why a revision's SCHEDULES can't run, or None."""
    if len(schedules) > MAX_SCHEDULES:
        return f"a program may declare at most {MAX_SCHEDULES} SCHEDULES"
    return next(filter(None, map(schedule_problem, schedules)), None)


def schedule_problem(schedule: object) -> str | None:
    """Why a SCHEDULES entry can never run, or None."""
    if (
        not isinstance(schedule, dict)
        or not isinstance(cast(JSON, schedule).get("expr"), str)
        or not isinstance(cast(JSON, schedule).get("name"), str)
    ):
        return "SCHEDULES takes a list of cron(expr, name)"
    schedule = cast(Cron, schedule)
    if len(schedule["expr"]) > EXPR_LIMIT:
        return f"a schedule's expr is at most {EXPR_LIMIT} characters"
    try:
        matches(schedule["expr"], 0)
    except ValueError as error:
        return f"{schedule['expr']}: {error}"
    return None


def schedules_of(engine: "Engine", revision: str) -> list[Cron]:
    """A revision's runnable schedules, evaluated once; a bad one is reported once."""
    if revision not in engine.schedules:
        schedules, error = engine.sandbox.evaluate_result(
            engine.bundle(revision), "schedules", {}, {}
        )
        error = error or schedules_problem(schedules)
        if error and not any(
            e["kind"] == "ProgramError"
            and e["payload"]["function"] == "schedules"
            and e["payload"]["program_sha"] == revision
            and e["payload"]["error"] == error[:PROGRAM_ERROR_LIMIT]
            for e in engine.store.events(engine.souk)
        ):
            engine.program_error("schedules", revision, error)
        engine.schedules[revision] = (
            None
            if error and not schedules
            # schedule_problem passed each as a cron(expr, name).
            else cast(list[Cron], [s for s in schedules if not schedule_problem(s)])
            if len(schedules) <= MAX_SCHEDULES
            else []
        )
    return engine.schedules[revision] or []


def dispatch(engine: "Engine", at: float, since: float | None = None) -> None:
    slot = int(at // 60) * 60
    if engine.unscheduled and since is not None:
        # The clock passed this Souk over while it had no schedules, so every slot up to
        # the host's last tick is checked: one a revision adds starts from there. A
        # finished dispatch sets checked_slot whenever it sets unscheduled.
        checked = cast(int, engine.checked_slot)
        engine.checked_slot = max(checked, int(since // 60) * 60)
    stored = (engine.store.row("souks", engine.souk, "schedule_slot") or {}).get("slot")
    previous = engine.checked_slot or stored or slot - 60
    if slot <= previous:
        return
    revision, engine.unscheduled = engine.program()[0], None
    try:
        schedules = schedules_of(engine, revision)
    except EvaluationUnavailable:
        return  # the clock slot stays unclaimed, so the next advance retries it
    if schedules:
        with engine.store.transaction():
            fired = False
            for schedule in schedules:
                # After a stop, a schedule fires once for the latest slot it missed, not once
                # per missed slot: a long outage would otherwise flood the clock thread.
                due = next(
                    (
                        due
                        for due in range(slot, previous, -60)
                        if matches(schedule["expr"], due)
                    ),
                    None,
                )
                if due is not None:
                    fired = True
                    engine.receive(
                        Tick(schedule["name"], souk=engine.souk, at=due),
                        deliver=False,
                    )
            # Stored only when a restart needs it to catch up, so an idle Souk's log doesn't grow.
            if fired or stored is None:
                engine.put("souks", "schedule_slot", SlotRow(slot=slot), at=at)
    engine.checked_slot = slot
    # Only a revision read to have none; not in the log, so an idle Souk's log stays out of
    # memory. A restart reads it (HostQueries.waking).
    found = None if engine.schedules[revision] is None or schedules else revision
    engine.store.db.execute(
        "UPDATE instances SET unscheduled=? WHERE id=? AND unscheduled IS NOT ?",
        (found, engine.souk, found),
    )
    engine.unscheduled = None if schedules else revision
