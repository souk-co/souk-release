"""Per-minute counters for the operator stats route and health's flags (ADR 0020): counts, timings
and fixed names only, never member, person or Souk ids, or URLs. The one text is teep's reason for
each model deployment's last warm-up refusal, which the stats route alone serves. In memory, so they
restart empty with the host."""

import json
import re
import threading
import time
from collections import Counter
from collections.abc import Mapping
from typing import Any, TypedDict
from urllib.request import urlopen

SCHEMA_VERSION = 1
HOURS = 48
# The host reads the router once a minute; older than this, its counts are not current.
FRESH_SECONDS = 180
# The router's model-call keys: deployment names come from its routes, kinds from a status.
ROUTER_KEY = re.compile(r"[a-z0-9_.-]{1,64}")
# The model router's REASON_CHARS.
REASON_CHARS = 500
# Souks by how many events each logged in the hour.
SOUK_BUCKETS = ((1, "1"), (10, "2-9"), (100, "10-99"), (float("inf"), "100+"))
RUN_FAILURES = {"RunFailed": "rerunnable", "RunDeadline": "deadline"}
RUN_FAILURES["ModelRefused"] = "model_refused"
OBJECT_STORE_LOGS = {"object_store_request_failed", "object_store_transport_failed"}
# A read of a key that doesn't exist yet: an answer, not a storage fault.
MISSING = {"NoSuchKey", "NotFound", "404"}


class _RouterState(TypedDict):
    seen: Counter[tuple[str, ...]]
    last_ok: dict[str, Any] | None
    refusals: dict[str, Any]
    at: float | None


lock = threading.Lock()
minutes: dict[int, Counter[tuple[str, ...]]] = {}
# Hour -> Souk -> events; read only as SOUK_BUCKETS counts.
souk_events: dict[int, Counter[str]] = {}
# The router's cumulative counters as last read, its deployments' last success, and when.
router: _RouterState = {"seen": Counter(), "last_ok": None, "refusals": {}, "at": None}


def count(*key: str, n: int = 1) -> None:
    minute = int(time.time() // 60)
    with lock:
        if minute not in minutes:
            for old in [m for m in minutes if m <= minute - HOURS * 60]:
                del minutes[old]
        minutes.setdefault(minute, Counter())[key] += n


def event(souk: str) -> None:
    hour = int(time.time() // 3600)
    with lock:
        if hour not in souk_events:
            for old in [h for h in souk_events if h <= hour - HOURS]:
                del souk_events[old]
        souk_events.setdefault(hour, Counter())[souk] += 1
    count("events")


def run_failed(error: BaseException) -> None:
    count("runs", "failed", RUN_FAILURES.get(type(error).__name__, "other"))


def runtime_log(message: Any) -> None:
    """A loguru sink: the runtime's payload-free object-store failures, by operation."""
    record = message.record
    if record["message"] in OBJECT_STORE_LOGS:
        extra = record["extra"]
        operation = extra.get("storage_operation")
        kind = (
            "object_store_missing"
            if extra.get("storage_error_code") in MISSING
            else "object_store"
        )
        count(kind, operation if operation in OPERATIONS else "unclassified")


# The runtime's own allowlist of S3 operations it names in those logs.
OPERATIONS = {
    "PutObject", "GetObject", "HeadObject", "DeleteObject", "DeleteObjects",
    "CreateMultipartUpload", "UploadPart", "ListParts", "ListMultipartUploads",
    "CompleteMultipartUpload", "AbortMultipartUpload", "ListObjectsV2", "GetBucketVersioning",
}  # fmt: skip


def poll_router(url: str) -> None:
    """Adds what the model router counted since the last read. The first read is a baseline, so a
    restarted host doesn't count the router's lifetime; a restarted router counts from 0."""
    with urlopen(url + "/v1/stats", timeout=5) as response:
        body = json.loads(response.read())
    last_ok = body["last_ok"]
    for key, n in body["counters"]:
        if not all(isinstance(k, str) and ROUTER_KEY.fullmatch(k) for k in key):
            raise ValueError(f"model router stats key {key!r}")
        seen = router["seen"][tuple(key)]
        if n != seen and router["at"] is not None:
            count("model", *key, n=n - seen if n > seen else n)
        router["seen"][tuple(key)] = n
    refusals = body["refusals"]
    if not all(ROUTER_KEY.fullmatch(d) for d in last_ok | refusals):
        raise ValueError("model router deployment name")
    for r in refusals.values():
        if (
            set(r) != {"at", "reason"}
            or type(r["at"]) is not float
            or not isinstance(r["reason"], str)
            or len(r["reason"]) > REASON_CHARS
        ):
            raise ValueError(f"model router refusal {r!r}")
    router["last_ok"], router["refusals"], router["at"] = last_ok, refusals, time.time()


def window(start: int, end: int) -> Counter[tuple[str, ...]]:
    total: Counter[tuple[str, ...]] = Counter()
    with lock:
        for minute, counts in minutes.items():
            if start <= minute < end:
                total.update(counts)
    return total


def percentile(latencies: Mapping[str, int], q: float) -> float | None:
    """The upper bound, in seconds, of the histogram bucket holding the q quantile."""
    total, seen = sum(latencies.values()), 0
    for bound in sorted(latencies, key=float):
        seen += latencies[bound]
        if seen >= q * total:
            return float(bound)
    return None


def hour(counts: Counter[tuple[str, ...]], souks: Mapping[str, int]) -> dict[str, Any]:
    model: dict[str, dict[str, Any]] = {}
    failovers: dict[str, dict[str, int]] = {}
    for key, n in counts.items():
        if key[0] != "model":
            continue
        kind, deployment, *rest = key[1:]
        if kind == "failover":
            to = failovers.setdefault(deployment, {})
            to[rest[0]] = to.get(rest[0], 0) + n
            continue
        entry = model.setdefault(
            deployment,
            dict(calls=0, completed=0, failed={}, refusals=0, demotions=0, latency={}),
        )
        if kind == "completed":
            entry["calls"] += n
            entry["completed"] += n
        elif kind == "failed":
            entry["calls"] += n
            entry["failed"][rest[0]] = entry["failed"].get(rest[0], 0) + n
        elif kind == "refused":
            entry["refusals"] += n
        elif kind == "demoted":
            entry["demotions"] += n
        elif kind == "latency":
            entry["latency"][rest[0]] = entry["latency"].get(rest[0], 0) + n
    for entry in model.values():
        latency = entry.pop("latency")
        entry["p50_seconds"] = percentile(latency, 0.5) if latency else None
        entry["p95_seconds"] = percentile(latency, 0.95) if latency else None
    buckets = dict.fromkeys((name for _, name in SOUK_BUCKETS), 0)
    for n in souks.values():
        buckets[next(name for top, name in SOUK_BUCKETS if n < top)] += 1

    def by(prefix: tuple[str, ...], size: int) -> dict[str, int]:
        out: dict[str, int] = {}
        for key, n in counts.items():
            if key[: len(prefix)] == prefix and len(key) == len(prefix) + size:
                out[key[-1]] = out.get(key[-1], 0) + n
        return out

    sandbox: dict[str, dict[str, int]] = {}
    for key, n in counts.items():
        if key[0] == "sandbox":
            sandbox.setdefault(key[1], {"ok": 0, "failed": 0})[key[2]] += n
    return dict(
        model=model,
        model_failovers=failovers,
        fetch=dict(ok=counts["fetch", "ok"], failed=counts["fetch", "failed"]),
        sandbox_opens=sandbox,
        object_store_errors=by(("object_store",), 1),
        object_store_missing=by(("object_store_missing",), 1),
        runs=dict(
            started=counts["runs", "started"],
            finished=counts["runs", "finished"],
            failed=by(("runs", "failed"), 1),
        ),
        events=counts["events",],
        souks_by_events=buckets,
    )


def report() -> dict[str, object]:
    """The last HOURS hours, oldest first; the current hour is partial."""
    now = int(time.time() // 3600)
    hours: list[dict[str, Any]] = []
    for h in range(now - HOURS + 1, now + 1):
        with lock:
            souks: Counter[str] = Counter(souk_events.get(h) or {})
        hours.append(dict(hour=h * 3600) | hour(window(h * 60, h * 60 + 60), souks))
    return dict(
        schema_version=SCHEMA_VERSION,
        started_at=STARTED_AT,
        model_stats_at=router["at"],
        model_refusals=router["refusals"],
        hours=hours,
    )


def health(routed: bool) -> dict[str, object]:
    """Health's flags over the last 60 minutes; the model's are null without a router read in the
    last few minutes."""
    now = int(time.time() // 60)
    router_at = router["at"]
    read = routed and router_at is not None and time.time() - router_at < FRESH_SECONDS
    last = window(now - 59, now + 1)

    def total(*prefix: str) -> int:
        return sum(n for k, n in last.items() if k[: len(prefix)] == prefix)

    return dict(
        model_failovers_1h=total("model", "failover") if read else None,
        model_errors_1h=total("model", "failed") if read else None,
        model_last_ok=router["last_ok"] if routed else None,
        model_stats_at=router["at"] if routed else None,
        object_store_errors_1h=total("object_store"),
        object_store_missing_1h=total("object_store_missing"),
        fetch_failures_1h=total("fetch", "failed"),
    )


STARTED_AT = time.time()
