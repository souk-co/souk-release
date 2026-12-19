"""The public health route says what is down, and the operator's idle list reads without changing."""

import hashlib
import json
import socket
import time
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

import pytest
from helpers import http_json, managed_host, serve_host

import host as lifecycle

SOUKS = Path(__file__).resolve().parents[2] / "templates"
BUNDLE = {
    "souk.py": "from souk import *\ndef on_event(e, s): return []\n"
    "def before_tool(c, s): return deny('Closed.')",
    "guide.md": "A desk.",
}


class Models:
    provider_call = None


@pytest.fixture
def served(tmp_path):
    with (
        managed_host(tmp_path, SOUKS, environment="dev", models=Models()) as host,
        serve_host(host) as server,
    ):
        yield (
            host,
            lambda path, token=None: http_json(server.server_port, path, token=token),
        )


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_health_names_an_unpaid_model_and_a_dead_test_chain(
    served, monkeypatch, tmp_path
):
    host, get = served
    monkeypatch.delenv("SOUK_TEST_CHAIN_RPC", raising=False)
    (tmp_path / "commit.txt").write_text("ab" * 20 + "\n")
    monkeypatch.setattr(lifecycle, "COMMIT", tmp_path / "commit.txt")
    status, health = get("/api/health")
    assert status == 200 and health["ok"] and health["database"]
    assert health["model_ok"] is None and health["chain"] is None
    assert health["run_slots"] == health["run_slots_free"] == 1
    assert health["commit"] == "ab" * 20 and health["uptime_seconds"] >= 0
    # A failure with no call in the 15 minutes since stays visible but doesn't fail health.
    host.models.provider_call = {"ok": False, "at": 1.0}
    status, health = get("/api/health")
    assert status == 200 and health["ok"]
    assert health["model_ok"] is False and health["model_at"] == 1.0
    # The model account out of credit: the runtime reports the run's provider error.
    at = time.time() - lifecycle.MODEL_FAILURE_SECONDS + 60
    host.models.provider_call = {"ok": False, "at": at}
    # The test chain's container restarting: nothing answers on its port.
    url = f"http://127.0.0.1:{closed_port()}"
    monkeypatch.setenv("SOUK_TEST_CHAIN_RPC", url)
    status, health = get("/api/health")
    assert status == 503 and not health["ok"]
    assert health["model_ok"] is False and health["model_at"] == at
    assert health["chain"] is False
    # Nothing private: booleans, times, counts, the commit, the environment, the autoscaler's error
    # and the public client certificate a browser CVM must list.
    assert set(health) == {
        "ok",
        "commit",
        "environment",
        "started_at",
        "frozen",
        "handover",
        "database_bytes",
        "handover_times",
        "system",
        "uptime_seconds",
        "database",
        "model_ok",
        "model_at",
        "chain",
        "run_slots",
        "run_slots_free",
        "sandbox_pool_error",
        "last_run_at",
        "restored_from",
        "browser_client_cert",
        "browser_fetch_ok",
        "browser_fetch_failed",
        "sandbox_client_cert",
        "model_failovers_1h",
        "model_errors_1h",
        "model_last_ok",
        "model_stats_at",
        "object_store_errors_1h",
        "object_store_missing_1h",
        "fetch_failures_1h",
    }


def test_health_counts_only_slots_with_sandbox_room_and_names_a_failing_autoscaler(
    served,
):
    host, get = served
    scaler = SimpleNamespace(error=None, cvms={})
    host.pool = SimpleNamespace(
        capacity=lambda: 0, autoscaler=scaler, counts=dict, demand=0
    )
    status, health = get("/api/health")
    assert status == 200 and health["run_slots"] == health["run_slots_free"] == 0
    assert health["sandbox_pool_error"] is None
    scaler.error = "OSError(\"proxy GET /cvms: HTTP 502 b'PHALA_API_KEY is not set'\")"
    status, health = get("/api/health")
    assert status == 503 and not health["ok"]
    assert health["sandbox_pool_error"] == scaler.error


def test_operator_lists_idle_souks_without_touching_them(served):
    host, get = served
    token = "operator-token"
    host.operator_token_sha256 = hashlib.sha256(token.encode()).hexdigest()
    old, fresh = (host.create("owner", {"bundle": BUNDLE})["souk_id"] for _ in "ab")
    assert get("/api/operator/idle")[0] == 401
    assert get("/api/operator/idle?days=1", token) == (200, [])
    host.advance_clock(3 * 86400)
    host.engines[fresh].log("Output", {"text": "still here", "recipients": []})
    before = host.store.db.iterdump()
    status, idle = get("/api/operator/idle?days=2", token)
    assert status == 200 and [r["souk_id"] for r in idle] == [old]
    assert idle[0]["events"] > 0 and idle[0]["bytes"] > 0 and idle[0]["loaded"]
    assert host.store.db.iterdump() == before
    assert get("/api/operator/idle?days=x", token)[0] == 400


def test_stats_carry_only_fixed_names_and_numbers_under_their_own_token(
    served, monkeypatch
):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import stats

    host, get = served
    monkeypatch.setattr(stats, "minutes", {})
    monkeypatch.setattr(stats, "souk_events", {})
    monkeypatch.setattr(
        stats,
        "router",
        {"seen": stats.Counter(), "last_ok": None, "refusals": {}, "at": None},
    )
    reading, operating = "stats-token", "operator-token"
    host.stats_token_sha256 = (
        "0" * 64 + "," + hashlib.sha256(reading.encode()).hexdigest()
    )
    secret = "souk-secret-text https://member.example/private"
    souk = host.create("owner@example.com", {"bundle": BUNDLE})["souk_id"]
    host.engines[souk].log("Output", {"text": secret, "recipients": []})
    # The router's lifetime before this host started: the first read is only a baseline.
    counters = [[["completed", "nearcloud"], 100]]
    refusal = {"at": 7.0, "reason": "HTTP 502 gateway_compose_binding: template 5c4f"}

    class Router(BaseHTTPRequestHandler):
        def do_GET(self):
            body = {
                "counters": counters,
                "last_ok": {"nearcloud": 5.0, "phalacloud": None},
                "refusals": {"phalacloud": refusal},
            }
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    router = ThreadingHTTPServer(("127.0.0.1", 0), Router)
    Thread(target=router.serve_forever, daemon=True).start()
    host.model_router = f"http://127.0.0.1:{router.server_port}"
    stats.poll_router(host.model_router)
    assert get("/api/health")[1]["model_errors_1h"] == 0
    counters[:] = [
        [["completed", "nearcloud"], 104],
        [["latency", "nearcloud", "2"], 2],
        [["latency", "nearcloud", "10"], 1],
        [["failed", "phalacloud", "timeout"], 2],
        [["refused", "phalacloud"], 1],
        [["failover", "phalacloud", "nearcloud"], 2],
    ]
    stats.poll_router(host.model_router)
    router.shutdown()
    stats.count("fetch", "failed")
    stats.count("sandbox", "local", "ok")
    stats.run_failed(RuntimeError(secret))
    record = {
        "message": "object_store_request_failed",
        "extra": {"storage_operation": secret},
    }
    stats.runtime_log(SimpleNamespace(record=record))
    record = {"message": "object_store_transport_failed", "extra": {}}
    stats.runtime_log(
        SimpleNamespace(record=record | {"extra": {"storage_operation": "PutObject"}})
    )
    missing = {"storage_operation": "GetObject", "storage_error_code": "NoSuchKey"}
    stats.runtime_log(
        SimpleNamespace(
            record=record | {"message": "object_store_request_failed", "extra": missing}
        )
    )

    # Each token reads only its own route; with no operator hash, stats still answer.
    assert get("/api/operator/stats")[0] == 401
    assert get("/api/operator/stats", operating)[0] == 401
    host.operator_token_sha256 = hashlib.sha256(operating.encode()).hexdigest()
    assert get("/api/operator/idle", reading)[0] == 401
    host.operator_token_sha256 = ""
    status, report = get("/api/operator/stats", reading)
    assert status == 200 and report["schema_version"] == stats.SCHEMA_VERSION
    now = report["hours"][-1]
    assert len(report["hours"]) == stats.HOURS
    assert now["model"]["nearcloud"] == dict(
        calls=4,
        completed=4,
        failed={},
        refusals=0,
        demotions=0,
        p50_seconds=2.0,
        p95_seconds=10.0,
    )
    assert now["model"]["phalacloud"]["failed"] == {"timeout": 2}
    assert now["model_failovers"] == {"phalacloud": {"nearcloud": 2}}
    assert now["object_store_errors"] == {"unclassified": 1, "PutObject": 1}
    assert now["object_store_missing"] == {"GetObject": 1}
    assert now["runs"]["failed"] == {"other": 1}
    assert now["events"] > 0 and now["souks_by_events"]["2-9"] == 1

    # teep's reason for the last warm-up refusal is the one text, beside the hours.
    assert report.pop("model_refusals") == {"phalacloud": refusal}
    text = json.dumps(report)
    assert souk not in text and "secret" not in text and "example" not in text

    # Every key is a fixed field or a closed set's member; every leaf is a number or null.
    names = (
        set(now) | set(now["runs"]) | {"schema_version", "started_at", "model_stats_at"}
    )
    names |= {"hours", "hour", "ok", "failed", "nearcloud", "phalacloud", "local"}
    names |= set(now["model"]["nearcloud"]) | {"timeout", "other"} | stats.OPERATIONS
    names |= {"unclassified"} | {name for _, name in stats.SOUK_BUCKETS}

    def leaves(value):
        if isinstance(value, dict):
            assert set(value) <= names, set(value) - names
            for v in value.values():
                leaves(v)
        elif isinstance(value, list):
            for v in value:
                leaves(v)
        else:
            assert value is None or type(value) in (int, float)

    leaves(report)
    status, health = get("/api/health")
    assert health["model_errors_1h"] == 2 and health["model_failovers_1h"] == 2
    assert health["model_last_ok"] == {"nearcloud": 5.0, "phalacloud": None}
    assert health["fetch_failures_1h"] == 1 and health["object_store_errors_1h"] == 2
    assert health["object_store_missing_1h"] == 1


def test_run_outlines_carry_no_member_content(served):
    from souk_sdk import Joined, Member, Message
    from tools import Tool

    host, get = served
    reading = "stats-token"
    host.stats_token_sha256 = hashlib.sha256(reading.encode()).hexdigest()
    secret = "souk-secret"
    program = (
        "from souk import *\n"
        "def on_event(e, s):\n"
        '    return [run("prompts/work.md", tools=("record", "leak"))] if isinstance(e, Message) else []\n'
        "def before_tool(c, s):\n"
        '    return deny("Closed.") if c.tool == "revise" else allow()\n'
    )
    bundle = {
        "souk.py": program,
        "prompts/work.md": f"{secret} prompt",
        "guide.md": "A desk.",
    }
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    e = host.engines[souk]

    def leak(args, ctx):
        if args.get("fail"):
            raise ValueError(f"{secret} error message")
        return {"text": f"{secret} tool result"}

    e.tools.register(Tool("leak", {"type": "object"}, leak))

    class Runner:
        def run(self, request, execute):
            reason = f"{secret} tool args"
            record = dict(finding=secret, state="valid", reason=reason)
            execute("a", "record", record)
            assert secret in json.dumps(execute("b", "leak", {}))
            assert execute("c", "leak", {"fail": True})["state"] == "unknown"
            e.set_run_model_calls(
                request["id"],
                [
                    dict(
                        at=e.clock(),
                        seconds=1.5,
                        error="APIError",
                        where=["deepagents/adapter.py:9 call"],
                    )
                ],
            )
            raise RuntimeError(f"{secret} run failure")

    host.runners[souk] = Runner()
    e.receive(Joined(Member("alice", ("member",)), souk=souk))
    thread = e.open_thread(["alice"])
    e.receive(Message(Member("alice"), f"{secret} message", souk=souk, thread=thread))
    host.wake.set()
    for _ in range(200):
        [run] = e.rows("runs").values()
        if run["state"] == "failed":
            break
        time.sleep(0.05)
    assert get("/api/operator/runs-outline")[0] == 401
    status, [outline] = get(f"/api/operator/runs-outline?souk={souk}", reading)
    assert status == 200 and outline["state"] == "failed"
    assert outline["error"] == "RuntimeError"
    assert [(s["kind"], s.get("tool"), s["error"]) for s in outline["steps"]] == [
        ("tool", "record", None),
        ("tool", "leak", None),
        ("tool", "leak", "ValueError"),
        ("model", None, "APIError"),
    ]
    assert outline["steps"][-1]["where"] == ["deepagents/adapter.py:9 call"]
    assert secret not in json.dumps(outline)
    assert get("/api/operator/runs-outline?words=x", reading)[0] == 400
