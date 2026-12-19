"""The model router in front of teep, against a fake teep: it sends only to listed upstreams,
honours OpenRouter-style routing, and keeps teep's verification warm."""

import http.client
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import model_router
import pytest
from model_router import Router, refusal, serve

ROUTES = {
    "phalacloud": "phalacloud:deepseek/deepseek-v4.1-flash-1017",
    "nearcloud": "nearcloud:deepseek-ai/DeepSeek-V4.1-Flash-1017",
}
MODEL = "deepseek-v4.1-flash-1017"
AUTH = {"Authorization": "Bearer synthetic-host-secret"}


CORE = [
    "tee_measurement",
    "tee_hardware_config",
    "tee_boot_config",
    "compose_binding",
    "event_log_integrity",
    "sigstore_code_verified",
    "gateway_tee_measurement",
    "gateway_tee_hardware_config",
    "gateway_tee_boot_config",
    "gateway_compose_binding",
    "gateway_event_log_integrity",
    "nonce_match",
    "tee_quote_present",
    "tee_quote_structure",
    "tee_cert_chain",
    "tee_quote_signature",
    "tee_debug_disabled",
    "tee_reportdata_binding",
    "intel_pcs_collateral",
    "tee_tcb_current",
    "tee_tcb_not_revoked",
    "nvidia_payload_present",
    "nvidia_signature",
    "nvidia_claims",
    "nvidia_nonce_client_bound",
    "nvidia_nras_verified",
    "e2ee_capable",
    "e2ee_usable",
    "tls_key_binding",
    "aci_key_custody",
    "aci_session_verified",
    "compose_manager_quote",
    "compose_manager_tcb",
    "gateway_nonce_match",
    "gateway_tee_quote_present",
    "gateway_tee_quote_structure",
    "gateway_tee_cert_chain",
    "gateway_tee_quote_signature",
    "gateway_tee_debug_disabled",
    "gateway_tee_reportdata_binding",
    "gateway_tee_tcb_current",
    "gateway_tee_tcb_not_revoked",
    "evidence_verified",
]


def core_report():
    return {
        "enforced_failed": 0,
        "factors": [{"name": n, "status": 0, "enforced": True} for n in CORE],
    }


def chunk(text):
    return {"id": "c1", "choices": [{"index": 0, "delta": {"content": text}}]}


ROLE = {"id": "c1", "choices": [{"index": 0, "delta": {"role": "assistant"}}]}


def tool_chunks(provider):
    """A tool call in fragments, as DeepSeek streams one."""
    call = {"index": 0, "id": "t1", "type": "function"}
    return [
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            call | {"function": {"name": "record", "arguments": ""}}
                        ]
                    },
                }
            ]
        },
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": '{"from": '}}
                        ]
                    },
                }
            ]
        },
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": f'"{provider}"}}'}}
                        ]
                    },
                }
            ]
        },
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ]


class Teep:
    """teep's routes the router uses. Each provider answers, or fails, as its mode says:
    silent (no reply at all), mute (a role chunk, then silence), stall (some output, then
    silence), drip (some output, then half a line partway through the silence), refused
    (502), blocked (502 with teep's report), cached (teep's 503 for a refusal it remembers) or
    bad (400)."""

    def __init__(self):
        self.verified, self.mode = set(), {}
        self.report = core_report()
        self.calls, self.reports = [], []
        self.release = threading.Event()
        teep = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                provider = self.path.split("provider=")[1].split("&")[0]
                teep.reports.append(provider)
                ok = provider in teep.verified
                data = json.dumps(teep.report if ok else "no report").encode()
                self.send_response(200 if ok else 404)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def send(self, status, body, content_type=None):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def event(self, chunk):
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                provider = body["model"].split(":")[0]
                mode = teep.mode.get(provider)
                teep.calls.append(body)
                if mode == "silent":
                    teep.release.wait(30)
                    return
                if mode == "refused":
                    self.send(
                        502,
                        {
                            "error": {
                                "message": "attestation failed: aci_session_verified"
                            }
                        },
                    )
                    return
                if mode == "blocked":
                    self.send(502, teep.blocked, "application/json")
                    return
                if mode == "cached":
                    self.send(503, b"attestation recently failed\n", "text/plain")
                    return
                if mode == "bad":
                    self.send(400, {"error": {"message": "context_length_exceeded"}})
                    return
                if not body.get("stream"):
                    teep.verified.add(provider)
                    self.send(
                        200, {"choices": [{"message": {"content": f"from {provider}"}}]}
                    )
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.event(ROLE)
                if mode == "mute":
                    teep.release.wait(30)
                    return
                chunks = (
                    tool_chunks(provider)
                    if body.get("tools")
                    else [chunk("answer from "), chunk(provider)]
                )
                if mode in ("stall", "drip"):
                    self.event(chunks[0])
                    if mode == "drip":
                        time.sleep(0.4)
                        self.wfile.write(b'data: {"choices": [')
                        self.wfile.flush()
                    teep.release.wait(30)
                    return
                for c in chunks:
                    self.event(c)
                self.wfile.write(b"data: [DONE]\n\n")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server.server_port}"

    def providers(self):
        return [c["model"].split(":")[0] for c in self.calls if c.get("stream")]


@pytest.fixture
def stack():
    teep = Teep()
    router = Router(
        MODEL, ROUTES, teep.address, first_output_seconds=0.5, progress_seconds=0.5
    )
    router.host_secret = "synthetic-host-secret"
    router.state = dict.fromkeys(ROUTES, "verified")
    server = serve(router, "127.0.0.1:0")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield teep, router, f"127.0.0.1:{server.server_port}"
    teep.release.set()
    server.shutdown()
    teep.server.shutdown()


def call(address, provider=None, model=MODEL, stream=True, tools=False, timeout=10):
    """One call as the runtime makes it: the reply's status and its chunks, or its body."""
    conn = http.client.HTTPConnection(address, timeout=timeout)
    body = {
        "model": model,
        "stream": stream,
        "messages": [{"role": "user", "content": "hi"}],
    }
    if tools:
        body["tools"] = [{"type": "function", "function": {"name": "record"}}]
    if provider is not None:
        body["provider"] = provider
    conn.request(
        "POST",
        "/v1/chat/completions",
        json.dumps(body),
        {"Content-Type": "application/json"},
    )
    response = conn.getresponse()
    if response.status != 200 or not stream:
        return response.status, json.loads(response.read())
    chunks = [json.loads(line[6:]) for line in response if line.startswith(b"data: {")]
    conn.close()
    return response.status, chunks


def text(chunks):
    return "".join(
        c["choices"][0]["delta"].get("content", "") for c in chunks if "choices" in c
    )


@pytest.mark.parametrize("mode", ["silent", "mute"])
def test_a_call_without_output_moves_to_the_next_host(stack, mode, caplog):
    teep, router, address = stack
    teep.mode["phalacloud"] = mode
    caplog.set_level(logging.INFO, "model_router")
    status, chunks = call(address)
    # The client sees only the host that answered, and why the call moved.
    assert status == 200 and text(chunks) == "answer from nearcloud"
    assert {c["provider"] for c in chunks} == {"nearcloud"}
    moved = [{"provider": "phalacloud", "reason": "no output in 0.5 s"}]
    assert chunks[0]["router_moves"] == moved
    assert teep.providers() == ["phalacloud", "nearcloud"]
    assert "upstream phalacloud demoted" in caplog.text
    # The demoted host goes last until its cool-down ends, and the reply says why.
    chunks = call(address)[1]
    assert chunks[0]["provider"] == "nearcloud" and "router_moves" not in chunks[0]
    assert chunks[0]["router_demoted"] == moved
    router.demoted.clear()
    teep.mode.clear()
    chunks = call(address)[1]
    assert chunks[0]["provider"] == "phalacloud" and "router_demoted" not in chunks[0]


def test_a_refusal_moves_the_call_without_demoting(stack):
    teep, router, address = stack
    teep.mode["phalacloud"] = "refused"
    status, chunks = call(address)
    assert text(chunks) == "answer from nearcloud"
    assert chunks[0]["router_moves"][0]["reason"].startswith("HTTP 502")
    assert router.demotions() == {}


def test_a_move_goes_only_to_a_verified_host(stack):
    teep, router, address = stack
    router.state["nearcloud"] = "unknown"
    teep.mode["phalacloud"] = "silent"
    status, reply = call(address)
    assert status == 503 and teep.providers() == ["phalacloud"]


@pytest.mark.parametrize("mode", ["stall", "drip"])
def test_a_stall_after_output_ends_the_stream_with_a_retried_error(stack, mode):
    teep, router, address = stack
    teep.mode["phalacloud"] = mode
    started = time.monotonic()
    status, chunks = call(address)
    # Output already reached the client, so the stream ends with a 504 the runtime retries,
    # at the deadline even when half a line arrives during the silence.
    assert time.monotonic() - started < 0.8
    assert status == 200 and text(chunks) == "answer from "
    assert chunks[-1]["error"]["code"] == 504
    assert chunks[-1]["error"]["metadata"] == {"provider_name": "phalacloud"}
    assert teep.providers() == ["phalacloud"]
    # The runtime's identical repeat goes to the other host, and says why.
    status, chunks = call(address)
    assert text(chunks) == "answer from nearcloud"
    assert chunks[0]["router_demoted"] == [
        {"provider": "phalacloud", "reason": "silent for 0.5 s after output started"}
    ]


def test_tool_call_streams_move_whole_and_count_as_output(stack):
    teep, router, address = stack
    teep.mode["phalacloud"] = "mute"
    status, chunks = call(address, tools=True)
    calls = [c["choices"][0]["delta"].get("tool_calls") for c in chunks]
    args = "".join(c[0]["function"]["arguments"] for c in calls if c)
    assert json.loads(args) == {"from": "nearcloud"}
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"
    # A tool call's first fragment is output: a stall after it is not moved.
    router.demoted.clear()
    teep.mode["phalacloud"] = "stall"
    status, chunks = call(address, tools=True)
    assert chunks[1]["choices"][0]["delta"]["tool_calls"][0]["id"] == "t1"
    assert chunks[-1]["error"]["code"] == 504


def test_non_stream_calls_move_too(stack, monkeypatch):
    teep, router, address = stack
    monkeypatch.setattr(model_router, "UPSTREAM_SECONDS", 0.5)
    teep.mode["phalacloud"] = "silent"
    status, reply = call(address, stream=False)
    assert (
        status == 200 and reply["choices"][0]["message"]["content"] == "from nearcloud"
    )
    assert reply["provider"] == "nearcloud"
    assert reply["router_moves"][0]["provider"] == "phalacloud"


def test_the_retry_budget_ends_in_an_error(stack):
    teep, router, address = stack
    teep.mode |= {"phalacloud": "silent", "nearcloud": "mute"}
    status, reply = call(address)
    assert status == 503
    moves = reply["error"]["metadata"]["router_moves"]
    assert [m["provider"] for m in moves] == ["phalacloud", "nearcloud"]
    assert teep.providers() == ["phalacloud", "nearcloud"]
    # With a budget of one attempt, the second host is never tried.
    router.attempts = 1
    router.demoted.clear()
    status, reply = call(address)
    assert status == 503
    assert teep.providers() == ["phalacloud", "nearcloud", "phalacloud"]


def test_a_bad_request_is_not_moved(stack):
    teep, router, address = stack
    teep.mode["phalacloud"] = "bad"
    status, reply = call(address)
    assert status == 400 and reply["error"]["metadata"] == {
        "provider_name": "phalacloud"
    }
    assert teep.providers() == ["phalacloud"]


def test_order_only_and_ignore_are_honoured(stack):
    teep, router, address = stack
    assert call(address, {"order": ["nearcloud"]})[1][0]["provider"] == "nearcloud"
    assert call(address, {"only": ["nearcloud"]})[1][0]["provider"] == "nearcloud"
    assert call(address, {"ignore": ["phalacloud"]})[1][0]["provider"] == "nearcloud"
    assert (
        call(address, {"order": ["phalacloud"], "ignore": ["nearcloud"]})[1][0][
            "provider"
        ]
        == "phalacloud"
    )
    assert (
        call(
            address,
            {"order": ["nearcloud"], "allow_fallbacks": False, "ignore": ["nearcloud"]},
        )[0]
        == 503
    )
    assert teep.providers() == ["nearcloud", "nearcloud", "nearcloud", "phalacloud"]


def test_nothing_outside_the_list_is_contacted(stack):
    teep, router, address = stack
    status, chunks = call(
        address, {"order": ["openai", "deepinfra"], "only": ["openai"]}
    )
    assert status == 503
    status, reply = call(
        address, model="nearcloud:deepseek-ai/DeepSeek-V4.1-Flash-1017"
    )
    assert status == 404
    status, chunks = call(address, {"order": ["openai"]})
    assert chunks[0]["provider"] == "phalacloud"
    assert [c["model"] for c in teep.calls] == [ROUTES["phalacloud"]]
    assert "provider" not in teep.calls[0]


def test_all_unverified_is_an_error(stack):
    teep, router, address = stack
    teep.mode |= {"phalacloud": "refused", "nearcloud": "refused"}
    router.warm_all()
    assert router.state == {"phalacloud": "failed", "nearcloud": "failed"}
    status, reply = call(address)
    assert status == 503 and "no attested upstream" in reply["error"]["message"]
    assert teep.providers() == []


def test_verified_upstreams_go_first(stack):
    teep, router, address = stack
    teep.verified.add("nearcloud")
    teep.mode["phalacloud"] = "refused"
    router.warm_all()
    assert router.state == {"phalacloud": "failed", "nearcloud": "verified"}
    teep.mode.clear()
    router.state["phalacloud"] = "unknown"
    assert call(address)[1][0]["provider"] == "nearcloud"


def test_catalogue_and_endpoints_name_only_the_listed_upstreams(stack):
    teep, router, address = stack
    conn = http.client.HTTPConnection(address, timeout=5)
    conn.request("GET", "/v1/providers")
    assert json.loads(conn.getresponse().read())["data"] == [
        {"name": "phalacloud", "slug": "phalacloud"},
        {"name": "nearcloud", "slug": "nearcloud"},
    ]
    conn.request("GET", f"/v1/models/{MODEL}/endpoints")
    endpoints = json.loads(conn.getresponse().read())["data"]["endpoints"]
    assert [(e["tag"], e["provider_name"]) for e in endpoints] == [
        ("phalacloud", "phalacloud"),
        ("nearcloud", "nearcloud"),
    ]
    assert all(float(e["pricing"]["prompt"]) == 0 for e in endpoints)


def test_warm_up_runs_at_start_and_on_its_timer(stack, monkeypatch):
    teep, router, address = stack
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise SystemExit

    monkeypatch.setattr(model_router.time, "sleep", sleep)
    with pytest.raises(SystemExit):
        router.warm_forever()
    assert sleeps == [router.warm_seconds] * 3
    # The first round finds no report and verifies with one token; later rounds read the report.
    warm = [c for c in teep.calls if not c.get("stream")]
    assert sorted(c["model"] for c in warm) == sorted(ROUTES.values())
    assert all(c["max_tokens"] == 1 for c in warm)
    assert sorted(teep.reports) == ["nearcloud"] * 3 + ["phalacloud"] * 3
    assert router.state == {"phalacloud": "verified", "nearcloud": "verified"}


def test_stats_count_attempts_moves_and_demotions_by_deployment_only(stack):
    teep, router, address = stack
    teep.mode["phalacloud"] = "silent"
    assert text(call(address)[1]) == "answer from nearcloud"
    conn = http.client.HTTPConnection(address, timeout=5)
    conn.request("GET", "/v1/stats")
    stats = json.loads(conn.getresponse().read())
    counts = {tuple(k): n for k, n in stats["counters"]}
    assert counts[("failed", "phalacloud", "timeout")] == 1
    assert counts[("completed", "nearcloud")] == 1
    assert counts[("failover", "phalacloud", "nearcloud")] == 1
    assert counts[("demoted", "phalacloud")] == 1
    assert sum(n for k, n in counts.items() if k[0] == "latency") == 1
    assert stats["last_ok"]["phalacloud"] is None and stats["last_ok"]["nearcloud"] > 0


def test_stats_serve_each_upstream_last_warm_up_refusal(stack):
    teep, router, address = stack
    failed = {"name": "gateway_compose_binding", "status": 1, "enforced": True}
    allowed = {"name": "cpu_id_registry", "status": 1, "enforced": False}
    teep.blocked = core_report() | {
        "enforced_failed": 1,
        "allowed_failed": 1,
        "not_applicable": 0,
        "factors": [failed | {"detail": "template 5c4f not allowed"}]
        + [allowed | {"detail": "not listed"}],
    }
    teep.mode |= {"phalacloud": "blocked", "nearcloud": "refused"}
    for name in ("phalacloud", "nearcloud"):
        router.warm(name)
    teep.mode["phalacloud"] = "cached"
    router.warm("phalacloud")
    conn = http.client.HTTPConnection(address, timeout=5)
    conn.request("GET", "/v1/stats")
    stats = json.loads(conn.getresponse().read())
    reasons = {n: r["reason"] for n, r in stats["refusals"].items()}
    assert reasons == {
        "phalacloud": "HTTP 502 gateway_compose_binding: template 5c4f not allowed",
        "nearcloud": 'HTTP 502 {"error": {"message": "attestation failed: aci_session_verified"}}',
    }
    assert {tuple(k): n for k, n in stats["counters"]}[("refused", "phalacloud")] == 2
    teep.mode.pop("nearcloud")
    router.warm("nearcloud")
    teep.mode["phalacloud"] = "refused"
    router.warm("phalacloud")
    assert router.refusals["nearcloud"]["reason"] == reasons["nearcloud"]
    assert router.refusals["phalacloud"]["reason"].startswith("HTTP 502 {")
    reply = SimpleNamespace(status=502)
    for body in (b"", b"null", b"<html>", b'{"factors": 1}'):
        assert refusal(reply, body) == f"HTTP 502 {body.decode()}"


def test_strict_routing_refuses_before_context_and_records_the_attempt(stack):
    teep, router, address = stack
    token = "a" * 32
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        headers=AUTH,
    )
    assert conn.getresponse().status == 200
    status, reply = call(address, model=MODEL + "~" + token)
    assert status == 503
    assert teep.calls == []
    conn.request("GET", "/v1/routing/" + token)
    record = json.loads(conn.getresponse().read())
    assert record["require_attested_e2ee"] is True
    assert record["attempts"] and all(
        a["outcome"] == "policy_refused" for a in record["attempts"]
    )


def test_strict_route_checks_e2ee_exceptions_and_current_report(stack):
    teep, router, address = stack
    token = "b" * 32
    router.policies = {
        "phalacloud": {"gateway": False, "e2ee": False, "allow_fail": []},
        "nearcloud": {"gateway": False, "e2ee": True, "allow_fail": []},
    }
    teep.verified.add("nearcloud")
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        headers=AUTH,
    )
    assert conn.getresponse().status == 200
    status, chunks = call(address, model=MODEL + "~" + token)
    assert status == 200 and text(chunks) == "answer from nearcloud"
    assert teep.providers() == ["nearcloud"]
    conn.request("GET", "/v1/routing/" + token)
    record = json.loads(conn.getresponse().read())
    used = record["attempts"][-1]
    assert used["provider"] == "nearcloud" and used["outcome"] == "completed"
    assert used["core_status"]["e2ee_usable"] == "PASS"
    assert used["policy"] == {"gateway": False, "e2ee": True, "allow_fail": []}
    router.policies["nearcloud"]["allow_fail"] = ["tee_reportdata_binding"]
    assert call(address, model=MODEL + "~" + token)[0] == 503
    assert teep.providers() == ["nearcloud"]
    router.policies["nearcloud"]["allow_fail"] = []
    teep.verified.clear()
    assert call(address, model=MODEL + "~" + token)[0] == 503
    assert teep.providers() == ["nearcloud"]


def test_strict_failover_keeps_each_attempt_and_its_evidence(stack):
    teep, router, address = stack
    token = "c" * 32
    router.policies = {
        n: {"gateway": False, "e2ee": True, "allow_fail": []} for n in ROUTES
    }
    teep.verified.update(ROUTES)
    teep.mode["phalacloud"] = "refused"
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        headers=AUTH,
    )
    assert conn.getresponse().status == 200
    conn.request("GET", f"/v1/models/{MODEL}~{token}/endpoints")
    assert json.loads(conn.getresponse().read())["data"]["id"] == MODEL + "~" + token
    status, chunks = call(address, model=MODEL + "~" + token, stream=False)
    assert status == 200 and chunks["provider"] == "nearcloud"
    conn.request("GET", "/v1/routing/" + token)
    attempts = json.loads(conn.getresponse().read())["attempts"]
    assert [(a["provider"], a["outcome"]) for a in attempts] == [
        ("phalacloud", "failed"),
        ("nearcloud", "completed"),
    ]
    assert all(a["core_status"]["e2ee_usable"] == "PASS" for a in attempts)
    conn.request("DELETE", "/v1/routing/" + token, headers=AUTH)
    assert conn.getresponse().status == 200
    assert call(address, model=MODEL + "~" + token)[0] == 404


def test_default_exceptions_and_refusals_do_not_spend_attempt_budget(stack):
    teep, router, address = stack
    router.routes = {"weak": "weak:model", **router.routes}
    router.state["weak"] = "verified"
    router.policies = {
        "weak": {"gateway": False, "e2ee": True, "allow_fail": ["tls_key_binding"]},
        "phalacloud": {"gateway": False, "e2ee": False, "allow_fail": []},
        "nearcloud": {
            "gateway": False,
            "e2ee": True,
            "allow_fail": ["nvswitch_binding", "cpu_id_registry"],
        },
    }
    teep.verified.update(router.routes)
    router.state.update(dict.fromkeys(router.routes, "verified"))
    token = "d" * 32
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        headers=AUTH,
    )
    assert conn.getresponse().status == 200
    assert call(address, model=MODEL + "~" + token, stream=False)[0] == 200
    assert [c["model"].split(":")[0] for c in teep.calls] == ["nearcloud"]
    conn.request("GET", "/v1/routing/" + token)
    record = json.loads(conn.getresponse().read())
    assert record["core_checks"] == sorted(CORE)
    assert record["attempts"][-1]["waived_checks"] == [
        "cpu_id_registry",
        "nvswitch_binding",
    ]
    assert record["attempts"][-1]["teep_report_id"].startswith("sha256:")
    teep.mode["nearcloud"] = "refused"
    assert call(address, model=MODEL + "~" + token, stream=False)[0] == 503
    assert {c["model"].split(":")[0] for c in teep.calls} == {"nearcloud"}


def test_core_checks_cannot_be_waived_and_must_pass(stack):
    teep, router, address = stack
    teep.verified.add("nearcloud")
    for core in CORE:
        router.policies = {
            "nearcloud": {"gateway": False, "e2ee": True, "allow_fail": [core]}
        }
        assert router.admission("nearcloud", True)[1]
    router.policies["nearcloud"]["allow_fail"] = []
    for core in CORE:
        for status in (1, 2):
            teep.report = core_report()
            next(f for f in teep.report["factors"] if f["name"] == core)["status"] = (
                status
            )
            assert router.admission("nearcloud", True)[1], (core, status)
    teep.report = {"enforced_failed": 0}
    assert router.admission("nearcloud", True)[1]
    assert teep.calls == []


def test_provenance_waivers_are_recorded_exactly(stack):
    teep, router, address = stack
    waived = [
        "nvswitch_binding",
        "cpu_id_registry",
        "gateway_cpu_id_registry",
        "measured_model_weights",
        "cpu_gpu_chain",
        "component_recognition",
    ]
    router.policies = {
        n: {"gateway": False, "e2ee": True, "allow_fail": waived} for n in ROUTES
    }
    teep.verified.update(ROUTES)
    token = "f" * 32
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        headers=AUTH,
    )
    assert conn.getresponse().status == 200
    assert call(address, model=MODEL + "~" + token)[0] == 200
    conn.request("GET", "/v1/routing/" + token)
    record = json.loads(conn.getresponse().read())
    assert record["attempts"][-1]["waived_checks"] == sorted(waived)
    assert record["core_checks"] == sorted(CORE)


def test_core_not_applicable_is_distinct_from_missing_or_skipped(stack):
    teep, router, address = stack
    teep.verified.add("nearcloud")
    router.policies = {"nearcloud": {"gateway": False, "e2ee": True, "allow_fail": []}}
    teep.report["factors"] = [
        f
        for f in teep.report["factors"]
        if not f["name"].startswith("gateway_") and f["name"] != "evidence_verified"
    ]
    next(f for f in teep.report["factors"] if f["name"] == "compose_manager_quote")[
        "status"
    ] = 3
    assert router.admission("nearcloud", True)[1] is None
    teep.report["factors"].pop(0)
    assert router.admission("nearcloud", True)[1]


def test_routing_mutations_need_secret_and_deleted_alias_cannot_return(stack):
    _, router, address = stack
    router.host_secret = "synthetic-host-secret"
    token = "9" * 32
    conn = http.client.HTTPConnection(address)
    path = "/v1/routing/" + token
    policy = json.dumps({"require_attested_e2ee": True})
    conn.request("POST", path, policy)
    response = conn.getresponse()
    response.read()
    assert response.status == 403
    headers = {"Authorization": "Bearer synthetic-host-secret"}
    conn.request("POST", path, policy, headers)
    response = conn.getresponse()
    response.read()
    assert response.status == 200
    conn.request("DELETE", path)
    response = conn.getresponse()
    response.read()
    assert response.status == 403
    conn.request("DELETE", path, headers=headers)
    response = conn.getresponse()
    response.read()
    assert response.status == 200
    conn.request("POST", path, json.dumps({"require_attested_e2ee": False}), headers)
    response = conn.getresponse()
    response.read()
    assert response.status == 409
    assert call(address, model=MODEL + "~" + token)[0] == 404


def test_endpoint_catalogue_snapshots_records_under_lock(stack):
    _, router, address = stack
    token = "8" * 32

    class LockedRecords(dict):
        def __iter__(self):
            assert router.lock.locked()
            return super().__iter__()

    router.records = LockedRecords({token: {"require_attested_e2ee": True}})
    conn = http.client.HTTPConnection(address)
    conn.request("GET", f"/v1/models/{MODEL}~{token}/endpoints")
    response = conn.getresponse()
    assert response.status == 200
    response.read()


def test_run_evidence_keeps_hash_and_core_status_not_raw_report(stack):
    teep, router, address = stack
    teep.report["metadata"] = {"large_raw_quote": "MUST_NOT_PERSIST"}
    router.policies = {
        n: {"gateway": False, "e2ee": True, "allow_fail": []} for n in ROUTES
    }
    teep.verified.update(ROUTES)
    token = "7" * 32
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + token,
        json.dumps({"require_attested_e2ee": True}),
        AUTH,
    )
    response = conn.getresponse()
    response.read()
    assert response.status == 200
    assert call(address, model=MODEL + "~" + token)[0] == 200
    conn.request("GET", "/v1/routing/" + token)
    record = json.loads(conn.getresponse().read())
    assert "MUST_NOT_PERSIST" not in json.dumps(record)
    attempt = record["attempts"][-1]
    assert "attestation" not in attempt
    assert attempt["teep_report_id"].startswith("sha256:")
    assert attempt["core_status"]["e2ee_usable"] == "PASS"


def test_gateway_provider_cannot_omit_its_gateway_tier(stack):
    teep, router, _ = stack
    teep.verified.add("nearcloud")
    router.policies = {"nearcloud": {"gateway": True, "e2ee": True, "allow_fail": []}}
    teep.report["factors"] = [
        f for f in teep.report["factors"] if not f["name"].startswith("gateway_")
    ]
    assert router.admission("nearcloud", True)[1]
    assert not teep.calls


def test_measurement_and_code_identity_checks_cannot_be_waived(stack):
    teep, router, _ = stack
    teep.verified.add("nearcloud")
    names = [
        "tee_measurement",
        "tee_hardware_config",
        "tee_boot_config",
        "compose_binding",
        "event_log_integrity",
        "sigstore_code_verified",
        "gateway_tee_measurement",
        "gateway_tee_hardware_config",
        "gateway_tee_boot_config",
        "gateway_compose_binding",
        "gateway_event_log_integrity",
    ]
    for name in names:
        router.policies = {
            "nearcloud": {"e2ee": True, "allow_fail": [name], "gateway": False}
        }
        assert router.admission("nearcloud", True)[1], name
    assert not teep.calls


def test_router_without_secret_serves_ordinary_and_refuses_registration(
    stack, monkeypatch
):
    _, router, address = stack
    monkeypatch.delenv("SOUK_MODEL_ROUTER_SECRET", raising=False)
    monkeypatch.delenv("SOUK_MODEL_ROUTER_SECRET_FILE", raising=False)
    monkeypatch.setenv("ROUTER_MODEL", MODEL)
    monkeypatch.setenv("ROUTER_ROUTES", json.dumps(ROUTES))
    monkeypatch.setenv("ROUTER_TEEP_ADDR", "unused")
    monkeypatch.setenv("ROUTER_LISTEN_ADDR", "unused")
    monkeypatch.setattr(
        model_router,
        "serve",
        lambda instance, addr: type(
            "Server", (), {"serve_forever": lambda self: None}
        )(),
    )
    monkeypatch.setattr(Router, "warm_forever", lambda self: None)
    model_router.main()
    router.host_secret = ""
    assert call(address)[0] == 200
    conn = http.client.HTTPConnection(address)
    conn.request(
        "POST",
        "/v1/routing/" + "a" * 32,
        json.dumps({"require_attested_e2ee": True}),
        AUTH,
    )
    response = conn.getresponse()
    assert response.status == 503
    assert "strict routing is disabled" in response.read().decode()
