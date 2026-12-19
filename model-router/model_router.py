"""An OpenAI-compatible model router in front of teep: one model name over an ordered set of
attested deployments of it. A call that fails or stalls before its first output moves to the
next deployment; a stream that stalls after output has started ends with an error the client
retries, and the deployment drops to the end of the order for a while. It also speaks enough of
OpenRouter's gateway shape for a client's upstream failover, and keeps teep's verification of
each deployment warm. teep verifies, encrypts and pins; this only routes."""

import copy
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlencode

# teep 6c4351ea: attestation/report.go factor names and Status values.
CORE_CHECKS = frozenset(
    [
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
)
# teep keeps an authorization until it is invalidated or its ACI/1 keyset ends, not on a clock,
# so a periodic check re-verifies one that ended before a request finds it gone.
WARM_SECONDS = 300
# An upstream that is not verified is checked again sooner.
RETRY_SECONDS = 30
# The router holds a stream's headers until its first output, and the runtime's read timeout
# (PROVIDER_RUNTIME_REQUEST_TIMEOUT_SECONDS, 60 s in Souk) counts that wait: ATTEMPTS first-output
# waits plus the last deployment's first output must fit inside it.
FIRST_OUTPUT_SECONDS = 25
ATTEMPTS = 2
# Once output has been forwarded, the runtime's MODEL_PROGRESS_TIMEOUT_SECONDS.
PROGRESS_SECONDS = 30
COOLDOWN_SECONDS = 300
# A non-stream reply has no first output to wait for.
UPSTREAM_SECONDS = 90
# teep's own bound on one verification is 2 minutes.
VERIFY_SECONDS = 180
REQUEST_LIMIT = 16 << 20
WARM_PROMPT = [{"role": "user", "content": "ok"}]
# Upper bounds, in seconds, of the call latency histogram in GET /v1/stats.
LATENCY_BOUNDS = (0.5, 1, 2, 5, 10, 20, 30, 60, 120, 300, 600)
# The longest refusal reason GET /v1/stats serves.
REASON_CHARS = 500
# Fields only teep's own VerificationReport has together.
TEEP_REPORT = {"factors", "enforced_failed", "allowed_failed", "not_applicable"}

log = logging.getLogger("model_router")


class Router:
    def __init__(
        self,
        model,
        routes,
        teep,
        warm_seconds=WARM_SECONDS,
        first_output_seconds=FIRST_OUTPUT_SECONDS,
        progress_seconds=PROGRESS_SECONDS,
        attempts=ATTEMPTS,
        cooldown_seconds=COOLDOWN_SECONDS,
    ):
        """routes: upstream name -> teep's provider:model, in order of preference."""
        self.model, self.routes, self.teep = model, routes, teep
        self.policies, self.records = {}, {}
        self.deleted_tokens = set()
        self.host_secret = ""
        self.warm_seconds = warm_seconds
        self.first_output_seconds, self.progress_seconds = (
            first_output_seconds,
            progress_seconds,
        )
        self.attempts, self.cooldown_seconds = attempts, cooldown_seconds
        self.state = dict.fromkeys(routes, "unknown")
        # name -> (until, reason); separate from teep's verdicts, which warm-up rewrites.
        self.demoted = {}
        # Cumulative counts by fixed names for the host's stats. The only text is each upstream's
        # last warm-up refusal from teep: the warm-up prompt is fixed, so it holds no member data.
        self.counts, self.last_ok, self.refusals, self.lock = (
            Counter(),
            dict.fromkeys(routes),
            {},
            threading.Lock(),
        )

    def count(self, *key):
        with self.lock:
            self.counts[key] += 1

    def called(self, name, started, failure=None):
        """One attempt's outcome: a failure kind, or completed with its latency."""
        if failure:
            self.count("failed", name, failure)
            return
        seconds = time.monotonic() - started
        bound = next((b for b in LATENCY_BOUNDS if seconds <= b), LATENCY_BOUNDS[-1])
        self.count("completed", name)
        self.count("latency", name, str(bound))
        self.last_ok[name] = time.time()

    def demote(self, name, reason):
        self.count("demoted", name)
        self.demoted[name] = (time.monotonic() + self.cooldown_seconds, reason)
        log.warning(
            "upstream %s demoted for %s s: %s", name, self.cooldown_seconds, reason
        )

    def teep_call(self, method, path, body, timeout):
        conn = http.client.HTTPConnection(self.teep, timeout=timeout)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, None if body is None else json.dumps(body), headers)
        return conn, conn.getresponse()

    def evidence(self, name):
        provider, model = self.routes[name].split(":", 1)
        query = urlencode({"provider": provider, "model": model})
        conn, response = self.teep_call("GET", f"/v1/tee/report?{query}", None, 30)
        try:
            report = json.loads(response.read()) if response.status == 200 else None
            return report
        finally:
            conn.close()

    def admission(self, name, strict):
        policy = self.policies.get(name, {})
        if strict and (
            policy.get("e2ee") is not True
            or type(policy.get("gateway")) is not bool
            or not isinstance(policy.get("allow_fail"), list)
            or any(check in CORE_CHECKS for check in policy["allow_fail"])
        ):
            return (
                None,
                "attested E2EE requires e2ee=true and forbids core checks in allow_fail",
            )
        report = self.evidence(name)
        if strict and (
            not isinstance(report, dict) or report.get("enforced_failed") != 0
        ):
            return report, "no current teep authorization"
        if strict:
            factors = report.get("factors")
            if not isinstance(factors, list):
                return report, "missing teep core factors"
            by_name = {f["name"]: f for f in factors}
            required = CORE_CHECKS - {"evidence_verified"}
            if not policy["gateway"] and not any(
                n.startswith("gateway_") for n in by_name
            ):
                required = {n for n in required if not n.startswith("gateway_")}
            for check in sorted(required | (CORE_CHECKS & by_name.keys())):
                factor = by_name.get(check, {})
                if factor.get("enforced") is not True or factor.get("status") not in (
                    0,
                    3,
                ):
                    return (
                        report,
                        f"core check {check} must pass (teep N/A is permitted)",
                    )
        return report, None

    def warm(self, name):
        report = self.evidence(name)
        if report is not None and report["enforced_failed"] == 0:
            self.state[name] = "verified"
            return
        # No current authorization: one fixed token makes teep verify in full first.
        body = {"model": self.routes[name], "messages": WARM_PROMPT, "max_tokens": 1}
        conn, response = self.teep_call(
            "POST", "/v1/chat/completions", body, timeout=VERIFY_SECONDS
        )
        detail = response.read()
        conn.close()
        self.state[name] = "verified" if response.status == 200 else "failed"
        if response.status != 200:
            self.count("refused", name)
            # teep repeats a refusal it remembers for 30 s without its reason.
            if not detail.startswith(b"attestation recently failed"):
                self.refusals[name] = {
                    "at": time.time(),
                    "reason": refusal(response, detail),
                }
            log.warning(
                "upstream %s refused: HTTP %s %s", name, response.status, detail[:2000]
            )

    def warm_all(self):
        def one(name):
            try:
                self.warm(name)
            except OSError as error:
                # teep is unreachable: no verdict on the upstream.
                self.state[name] = "unknown"
                log.warning("upstream %s not checked: %r", name, error)

        with ThreadPoolExecutor(len(self.routes)) as pool:
            list(pool.map(one, self.routes))
        log.info("upstreams %s", self.state)

    def warm_forever(self):
        while True:
            self.warm_all()
            verified = all(s == "verified" for s in self.state.values())
            time.sleep(self.warm_seconds if verified else RETRY_SECONDS)

    def candidates(self, policy):
        """OpenRouter's provider order/only/ignore/allow_fallbacks over the listed upstreams
        only, verified ones first and demoted ones last; a refused upstream is never a
        candidate."""
        named = [n for n in policy.get("order") or [] if n in self.routes]
        fallbacks = policy.get("allow_fallbacks") is not False or not named
        rest = [n for n in self.routes if n not in named] if fallbacks else []
        only, ignore = policy.get("only"), policy.get("ignore") or []
        names = [
            n
            for n in named + rest
            if (only is None or n in only)
            and n not in ignore
            and self.state[n] != "failed"
        ]
        return sorted(
            names, key=lambda n: (n in self.demotions(), self.state[n] != "verified")
        )

    def demotions(self):
        now = time.monotonic()
        return {n: r for n, (until, r) in self.demoted.items() if until > now}


def refusal(response, body):
    """The enforced factors that failed in the report teep refuses with, else the reply's text,
    which may be an upstream's own error body that teep relays."""
    text = body.decode(errors="replace").strip()
    try:
        report = json.loads(body)
    except ValueError:
        report = None
    if isinstance(report, dict) and report.keys() >= TEEP_REPORT:
        text = "; ".join(
            f"{f['name']}: {f['detail']}"
            for f in report["factors"]
            if f["enforced"] and f["status"] == 1
        )
    return f"HTTP {response.status} {text}"[:REASON_CHARS]


def progress(chunk):
    """Output that advances a generation, as the runtime counts it: non-blank text, reasoning
    or tool-call parts, or a finish reason. Role, empty and usage chunks are not."""
    for choice in chunk.get("choices") or []:
        delta = choice.get("delta") or {}
        call_parts = [
            part
            for call in delta.get("tool_calls") or []
            for part in (
                call.get("id"),
                (call.get("function") or {}).get("name"),
                (call.get("function") or {}).get("arguments"),
            )
        ]
        detail_parts = [
            detail.get(k)
            for detail in delta.get("reasoning_details") or []
            for k in ("text", "summary", "data", "signature")
        ]
        texts = [delta.get(k) for k in ("content", "reasoning", "reasoning_content")]
        if choice.get("finish_reason") is not None or any(
            isinstance(t, str) and t.strip() for t in texts + call_parts + detail_parts
        ):
            return True
    return False


class UpstreamError(Exception):
    """teep failed, or sent no output before the deadline."""


def upstream(deadline, sock, call, *args):
    """One read or write to teep, bounded by the deadline."""
    try:
        if sock is not None:
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
        return call(*args)
    except (OSError, http.client.HTTPException) as error:
        raise UpstreamError(repr(error)) from error


class RouterHandler(BaseHTTPRequestHandler):
    router: Router

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def error(self, status, message, name=None, trace=None):
        error = {"message": message, "code": status}
        if name:
            error["metadata"] = {"provider_name": name} | (trace or {})
        self.reply(status, {"error": error})

    def do_GET(self):
        router = self.router
        path = unquote(self.path)
        with router.lock:
            tokens = tuple(router.records)
        if re.fullmatch(r"/v1/routing/[0-9a-f]{32}", path):
            with router.lock:
                record = copy.deepcopy(router.records.get(path.rsplit("/", 1)[1]))
            return (
                self.reply(200, record)
                if record is not None
                else self.error(404, "routing evidence unavailable")
            )
        if path == "/v1/providers":
            self.reply(200, {"data": [{"name": n, "slug": n} for n in router.routes]})
        elif path == "/v1/stats":
            with router.lock:
                counters = [[list(k), n] for k, n in router.counts.items()]
                refusals = dict(router.refusals)
            self.reply(
                200,
                {
                    "counters": counters,
                    "last_ok": router.last_ok,
                    "refusals": refusals,
                },
            )
        elif path == f"/v1/models/{router.model}/endpoints" or any(
            path == f"/v1/models/{router.model}~{token}/endpoints" for token in tokens
        ):
            endpoints = [
                {
                    "name": n,
                    "provider_name": n,
                    "tag": n,
                    "status": router.state[n],
                    "pricing": {"prompt": "0", "completion": "0"},
                }
                for n in router.routes
            ]
            self.reply(
                200,
                {
                    "data": {
                        "id": path[len("/v1/models/") : -len("/endpoints")],
                        "endpoints": endpoints,
                    }
                },
            )
        else:
            self.error(404, "not found")
        return None

    def authorized(self):
        return bool(self.router.host_secret) and hmac.compare_digest(
            self.headers.get("Authorization", ""), "Bearer " + self.router.host_secret
        )

    def do_DELETE(self):
        if not re.fullmatch(r"/v1/routing/[0-9a-f]{32}", self.path):
            return self.error(404, "not found")
        if not self.authorized():
            return self.error(403, "host routing authorization required")
        token = self.path.rsplit("/", 1)[1]
        with self.router.lock:
            self.router.records.pop(token, None)
            self.router.deleted_tokens.add(token)
        return self.reply(200, {"deleted": True})

    def _post_routing(self):
        router = self.router
        if not router.host_secret:
            return self.error(503, "strict routing is disabled: no host routing secret")
        if not self.authorized():
            return self.error(403, "host routing authorization required")
        policy = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if (
            set(policy) != {"require_attested_e2ee"}
            or type(policy["require_attested_e2ee"]) is not bool
        ):
            return self.error(400, "invalid routing policy")
        token = self.path.rsplit("/", 1)[1]
        with router.lock:
            if token in router.deleted_tokens:
                return self.error(409, "routing token has been deleted")
            previous = router.records.get(token)
            if (
                previous is not None
                and previous["require_attested_e2ee"] != policy["require_attested_e2ee"]
            ):
                return self.error(409, "routing policy cannot change")
            router.records.setdefault(
                token,
                policy | {"core_checks": sorted(CORE_CHECKS), "attempts": []},
            )
        return self.reply(200, {"model": router.model + "~" + token})

    def _record_attempt(self, name, record):
        router = self.router
        report, refusal_reason = router.admission(name, record["require_attested_e2ee"])
        attempt = {
            "provider": name,
            "model": router.routes[name],
            "at": time.time(),
            "policy": copy.deepcopy(router.policies.get(name, {})),
            "waived_checks": sorted(
                router.policies.get(name, {}).get("allow_fail", [])
            ),
            "core_status": {
                f["name"]: {0: "PASS", 1: "FAIL", 2: "SKIP", 3: "N/A"}.get(
                    f["status"], "UNKNOWN"
                )
                for f in (report or {}).get("factors", [])
                if f["name"] in CORE_CHECKS
            }
            if report is not None
            else None,
            "teep_report_id": (
                "sha256:"
                + hashlib.sha256(
                    json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                if report is not None
                else None
            ),
            "outcome": "policy_refused" if refusal_reason else "started",
        }
        with router.lock:
            record["attempts"].append(attempt)
        if refusal_reason:
            attempt["reason"] = refusal_reason
        return attempt, refusal_reason

    def do_POST(self):
        if re.fullmatch(r"/v1/routing/[0-9a-f]{32}", self.path):
            return self._post_routing()
        if self.path != "/v1/chat/completions":
            return self.error(404, "not found")
        length = int(self.headers["Content-Length"])
        if length > REQUEST_LIMIT:
            return self.error(413, "request too large")
        router = self.router
        body = json.loads(self.rfile.read(length))
        model, _, token = str(body.get("model", "")).partition("~")
        record = router.records.get(token) if token else None
        if model != router.model or (token and record is None):
            return self.error(404, "unknown model or routing record")
        policy = body.pop("provider", None) or {}
        names = router.candidates(policy)
        # A move goes only to a deployment teep holds as verified: one still to verify
        # would spend the client's wait on attestation.
        names = names[:1] + [n for n in names[1:] if router.state[n] == "verified"]
        if record is None:
            names = names[: router.attempts]
        if not names:
            router.count("refused", "router")
            return self.error(
                503,
                f"no attested upstream of {router.model} is available: {router.state}",
            )
        # Why the order changed: the moves this request made, and deployments still
        # demoted by earlier ones.
        demoted = [{"provider": n, "reason": r} for n, r in router.demotions().items()]
        moves = []
        forwarded = 0
        for i, name in enumerate(names):
            log.info("model call to %s (candidates %s, policy %s)", name, names, policy)
            trace = {
                k: v
                for k, v in {"router_moves": moves, "router_demoted": demoted}.items()
                if v
            }
            attempt = None
            if record is not None:
                attempt, refusal_reason = self._record_attempt(name, record)
                if refusal_reason:
                    moves.append({"provider": name, "reason": refusal_reason})
                    continue
            forwarded += 1
            failure = self.forward(
                name, dict(body, model=router.routes[name]), trace, attempt
            )
            if failure is None:
                return None
            reason, stalled = failure
            log.warning("model call to %s moved: %s", name, reason)
            # A refusal or error status moves the call; only silence or a broken
            # connection demotes the deployment for later calls.
            if stalled:
                router.demote(name, reason)
            moves.append({"provider": name, "reason": reason})
            if forwarded >= router.attempts:
                break
            if i + 1 < len(names):
                router.count("failover", name, names[i + 1])
        trace = {"router_moves": moves, "router_demoted": demoted}
        return self.error(
            503,
            f"every attempted upstream failed: {moves}",
            name,
            {k: v for k, v in trace.items() if v},
        )

    def _stream_response(
        self, name, response, sock, deadline, stamp, trace, started, attempt
    ):
        router = self.router
        held = []
        # read1 waits for one recv at most, so the deadline holds even when a partial
        # line arrives during a stall; readline would restart its wait.
        buffer = b""
        try:
            while True:
                if b"\n" not in buffer:
                    data = upstream(deadline, sock, response.read1, 65536)
                    if not data:
                        break
                    buffer += data
                    continue
                line, buffer = buffer.split(b"\n", 1)
                line += b"\n"
                advanced = False
                if line.startswith(b"data: {"):
                    chunk = json.loads(line[6:])
                    if "error" in chunk and held is not None:
                        router.called(name, started, "stream_error")
                        error = json.dumps(chunk["error"])[:500]
                        return f"stream error {error}", False
                    advanced = progress(chunk)
                    line = b"data: " + json.dumps(chunk | stamp).encode() + b"\n"
                if held is not None:
                    held.append(line)
                    if not advanced:
                        continue
                    self.send_response(200)
                    self.send_header("Content-Type", response.headers["Content-Type"])
                    self.end_headers()
                    line, held = b"".join(held), None
                self.wfile.write(line)
                self.wfile.flush()
                if advanced:
                    deadline = time.monotonic() + router.progress_seconds
        except UpstreamError as error:
            if held is not None:
                raise
            silent = isinstance(error.__cause__, TimeoutError)
            kind = "timeout" if silent else "unreachable"
            router.called(name, started, f"{kind}_after_output")
            # Output has reached the client and two generations can't be spliced: end the
            # stream with an error the runtime retries, which demotion sends elsewhere.
            reason = (
                f"silent for {router.progress_seconds:g} s after output started"
                if silent
                else f"broke after output started: {error}"
            )
            router.demote(name, reason)
            event = {
                "code": 504,
                "message": f"{name}: {reason}",
                "metadata": {"provider_name": name} | trace,
            }
            self.wfile.write(
                b"data: " + json.dumps({"error": event}).encode() + b"\n\n"
            )
            return None
        if held is not None:
            router.called(name, started, "empty")
            return "stream ended before any output", True
        router.called(name, started)
        if attempt is not None:
            attempt["outcome"] = "completed"
        return None

    def forward(self, name, body, trace, attempt=None):
        """One attempt. None once a reply has been sent; otherwise (why it failed before
        anything reached the client, whether it went silent or broke), so the next
        deployment can take the call."""
        router = self.router
        stamp = {"provider": name} | trace
        started = time.monotonic()
        stream = body.get("stream")
        limit = router.first_output_seconds if stream else UPSTREAM_SECONDS
        deadline = time.monotonic() + limit
        conn = http.client.HTTPConnection(router.teep, timeout=limit)
        try:
            upstream(deadline, None, conn.connect)
            # getresponse() drops conn.sock on a Connection: close reply.
            sock = conn.sock
            upstream(
                deadline,
                sock,
                conn.request,
                "POST",
                "/v1/chat/completions",
                json.dumps(body),
                {"Content-Type": "application/json"},
            )
            response = upstream(deadline, sock, conn.getresponse)
            if response.status != 200:
                detail = upstream(deadline, sock, response.read)
                detail = detail.decode(errors="replace")
                router.called(name, started, f"http_{response.status}")
                if response.status not in (400, 413):
                    return f"HTTP {response.status} {detail[:500]}", False
                # The request's own fault: another deployment would refuse it too.
                self.error(response.status, detail, name, trace)
                return None
            if not stream:
                reply = json.loads(upstream(deadline, sock, response.read))
                router.called(name, started)
                if attempt is not None:
                    attempt["outcome"] = "completed"
                self.reply(200, reply | stamp)
                return None
            return self._stream_response(
                name, response, sock, deadline, stamp, trace, started, attempt
            )
        except UpstreamError as error:
            silent = isinstance(error.__cause__, TimeoutError)
            router.called(name, started, "timeout" if silent else "unreachable")
            return (f"no output in {limit:g} s" if silent else str(error)), True
        finally:
            conn.close()
            if attempt is not None and attempt["outcome"] == "started":
                attempt["outcome"] = "failed"

    def log_message(self, format, *args):
        pass


def handler(router):
    return type("Handler", (RouterHandler,), {"router": router})


def serve(router, address):
    host, port = address.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), handler(router))
    server.daemon_threads = True
    return server


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    router = Router(
        os.environ["ROUTER_MODEL"],
        json.loads(os.environ["ROUTER_ROUTES"]),
        os.environ["ROUTER_TEEP_ADDR"],
        float(os.environ.get("ROUTER_WARM_SECONDS", WARM_SECONDS)),
        float(os.environ.get("ROUTER_FIRST_OUTPUT_SECONDS", FIRST_OUTPUT_SECONDS)),
        float(os.environ.get("ROUTER_PROGRESS_SECONDS", PROGRESS_SECONDS)),
        int(os.environ.get("ROUTER_ATTEMPTS", ATTEMPTS)),
        float(os.environ.get("ROUTER_COOLDOWN_SECONDS", COOLDOWN_SECONDS)),
    )
    router.policies = json.loads(os.environ.get("ROUTER_POLICIES", "{}"))
    secret_file = os.environ.get("SOUK_MODEL_ROUTER_SECRET_FILE")
    router.host_secret = (
        Path(secret_file).read_text().strip()
        if secret_file
        else os.environ.get("SOUK_MODEL_ROUTER_SECRET", "")
    )
    server = serve(router, os.environ["ROUTER_LISTEN_ADDR"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # An unexpected error in a check ends the process, and compose restarts it.
    router.warm_forever()


if __name__ == "__main__":
    main()
