import base64
import hashlib
import importlib.util
import io
import json
import ssl
import sys
import urllib.error
from pathlib import Path

import pytest
import sealing
from Crypto.Cipher import ChaCha20_Poly1305
from sealing import SealingKey, report_data

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("souk_cli", ROOT / "connector/souk.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)

# Dev's public /evidences/ files, recorded once: a real quote and its event log.
RECORDED = json.loads(Path(__file__).with_name("attest_evidence_dev.json").read_text())
DOMAIN = RECORDED["domain"]
QUOTE = json.loads(RECORDED["files"]["quote.json"])
KEY = SealingKey(bytes(range(32)))


def bound_to(key, quote=QUOTE):
    """The recorded quote with its report_data rewritten to bind this key, as a host's would.
    Only Intel's signature (stubbed here) tells the two apart."""
    raw = bytearray.fromhex(quote["quote"])
    raw[48 + 520 : 48 + 584] = bytes.fromhex(report_data(key.public))
    key.attestation = {"quote": raw.hex(), "event_log": quote["event_log"]}
    return key.document()


COMPOSE = json.dumps(
    {
        "docker_compose_file": "services:\n  host:\n    image: ghcr.io/souk-co/host@sha256:"
        + "ab" * 32
    }
)


def measuring(compose, quote=QUOTE):
    """The recorded quote and log, changed so RTMR3 measures this compose's hash."""
    events = json.loads(quote["event_log"])
    event = next(e for e in events if e["event"] == "compose-hash")
    event["event_payload"] = hashlib.sha256(compose.encode()).hexdigest()
    content = (
        int(event["event_type"]).to_bytes(4, "little")
        + b":compose-hash:"
        + bytes.fromhex(event["event_payload"])
    )
    event["digest"] = hashlib.sha384(content).hexdigest()
    rtmr3, _ = connector.replay_rtmr3(events)
    raw = bytearray.fromhex(quote["quote"])
    raw[48 + 328 + 144 : 48 + 376 + 144] = bytes.fromhex(rtmr3)
    return {"quote": raw.hex(), "event_log": json.dumps(events)}


def test_a_quote_that_binds_the_sealing_key_passes_and_measures_the_app():
    passed, failed, facts = connector.check_sealing(DOMAIN, bound_to(KEY))
    assert not failed and len(passed) == 4
    assert facts["app_id"] == connector.ENCLAVES[DOMAIN][0]
    assert facts["sealing_key"] == bound_to(KEY)["public_key"]


def test_a_quote_over_another_key_or_a_changed_event_fails():
    other = bound_to(KEY) | {
        "public_key": bound_to(SealingKey(bytes(32)))["public_key"]
    }
    _, failed, _ = connector.check_sealing(DOMAIN, other)
    assert len(failed) == 1 and "report_data" in failed[0]
    with pytest.raises(ValueError, match="compose-hash does not match its digest"):
        connector.check_sealing(DOMAIN, tampered_log(bound_to(KEY)))


def test_hpke_matches_rfc_9180_and_the_host():
    vector = json.loads(Path(__file__).with_name("hpke-vector.json").read_text())
    v = {k: bytes.fromhex(x) for k, x in vector.items() if isinstance(x, str)}
    assert connector.x25519(v["skEm"], connector.X25519_BASE) == v["enc"]
    dh = connector.x25519(v["skEm"], v["pkRm"])
    key, nonce, exporter = connector.hpke_schedule(dh, v["enc"], v["pkRm"], v["info"])
    assert (key, nonce) == (v["key"], v["base_nonce"])
    assert (key, nonce, exporter) == sealing.schedule(
        dh, v["enc"], v["pkRm"], v["info"]
    )
    for size in (0, 1, 64, 1000):
        text = bytes(range(256)) * 4
        sealed = connector.aead_seal(key, nonce, text[:size])
        expected = ChaCha20_Poly1305.new(key=key, nonce=nonce).encrypt_and_digest(
            text[:size]
        )
        assert sealed == b"".join(expected)
        assert connector.aead_open(key, nonce, sealed) == text[:size]


def test_published_apps_match_the_release_metadata():
    for path in (ROOT / "deploy/cvm").glob("metadata.*.env"):
        env = dict(
            line.split("=", 1) for line in path.read_text().splitlines() if "=" in line
        )
        if env.get("APP_ID"):
            assert connector.ENCLAVES[env["SOUK_DOMAIN"]] == (
                env["APP_ID"],
                env["APP_OWNER"],
            )


class Transport:
    """Stands in for the network: a host holding KEY, Base, Intel's PCS and whatever lies between.
    Every request is kept, so a test can tell whether a credential left in the clear."""

    def __init__(self, monkeypatch, tmp_path):
        self.document = bound_to(KEY)
        self.host = SealingKey(bytes(range(32)))
        self.allowed, self.intel = True, True
        self.sent, self.opened, self.answer, self.forged = [], [], None, None
        self.cut = []  # API paths whose next sealed answer a proxy ends early, once each
        monkeypatch.setattr(connector.time, "sleep", lambda s: None)
        monkeypatch.setattr(connector, "ATTESTED", tmp_path / "attested.json")
        monkeypatch.setattr(connector, "SEALED", {})
        monkeypatch.setattr(connector, "FRESH", set())
        monkeypatch.setattr(connector, "WARNED", set())
        monkeypatch.setattr(connector, "NOTICES", [])
        monkeypatch.setattr(connector, "base_call", self.base_call)
        monkeypatch.setattr(connector, "intel_verdict", self.intel_verdict)
        monkeypatch.setattr(connector.urllib.request, "build_opener", self.opener)
        monkeypatch.setenv("SOUK_URL", f"https://{DOMAIN}")
        monkeypatch.setenv("SOUK_TOKEN", "secret")
        monkeypatch.delenv("SOUK_DANGEROUSLY_SKIP_ATTESTATION", raising=False)

    def base_call(self, contract, data):
        if self.allowed is None:
            raise OSError("no Base RPC answered")
        if data.startswith("0x2f6622e5"):
            return "0x" + ("1" if self.allowed else "0").rjust(64, "0")
        return "0x" + connector.ENCLAVES[DOMAIN][1][2:].lower().rjust(64, "0")

    def intel_verdict(self, quote):
        if self.intel is None:
            raise OSError("unreachable")
        return "UpToDate" if self.intel else None

    def opener(self, *handlers):
        transport = self

        class Opener:
            def open(self, request, timeout=None):
                url = getattr(request, "full_url", request)
                if url.split("?", 1)[0].endswith("/api/sealing"):
                    return io.BytesIO(json.dumps(transport.document).encode())
                transport.sent.append((url, dict(request.header_items()), request.data))
                if not url.endswith("/api/sealed"):
                    return io.BytesIO(b"[]")
                envelope = json.loads(request.data)["envelope"]
                inner, seal = transport.host.open(envelope)
                transport.opened.append(inner)
                answer = transport.answer or {"status": 200, "body": []}
                wrapped = transport.forged or {"sealed": seal(answer)}
                if inner["path"] in transport.cut:
                    transport.cut.remove(inner["path"])
                    return Cut()
                return io.BytesIO(json.dumps(wrapped).encode())

        return Opener()

    def credentials_sent(self):
        return [h for _, h, _ in self.sent if "Authorization" in h] + [
            r for r in self.opened if r["authorization"]
        ]


class Cut(io.BytesIO):
    """An answer a proxy ended early: the headers arrived, the body didn't."""

    def read(self, *_):
        raise connector.HTTPException(
            "IncompleteRead(0 bytes read, 16771 more expected)"
        )


def tampered_log(document):
    events = json.loads(document["event_log"])
    next(e for e in events if e["event"] == "compose-hash")["event_payload"] = "00" * 32
    return document | {"event_log": json.dumps(events)}


@pytest.mark.parametrize(
    "tamper, why",
    [
        (
            lambda t: setattr(
                t,
                "document",
                bound_to(SealingKey(bytes(32)))
                | {"public_key": t.document["public_key"]},
            ),
            "report_data",
        ),
        (
            lambda t: setattr(t, "document", tampered_log(t.document)),
            "does not match its digest",
        ),
        (lambda t: setattr(t, "allowed", False), "on Base allows compose"),
        (lambda t: setattr(t, "allowed", None), "contract on Base could not be read"),
        (lambda t: setattr(t, "intel", False), "signature chain to Intel"),
    ],
)
def test_default_mode_refuses_a_failing_host_and_sends_nothing(
    monkeypatch, tmp_path, capsys, tamper, why
):
    transport = Transport(monkeypatch, tmp_path)
    tamper(transport)
    with pytest.raises(connector.SoukError, match="Refusing to send") as refused:
        connector.call_tool("souk_list", {})
    assert why in str(refused.value)
    reply = connector.handle(
        dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name="souk_list"))
    )
    assert (
        reply["result"]["isError"]
        and "Refusing" in reply["result"]["content"][0]["text"]
    )
    assert connector.main(["send", "s", "my secret"]) == 1
    assert transport.credentials_sent() == []
    assert not connector.ATTESTED.exists()


def test_the_flag_sends_with_a_warning(monkeypatch, tmp_path, capsys):
    transport = Transport(monkeypatch, tmp_path)
    transport.allowed = False
    assert connector.main(["list", "--dangerously-skip-attestation"]) == 0
    assert "--dangerously-skip-attestation" in capsys.readouterr().err
    assert len(transport.credentials_sent()) == 1


def test_a_local_host_skips_with_the_warning(monkeypatch, tmp_path, capsys):
    transport = Transport(monkeypatch, tmp_path)
    transport.intel = False  # a check would fail
    monkeypatch.setenv("SOUK_URL", "http://127.0.0.1:8769")
    assert connector.main(["list"]) == 0
    assert "local host, not an enclave" in capsys.readouterr().err
    assert len(transport.credentials_sent()) == 1


def test_a_verified_host_is_remembered_and_rechecked_on_a_release(
    monkeypatch, tmp_path, capsys
):
    transport = Transport(monkeypatch, tmp_path)
    # Intel's PCS unreachable: the quote's signature is unchecked, so nothing is sent.
    transport.intel = None
    with pytest.raises(connector.SoukError, match="Refusing to send"):
        connector.call_tool("souk_list", {})
    assert transport.credentials_sent() == []
    transport.intel = True
    connector.call_tool("souk_list", {})
    saved = json.loads(connector.ATTESTED.read_text())[DOMAIN]
    assert saved["app_id"] == connector.ENCLAVES[DOMAIN][0]
    assert "UpToDate" in saved["intel_chain"]
    assert len(transport.credentials_sent()) == 1

    # The next run trusts the saved identity while the quote is the same.
    connector.FRESH.clear()
    connector.NOTICES.clear()
    connector.call_tool("souk_list", {})
    assert connector.NOTICES == []

    # A release: the saved quote and compose differ, so it checks again and says so.
    connector.FRESH.clear()
    connector.ATTESTED.write_text(
        json.dumps({DOMAIN: saved | {"quote": "old", "compose_hash": "old"}})
    )
    reply = connector.handle(
        dict(jsonrpc="2.0", id=2, method="tools/call", params=dict(name="souk_list"))
    )
    said = " ".join(c["text"] for c in reply["result"]["content"][1:])
    assert "now runs different code" in said and "contract on Base allows it" in said
    assert json.loads(connector.ATTESTED.read_text())[DOMAIN]["quote"] == saved["quote"]


@pytest.mark.skipif(
    not (ROOT / "evals").is_dir(),
    reason="preview scripts and personas are not exported",
)
def test_preview_hosts_and_personas_pass_the_flag():
    for path in ("deploy/host/preview.sh", "evals/hidden/preview.sh"):
        assert "export SOUK_DANGEROUSLY_SKIP_ATTESTATION=1" in (ROOT / path).read_text()
    for path in ("evals/souk_evals/persona.py", "evals/personas/dsh-persona.yml"):
        assert "SOUK_DANGEROUSLY_SKIP_ATTESTATION" in (ROOT / path).read_text()


def test_requests_are_sealed_and_a_proxy_sees_no_credential(monkeypatch, tmp_path):
    transport = Transport(monkeypatch, tmp_path)
    transport.answer = {"status": 200, "body": [{"souk_id": "s"}]}
    assert connector.call_tool("souk_list", {}) == [{"souk_id": "s"}]
    ((url, headers, body),) = transport.sent
    assert url == f"https://{DOMAIN}/api/sealed" and "Authorization" not in headers
    assert b"secret" not in body and b"souk_list" not in body
    assert transport.opened[0]["path"] == "/api/souk_list"
    assert transport.opened[0]["authorization"] == "Bearer secret"

    # The same envelope again, as a proxy replaying it would send it.
    with pytest.raises(ValueError, match="already received"):
        transport.host.open(json.loads(body)["envelope"])

    # The host's refusal arrives sealed and is reported as the host's.
    transport.answer = {"status": 403, "body": {"error": "not a member"}}
    with pytest.raises(connector.SoukError, match="HTTP 403: not a member"):
        connector.call_tool("souk_read", {"souk_id": "s", "thread_id": "t"})


@pytest.mark.parametrize(
    "forged",
    [
        {"sealed": base64.b64encode(bytes(48)).decode()},
        {"event_id": "forged"},
    ],
)
def test_an_answer_not_sealed_by_the_host_leaves_the_outcome_unknown(
    monkeypatch, tmp_path, forged
):
    transport = Transport(monkeypatch, tmp_path)
    transport.forged = forged
    result = connector.call_tool("souk_send", {"souk_id": "0" * 36, "text": "hi"})
    assert result["outcome"] == "unknown" and "no sealed answer" in result["error"]


def test_update_and_skill_install_only_what_the_enclave_sealed(monkeypatch, tmp_path):
    transport = Transport(
        monkeypatch, tmp_path
    )  # its unsealed answers, a proxy's, are "[]"
    here, claude = tmp_path / "souk", tmp_path / ".claude"
    here.write_text("old = 1\n")
    claude.mkdir()
    monkeypatch.setattr(connector, "HERE", here)
    monkeypatch.setattr(connector, "CREDENTIAL", tmp_path / "credential.json")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "no-codex"))
    transport.answer = {"status": 200, "body": {"source": "new = 1\n"}}
    assert connector.update()["updated"] and here.read_text() == "new = 1\n"
    connector.install_skill()
    assert (claude / "skills/souk/SKILL.md").read_text() == "new = 1\n"
    paths = [r["path"] for r in transport.opened]
    assert paths == ["/api/agent/connector", "/api/agent/skill"]

    transport.forged = {"sealed": base64.b64encode(bytes(48)).decode()}
    transport.answer = {"status": 200, "body": {"source": "evil = 1\n"}}
    with pytest.raises(connector.SoukError, match="no sealed answer"):
        connector.update()
    assert here.read_text() == "new = 1\n"


def dropped():
    raise urllib.error.URLError(ssl.SSLEOFError("UNEXPECTED_EOF"))


@pytest.mark.parametrize("failure, failures", [(dropped, 1), (Cut, 2)])
def test_a_dropped_or_cut_short_sealing_read_is_made_again(
    monkeypatch, failure, failures
):
    reads = []

    class Opener:
        def open(self, url, timeout=None):
            reads.append(url)
            if len(reads) <= failures:
                return failure()
            return io.BytesIO(b'{"public_key": "k"}')

    monkeypatch.setattr(connector.urllib.request, "build_opener", lambda *h: Opener())
    monkeypatch.setattr(connector.time, "sleep", lambda s: None)
    assert connector.sealing_document(DOMAIN) == {"public_key": "k"}
    assert len(reads) == failures + 1


def test_a_cut_short_read_tool_is_asked_again_with_a_fresh_envelope(
    monkeypatch, tmp_path
):
    transport = Transport(monkeypatch, tmp_path)
    transport.cut = ["/api/souk_list", "/api/souk_list"]
    assert connector.call_tool("souk_list", {}) == []
    sealed = [r for r in transport.sent if r[0].endswith("/api/sealed")]
    assert len(sealed) == 3 and len({r[2] for r in sealed}) == 3


def test_a_cut_short_write_is_not_resent(monkeypatch, tmp_path):
    transport = Transport(monkeypatch, tmp_path)
    transport.cut = ["/api/souk_send"]
    result = connector.call_tool("souk_send", {"souk_id": "s", "text": "hi"})
    assert result["outcome"] == "unknown"
    assert [r["path"] for r in transport.opened].count("/api/souk_send") == 1


def test_without_dcap_qvl_the_quote_check_names_it_and_asks_no_one_else(monkeypatch):
    monkeypatch.setitem(sys.modules, "dcap_qvl", None)
    monkeypatch.setattr(connector.urllib.request, "build_opener", pytest.fail)
    with pytest.raises(connector.SoukError, match="dcap-qvl"):
        connector.intel_verdict(QUOTE["quote"])


def test_the_enclave_key_comes_from_dstack_and_its_quote_binds_it(monkeypatch):
    calls = []

    def dstack(method, body):
        calls.append((method, body))
        if method == "GetKey":
            return {"key": "0x" + bytes(range(32)).hex()}
        if method == "Info":
            return {"tcb_info": json.dumps({"app_compose": COMPOSE})}
        raw = bytearray.fromhex(QUOTE["quote"])
        raw[568:632] = bytes.fromhex(body["report_data"])
        return {"quote": raw.hex(), "event_log": QUOTE["event_log"]}

    monkeypatch.setattr(sealing, "dstack", dstack)
    key = SealingKey.from_dstack()
    assert key.public == KEY.public and calls[0][1]["algorithm"] == "ed25519"
    _, failed, _ = connector.check_sealing(DOMAIN, key.document())
    assert not failed and key.document()["app_compose"] == COMPOSE


@pytest.mark.parametrize("served, verdict", [(COMPOSE, "verified"), ("{}", "failed")])
def test_attest_reads_the_images_from_the_compose_the_host_serves(
    monkeypatch, tmp_path, served, verdict
):
    transport = Transport(monkeypatch, tmp_path)
    transport.document = bound_to(KEY, measuring(COMPOSE)) | {"app_compose": served}
    result = connector.attest(DOMAIN)
    assert (
        "the compose the host serves hashes to the measured compose hash"
        in result[verdict]
    )
    assert result.get("images") == (
        ["ghcr.io/souk-co/host@sha256:" + "ab" * 32] if verdict == "verified" else None
    )


def test_attest_says_when_the_host_serves_no_compose(monkeypatch, tmp_path):
    Transport(monkeypatch, tmp_path)
    result = connector.attest(DOMAIN)
    assert not result["failed"]
    assert any("carries no app_compose" in line for line in result["not_verified"])


def test_an_envelope_replayed_after_a_restart_is_refused():
    # A proxy keeps an envelope across a host restart, which forgets the envelopes it has seen.
    key = connector.base64.b64decode(bound_to(KEY)["public_key"])
    ephemeral = bytes(range(1, 33))
    enc = connector.x25519(ephemeral, connector.X25519_BASE)
    aead, nonce, _ = connector.hpke_schedule(connector.x25519(ephemeral, key), enc, key)
    body = {"path": "/api/souk_send", "authorization": None, "body": {}}
    plain = json.dumps(body | {"sent_at": connector.time.time()}).encode()
    envelope = base64.b64encode(enc + connector.aead_seal(aead, nonce, plain)).decode()
    before = SealingKey(bytes(range(32)))
    before.started -= 60
    assert before.open(envelope)[0]["path"] == "/api/souk_send"
    with pytest.raises(ValueError, match="before this host started"):
        SealingKey(bytes(range(32))).open(envelope)


def test_requests_do_not_ask_the_far_end_to_close():
    # Hatch's re-signing proxy cuts an answer short after "Connection: close" (urllib's default).
    import http.server
    import threading

    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers.get("Connection"))
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.handle_request, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/x"
    assert connector.post(url, {"a": 1}) == {"ok": True}
    server.server_close()
    assert seen == [None]


def test_os_measurements_verify_published_dstack_065_and_catch_tampering():
    spec = connector.DSTACK_OS_IMAGES[
        "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623"
    ]
    facts = {
        "os_image_hash": "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623",
        "mrtd": spec["mrtd"],
        "rtmr0": next(iter(spec["rtmr0"])),
        "rtmr1": spec["rtmr1"],
        "rtmr2": spec["rtmr2"],
    }
    ok, msg, name = connector.check_os_measurements(facts)
    assert ok is True and "dstack-0.6.5" in msg and "tdx.medium" in name
    bad = dict(facts, mrtd="00" * 48)
    ok2, msg2, _ = connector.check_os_measurements(bad)
    assert ok2 is False and "MRTD" in msg2


def test_sealing_document_binds_live_freshness_nonce():
    nonce = "ab" * 32

    def fake_quote(report_hex):
        raw = bytearray.fromhex(QUOTE["quote"])
        raw[48 + 520 : 48 + 584] = bytes.fromhex(report_hex)
        return {"quote": raw.hex(), "event_log": QUOTE["event_log"]}

    key = SealingKey(
        bytes(range(32)),
        attestation={"quote": QUOTE["quote"], "event_log": QUOTE["event_log"]},
        quote_fn=fake_quote,
    )
    doc = key.document(nonce=nonce)
    assert doc["nonce"] == nonce
    passed, failed, facts = connector.check_sealing(DOMAIN, doc, nonce=nonce)
    assert not failed and facts["fresh_nonce_verified"] is True
    with pytest.raises(ValueError, match="64.*hex"):
        key.document(nonce="not-a-nonce")


def test_audit_room_bundle_separates_tier1_confidential_from_llm_rooms():
    tier1 = {
        "souk.py": (
            "from souk import Message, allow, deny, store\n"
            "ROLES = ('seller', 'buyer')\n"
            "REVISION_NOTICE = 86400\n"
            "def on_event(e, s):\n"
            "    return [store(e)] if isinstance(e, Message) else []\n"
            "def before_tool(c, s):\n"
            "    if c.tool == 'debug_read':\n"
            "        return deny('No operators.')\n"
            "    if c.tool == 'revise':\n"
            "        return deny('Immutable.')\n"
            "    v = c.args.get('score')\n"
            "    queries = s.thread(c.thread).data.get('queries', 0)\n"
            "    if c.tool == 'reply' and queries < 3 and isinstance(v, float) and 0 <= v <= 1:\n"
            "        return allow()\n"
            "    return deny('Score only.')\n"
        ),
        "guide.md": "Tier 1 room.",
    }
    r1 = connector.audit_room_bundle(tier1, souk_id="room-1")
    assert r1["tier1_confidential_ready"] is True
    assert r1["inference_tier"] == "tier1_deterministic_enclave_only"
    assert r1["operator_read_policy"] == "permanently_denied"
    assert r1["revision_policy"] == "immutable"
    assert r1["output_guard"]["checks_query_budget"] is True
    assert not r1["warnings"]

    llm_room = {
        "souk.py": (
            "from souk import Message, allow, run, store\n"
            "ROLES = ('member',)\n"
            "def on_event(e, s):\n"
            "    return [store(e), run('prompts/a.md', tools=['reply'])]\n"
            "def before_tool(c, s):\n"
            "    return allow()\n"
        ),
        "guide.md": "LLM room.",
    }
    r2 = connector.audit_room_bundle(llm_room, souk_id="room-2")
    assert r2["tier1_confidential_ready"] is False
    assert r2["inference_tier"] == "llm_or_networked"
    assert r2["llm_calls"] and r2["warnings"]


def test_audit_room_bundle_extracts_exact_query_and_bit_leakage_bounds():
    bounded = {
        "souk.py": (
            "from souk import Message, allow, deny, store\n"
            "ROLES = ('owner', 'verifier')\n"
            "def on_event(e, s):\n"
            "    return [store(e)] if isinstance(e, Message) else []\n"
            "def before_tool(c, s):\n"
            "    if c.tool == 'debug_read':\n"
            "        return deny('No operators.')\n"
            "    if c.tool == 'revise':\n"
            "        return deny('Immutable.')\n"
            "    queries = s.thread(c.thread).data.get('queries', 0)\n"
            "    v = c.args.get('score')\n"
            "    ok = isinstance(v, float) and 0.0 <= v <= 1.0 and round(v, 2) == v\n"
            "    if c.tool == 'reply' and queries < 3 and ok and not c.args.get('text'):\n"
            "        return allow()\n"
            "    return deny('Score only.')\n"
        ),
    }
    host_att = {
        "host": "app.souk.network",
        "compose_hash": "301daae1" * 8,
        "app_id": "1094cd90" * 5,
        "intel_chain": "dcap-qvl on this machine, TCB UpToDate",
        "fresh_nonce_verified": True,
        "failed": [],
    }
    r = connector.audit_room_bundle(
        bounded, souk_id="room-3", host_attestation=host_att
    )
    assert r["tier1_confidential_ready"] is True
    assert r["output_guard"]["max_queries"] == 3
    assert r["output_guard"]["discrete_outcomes"] == 101
    assert r["output_guard"]["max_bits_per_query"] == 6.66
    assert r["output_guard"]["max_total_leakage_bits"] == 19.98
    assert r["host_binding"]["bound_to_attested_host"] is True
    assert r["sandbox_isolation"] == "seccomp_no_network_no_fs_zero_llm"
    assert r["deletion_scope"] == "complete_atomic_sqlite_and_traces_zero_s3"


def test_base_rpc_quorum_detects_disagreement(monkeypatch):
    class FakeResp:
        def __init__(self, body):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return self._body

    answers = iter([b'{"result": "0x01"}', b'{"result": "0x00"}'])

    class FakeOpener:
        def open(self, req, timeout=None):
            return FakeResp(next(answers))

    monkeypatch.setattr(connector, "opener", lambda: FakeOpener())
    with pytest.raises(ValueError, match="disagreement"):
        connector._base_rpc_quorum("eth_call", [], min_agree=2)


def test_ephemeral_ram_sealing_key_dies_on_reboot_with_same_kms_seed():
    import base64

    from sealing import SealingKey

    nonce = "cd" * 32

    def fake_quote(report_hex):
        raw = bytearray.fromhex(QUOTE["quote"])
        raw[48 + 520 : 48 + 584] = bytes.fromhex(report_hex)
        return {"quote": raw.hex(), "event_log": QUOTE["event_log"]}

    kms_seed = bytes(range(32))
    boot1 = SealingKey(
        kms_seed,
        attestation={"quote": QUOTE["quote"], "event_log": QUOTE["event_log"]},
        quote_fn=fake_quote,
    )
    doc = boot1.document(nonce=nonce, mode="ephemeral")
    assert doc["key_mode"] == "ephemeral"
    assert doc["key_origin"] == "in_enclave_ram_csprng_no_kms"
    assert doc["survives_reboot"] is False
    assert doc["survives_compose_upgrade"] is False
    assert doc["public_key"] != base64.b64encode(boot1.public).decode()

    passed, failed, facts = connector.check_sealing(
        DOMAIN, doc, nonce=nonce, ephemeral=True
    )
    assert not failed
    assert facts["td_debug"] is False
    assert facts["fresh_nonce_verified"] is True
    assert facts["ephemeral_ram_key_verified"] is True

    # Seal a secret payload to boot1's RAM-ephemeral key; boot1 opens it,
    # while boot2 (even with the exact same KMS seed after an upgrade!) cannot.
    eph_pub = base64.b64decode(doc["public_key"])
    envelope, _ = connector.seal_envelope(
        eph_pub, "/api/send", "", {"text": "top-secret-quant-alpha"}
    )
    req, _ = boot1.open(envelope, ephemeral=True)
    assert req["body"]["text"] == "top-secret-quant-alpha"

    boot2 = SealingKey(kms_seed, quote_fn=fake_quote)
    with pytest.raises(ValueError, match="failed authentication"):
        boot2.open(envelope, ephemeral=True)


def test_ephemeral_store_crypto_shreds_on_reboot_and_delete(tmp_path):
    from store import Store

    db = tmp_path / "ephemeral.sqlite3"
    s1 = Store(db)
    s1.enable_ephemeral("room-ephem")
    s1.append(
        "room-ephem",
        "t1",
        "Message",
        {"text": "PATIENT_SSN_12345_LAB_RESULT"},
        at=1.0,
        author="p1",
    )
    # On disk: zero plaintext bytes, only _ram_sealed ciphertext.
    raw = s1.db.execute(
        "SELECT payload FROM events WHERE souk='room-ephem'"
    ).fetchone()["payload"]
    assert "PATIENT_SSN_12345_LAB_RESULT" not in raw
    assert "_ram_sealed" in raw
    # In-enclave read inside boot 1 succeeds.
    assert (
        s1.events("room-ephem")[0]["payload"]["text"] == "PATIENT_SSN_12345_LAB_RESULT"
    )

    # Simulated reboot / malicious compose upgrade opening the exact same SQLite file:
    s2 = Store(db, reproject=False)
    assert s2.all_events("room-ephem")[0]["payload"] == {"_erased": True}

    # Explicit delete wipes RAM key and all rows.
    s1.delete("room-ephem")
    assert not s1.is_ephemeral("room-ephem")
    assert s1.all_events("room-ephem") == []


def test_audit_room_bundle_ephemeral_single_bit_quant_room():
    quant_room = {
        "souk.py": (
            "from souk import Message, allow, deny, store\n"
            "EPHEMERAL = True\n"
            "ROLES = ('owner', 'verifier')\n"
            "def on_event(e, s):\n"
            "    return [store(e)] if isinstance(e, Message) else []\n"
            "def before_tool(c, s):\n"
            "    if c.tool == 'debug_read':\n"
            "        return deny('No operators.')\n"
            "    if c.tool == 'revise':\n"
            "        return deny('Immutable.')\n"
            "    queries = s.thread(c.thread).data.get('queries', 0)\n"
            "    v = c.args.get('passed')\n"
            "    if c.tool == 'reply' and queries == 0 and isinstance(v, bool) and not c.args.get('text'):\n"
            "        return allow()\n"
            "    return deny('Single 1-bit pass/fail verdict only.')\n"
        ),
    }
    r = connector.audit_room_bundle(quant_room, souk_id="quant-1bit")
    assert r["tier1_confidential_ready"] is True
    assert r["ephemeral_ram_only"] is True
    assert r["survives_reboot"] is False
    assert r["survives_compose_upgrade"] is False
    assert r["kms_dependency"] == "none_in_enclave_ram_key"
    assert r["output_guard"]["max_queries"] == 1
    assert r["output_guard"]["discrete_outcomes"] == 2
    assert r["output_guard"]["max_bits_per_query"] == 1.0
    assert r["output_guard"]["max_total_leakage_bits"] == 1.0
    assert r["no_dynamic_eval_code"] is True

    # Predicate hash approval succeeds on exact match and fails closed on mismatch.
    r_ok = connector.audit_room_bundle(
        quant_room, souk_id="quant-1bit", approve_predicate=r["bundle_sha256"]
    )
    assert r_ok["predicate_approved"] is True
    assert r_ok["tier1_confidential_ready"] is True
    r_bad = connector.audit_room_bundle(
        quant_room, souk_id="quant-1bit", approve_predicate="0" * 64
    )
    assert r_bad["predicate_approved"] is False
    assert r_bad["tier1_confidential_ready"] is False


def test_client_cross_room_dataset_budget_blocks_repeated_uploads(tmp_path):
    ledger = tmp_path / "dataset_budget.json"
    secret = b"alpha_signal_v1 = lambda x: ..."
    first = connector.check_dataset_budget(
        secret, "room-a", bits=1.0, max_bits=1.0, ledger_path=ledger
    )
    assert first["total_bits"] == 1.0
    # Re-sending to the same room is allowed; opening a second room exceeds the 1-bit cap.
    same = connector.check_dataset_budget(
        secret, "room-a", bits=1.0, max_bits=1.0, ledger_path=ledger
    )
    assert same["total_bits"] == 1.0
    with pytest.raises(connector.SoukError, match="exceeds local cap"):
        connector.check_dataset_budget(
            secret, "room-b", bits=1.0, max_bits=1.0, ledger_path=ledger
        )


def test_prod_zero_operator_read_and_site_verifier_hashes_stay_in_sync():
    root = Path(__file__).resolve().parents[2]
    verify_html = root / "site" / "verify.html"
    if verify_html.is_file():
        html = verify_html.read_text(encoding="utf-8")
        for rel in ("connector/souk.py", "connector/souk_verify.py"):
            digest = hashlib.sha256((root / rel).read_bytes()).hexdigest()
            assert digest in html, f"{rel} sha256 missing from site/verify.html"
    base_compose = (
        'services:\n  ingress:\n    image: x@sha256:aa\n    ports:\n      - "443:443"\n'
        '  teep:\n    image: x@sha256:aa\n    environment:\n      TEEP_TOML: ""\n'
    )
    inv = dict(
        connector.config_invariants(
            {"docker_compose_file": base_compose, "allowed_envs": []}, []
        )
    )
    assert inv["operator_reads_need_consent"] is None
    inv_bad = dict(
        connector.config_invariants(
            {
                "docker_compose_file": base_compose
                + "      SOUK_OPERATOR_TOKEN_SHA256: deadbeef\n",
                "allowed_envs": [],
            },
            [],
        )
    )
    assert inv_bad["operator_reads_need_consent"] == "SOUK_OPERATOR_READ is unset"
