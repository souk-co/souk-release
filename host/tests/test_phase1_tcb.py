"""Tests for Phase 1 TCB hardening: safe pure stdlib in sandbox, hardware-bound
program attestation, dev RTMR0 recognition, and standalone souk_verify.py."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import struct
from pathlib import Path

import pytest
import sealing
from api import Host
from sandbox import Sandbox
from store import Store

ROOT = Path(__file__).resolve().parents[2]


def _fake_tdx_quote(report_data_hex: str, *, td_debug: bool = False) -> dict[str, str]:
    header = b"\x04\x00\x02\x00\x81\x00\x00\x00" + bytes(40)
    body = bytearray(584)
    attr = 0x10000001 if td_debug else 0x10000000
    body[120:128] = struct.pack("<Q", attr)
    body[520:584] = bytes.fromhex(report_data_hex)
    return {"quote": (header + bytes(body) + bytes(64)).hex(), "event_log": "[]"}


def test_sandbox_allows_pure_readonly_stdlib():
    sb = Sandbox(local_unconfined=True)
    src = """
import base64, decimal, hashlib, hmac, statistics
from souk import Message, allow, deny, reply

ROLES = ("member",)

def on_event(e, s):
    if isinstance(e, Message):
        h = hashlib.sha256(e.text.encode()).hexdigest()[:8]
        m = hmac.new(b"k", e.text.encode(), hashlib.sha256).hexdigest()[:8]
        b = base64.b64encode(b"ok").decode()
        avg = statistics.mean([1, 2, 3])
        d = str(decimal.Decimal("1.25") + decimal.Decimal("0.75"))
        return [reply(e.sender, f"{h}:{m}:{b}:{avg}:{d}")]
    return []

def before_tool(c, s):
    if c.tool == "revise":
        return deny("immutable")
    return allow()
"""
    from dataclasses import asdict

    from souk_sdk import Member, Message

    ev = dict(
        kind="Message",
        payload=asdict(
            Message(
                sender=Member(person="p1", roles=("member",), name="A", joined_at=1),
                text="hello",
                souk="s1",
                id=1,
                at=100,
            )
        ),
    )
    snap = {
        "members": {
            "p1": {"person": "p1", "roles": ["member"], "name": "A", "joined_at": 1}
        }
    }
    actions = sb.evaluate(src, "on_event", ev, snap)
    assert len(actions) == 1
    assert actions[0]["kind"] == "reply"
    text = (
        actions[0]["args"]["text"]
        if "args" in actions[0]
        else actions[0]["payload"]["text"]
    )
    assert text.startswith(hashlib.sha256(b"hello").hexdigest()[:8])
    assert text.endswith(":b2s=:2:2.00")


def test_sealing_program_attestation_binds_souk_bundle_and_nonce():
    seen_reports: list[str] = []

    def fake_quote(report: str) -> dict[str, str]:
        seen_reports.append(report)
        return _fake_tdx_quote(report)

    key = sealing.SealingKey(
        os.urandom(32), attestation={"app_compose": "{}"}, quote_fn=fake_quote
    )
    souk_py = "EPHEMERAL = True\n"
    bundle_sha = hashlib.sha256(souk_py.encode()).hexdigest()
    nonce = "ab" * 32
    doc = key.attest_program("souk-42", bundle_sha, nonce=nonce)
    expected = sealing.program_report_data("souk-42", bundle_sha, bytes.fromhex(nonce))
    assert doc["report_data"] == expected
    assert seen_reports == [expected]
    assert bytes.fromhex(str(doc["quote"]))[568:632].hex() == expected
    assert doc["nonce"] == nonce


def test_host_program_attestation_endpoint_for_listed_souk(tmp_path):
    store = Store(tmp_path / "host.db")
    key = sealing.SealingKey(
        os.urandom(32),
        attestation={"app_compose": "{}"},
        quote_fn=lambda r: _fake_tdx_quote(r),
    )
    host = Host(store, None, lambda _e: None, sandbox=Sandbox(local_unconfined=True))
    host.sealing = key
    try:
        creator = "person_test_creator"
        souk_py = (
            "from souk import Message, allow, deny, reply\n"
            "EPHEMERAL = True\n"
            "ROLES = ('member',)\n"
            "def on_event(e, s): return []\n"
            "def before_tool(c, s):\n"
            "    if c.tool in ('revise', 'delete', 'debug_read'): return deny('immutable')\n"
            "    return allow()\n"
        )
        created = host.create(
            creator,
            {
                "bundle": {"souk.py": souk_py, "guide.md": "hi"},
                "name": "Listed",
                "listed": True,
            },
        )
        nonce = "cd" * 32
        att = host.program_attestation(created["souk_id"], nonce=nonce)
        assert att["souk_id"] == created["souk_id"]
        assert att["bundle_sha256"] == hashlib.sha256(souk_py.encode()).hexdigest()
        assert att["souk_py"] == souk_py
        assert att["nonce"] == nonce
        with pytest.raises(LookupError):
            host.program_attestation("nonexistent", nonce=nonce)
    finally:
        host.close()


def test_standalone_souk_verify_module_parses_and_audits():
    spec = importlib.util.spec_from_file_location(
        "souk_verify", ROOT / "connector/souk_verify.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Verify standalone size stays minimal (< 400 LOC vs 3,500-LOC connector/souk.py)
    lines = (ROOT / "connector/souk_verify.py").read_text().splitlines()
    assert len(lines) < 400

    # Verify quote_fields detects DEBUG=1 vs DEBUG=0
    q_ok = _fake_tdx_quote("11" * 64, td_debug=False)["quote"]
    q_bad = _fake_tdx_quote("11" * 64, td_debug=True)["quote"]
    assert mod.quote_fields(q_ok)["td_debug"] is False
    assert mod.quote_fields(q_bad)["td_debug"] is True

    # Verify AST auditor
    audit = mod.audit_souk_py(
        "EPHEMERAL = True\nMAX_QUERIES = 1\nALLOWED_OUTCOMES = ('a', 'b')\n"
        "def before_tool(c, s):\n"
        "    if c.tool in ('revise', 'delete', 'debug_read'): return deny('no')\n"
    )
    assert audit["tier1_ready"] is True
    assert audit["max_total_leakage_bits"] == 1.0
