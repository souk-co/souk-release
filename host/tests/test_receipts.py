"""attest-proxy receipts: the host's port agrees with a receipt built by attest-proxy's own
functions (fixtures/attest_proxy_receipt.json), and each tampered copy fails its own check."""

import copy
import hashlib
import json
from pathlib import Path

import pytest
import receipts
from test_connector_drive import connector

FIXTURE = Path(__file__).parent / "fixtures/attest_proxy_receipt.json"
LIVE_BINDING = Path(__file__).parent / "fixtures/attest_proxy_witness_binding.json"
APP, TREE, COMPOSE = "ab" * 20, "12" * 20, "cd" * 32


@pytest.fixture
def bundle(monkeypatch):
    """The receipt, with Intel's verdict on its synthetic quotes supplied and its CVM pinned."""
    monkeypatch.setattr(receipts, "dcap", lambda raw: {"status": "UpToDate"})
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"app_ids": [APP]}))
    return json.loads(FIXTURE.read_text())


def test_a_whole_receipt_verifies_with_each_fact_apart(bundle):
    record = receipts.check(bundle, now=lambda: 7)
    assert record == dict(
        verified=True,
        commitments_ok=True,
        root_ok=True,
        report_data_ok=True,
        quote_ok=True,
        measurements="pinned",
        witness="known",
        witness_app_id=APP,
        witness_tree_hash=TREE,
        witness_compose_hash=COMPOSE,
        # Five leaves; the two the witness wrote itself are not model calls.
        calls=3,
        models_claimed=["claude-haiku-4-5-20251001"],
        failed=[],
        checked_at=7,
    )


def test_what_the_connector_sends_verifies_without_a_call_body(bundle, monkeypatch):
    monkeypatch.setenv("ATTEST_CVM", "http://127.0.0.1:9")
    sent = connector.attest_receipt(FIXTURE)
    assert "POST /v1/messages" not in json.dumps(sent) and "witness" not in sent
    record = receipts.check(sent)
    assert record["verified"] and record["calls"] == 3
    assert record["witness_tree_hash"] is None


def changed_call(b):
    b["calls"][2]["request_redacted"] += " and more"


def swapped_commitment(b):
    b["calls"][2]["commitment"] = b["calls"][1]["commitment"]


def changed_count(b):
    b["call_count"] = 4


def other_session(b):
    raw = bytearray.fromhex(b["quote"]["quote"])
    raw[568] ^= 1
    b["quote"]["quote"] = raw.hex()


def dropped_beacon(b):
    b["beacons"].pop()


@pytest.mark.parametrize(
    "tamper, failed",
    [
        (changed_call, "commitments"),
        (swapped_commitment, "root"),
        (changed_count, "root"),
        (other_session, "report_data"),
        (dropped_beacon, "report_data"),
    ],
)
def test_a_tampered_receipt_fails_its_check(bundle, tamper, failed):
    tamper(bundle)
    record = receipts.check(bundle)
    assert not record["verified"] and failed in record["failed"]


def test_a_partial_disclosure_proves_each_call_it_lists(bundle):
    # attest.py show --none: the count and tree root, no call. Nothing is recomputed from
    # commitments, and every leaf counts as a model call.
    none = bundle | {"calls": []}
    record = receipts.check(none)
    assert record["verified"] and record["calls"] == 5
    assert record["commitments_ok"].startswith("not checked here")
    one = bundle | {"calls": [bundle["calls"][3]]}
    assert receipts.check(one)["verified"]
    forged = copy.deepcopy(one)
    forged["calls"][0]["index"] = 2
    assert "commitments" in receipts.check(forged)["failed"]


def test_verified_needs_the_quote_checked_and_the_witness_named(bundle, monkeypatch):
    whole = bundle | {}
    # Unpinned, any CVM on the same base image would pass: the witness has to be listed.
    monkeypatch.delenv("SOUK_ATTEST_PROXY")
    assert receipts.check(whole)["failed"] == ["witness unknown"]
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"tree_hashes": [TREE]}))
    assert receipts.check(whole)["verified"]
    # A standalone witness is named by its compose hash, the same on every replica and self-host.
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"compose_hashes": [COMPOSE]}))
    assert receipts.check(whole)["verified"]
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"compose_hashes": ["ef" * 32]}))
    assert receipts.check(whole)["failed"] == ["witness unknown"]
    # A binding from another CVM names no tree.
    other = copy.deepcopy(whole)
    raw = bytearray.fromhex(other["witness"]["binding"]["binding_quote"]["quote"])
    raw[184] ^= 1
    other["witness"]["binding"]["binding_quote"]["quote"] = raw.hex()
    assert receipts.check(other)["witness_tree_hash"] is None
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"app_ids": [APP], "bases": []}))
    assert receipts.check(whole)["failed"] == ["measurements unknown"]

    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"app_ids": [APP]}))
    monkeypatch.setattr(receipts, "dcap", lambda raw: {"error": "bad signature"})
    record = receipts.check(whole)
    assert record["quote_ok"] is False and "quote: bad signature" in record["failed"]
    monkeypatch.setattr(receipts, "dcap", lambda raw: {"status": "OutOfDate"})
    assert receipts.check(whole)["quote_ok"] is False
    # No verifier in this environment: every other fact still stands, and it says why.
    monkeypatch.undo()
    monkeypatch.delenv("SOUK_ATTESTATION_PYTHON", raising=False)
    record = receipts.check(whole)
    assert not record["verified"] and record["report_data_ok"] and record["root_ok"]
    assert record["quote_ok"].startswith("not checked here: SOUK_ATTESTATION_PYTHON")


def test_the_live_witness_binding_names_the_pinned_tree(monkeypatch):
    # What the pinned witness served on 2026-11-19; its quote verified by dcap-qvl that day.
    monkeypatch.setattr(receipts, "dcap", lambda raw: {"status": "UpToDate"})
    binding = json.loads(LIVE_BINDING.read_text())["binding"]
    pin = receipts.PIN
    measured, _, events, _, _ = receipts.read_quote(binding["binding_quote"], pin)
    assert events["app-id"] == "3ab6b2ac28625aaaff0943cb4fd0cf13227760e1"
    tree = receipts.bound_tree(binding, measured, events["app-id"], pin)
    assert tree == "0a0da5cf6df34447edfa6dbc523372dc47fb542e"
    other = copy.deepcopy(binding)
    other["preimage"]["tree_hash"] = "1" + tree[1:]
    assert receipts.bound_tree(other, measured, events["app-id"], pin) is None


def test_anything_else_given_as_a_receipt_is_unverified_not_an_error():
    record = receipts.check({"proxy": "attest-proxy", "quote": "abc"})
    assert not record["verified"] and "unreadable receipt" in record["failed"][0]


def test_a_later_event_cannot_rename_the_cvm(bundle):
    # Any app can extend RTMR3, so another CVM could log the listed app ID after its own.
    log = json.loads(bundle["quote"]["event_log"])
    log = [log[0] | {"digest": "", "event_payload": "ee" * 20}, *log[1:], log[0]]
    rtmr3 = bytes(48)
    for e in log:
        digest = (
            bytes.fromhex(e["digest"])
            or hashlib.sha384(
                e["event_type"].to_bytes(4, "little")
                + f":{e['event']}:".encode()
                + bytes.fromhex(e["event_payload"])
            ).digest()
        )
        rtmr3 = hashlib.sha384(rtmr3 + digest).digest()
    raw = bytearray.fromhex(bundle["quote"]["quote"])
    raw[520:568] = rtmr3
    bundle["quote"] = {"quote": raw.hex(), "event_log": json.dumps(log)}
    record = receipts.check(bundle)
    assert record["witness_app_id"] == "ee" * 20 and record["witness"] == "unknown"


def test_a_payload_cannot_be_swapped_under_its_digest(bundle, monkeypatch):
    # Another app's CVM keeps its real digests but names the pinned compose in the payload.
    monkeypatch.setenv("SOUK_ATTEST_PROXY", json.dumps({"compose_hashes": ["ef" * 32]}))
    log = json.loads(bundle["quote"]["event_log"])
    log[1]["event_payload"] = "ef" * 32
    bundle["quote"] = bundle["quote"] | {"event_log": json.dumps(log)}
    record = receipts.check(bundle)
    assert record["witness_compose_hash"] is None and record["witness"] == "unknown"
