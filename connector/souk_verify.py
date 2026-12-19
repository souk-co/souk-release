#!/usr/bin/env python3
"""souk-verify: minimal, auditable standalone verifier for Souk TDX enclaves.

Zero CLI/OAuth/MCP bloat (~270 LOC, stdlib + optional dcap-qvl). Designed so
external humans and AI agents can read the entire verifier in seconds before
trusting any Souk enclave or room program.

Usage:
  python3 souk_verify.py host https://app.souk.network [--ephemeral]
  python3 souk_verify.py program https://app.souk.network <souk_id>
"""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import json
import math
import os
import struct
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

SEALING_TAG = b"souk-sealing/v1\0"
EPHEMERAL_SEALING_TAG = b"souk-sealing-ephemeral/v1\0"
PROGRAM_REPORT_TAG = b"souk-program/v1\0"

BASE_RPCS = (
    "https://base-rpc.publicnode.com",
    "https://mainnet.base.org",
    "https://1rpc.io/base",
)
ENCLAVES = {
    "app.souk.network": (
        "1094cd9038c0c71247fc3f81e138415aeeef6294",
        "0x55a07f257d07986026dd6e39488954c5acd2cd5d",
    ),
    "souk-staging.dstack.soc1024.com": (
        "53732c7f334a0bb807405d19eb72159a8900150d",
        "0x55a07f257d07986026dd6e39488954c5acd2cd5d",
    ),
    "souk-dev.dstack.soc1024.com": (
        "b428ccd203567871677cc869d2e14f4b9b4043b5",
        "0x55a07f257d07986026dd6e39488954c5acd2cd5d",
    ),
}
DSTACK_OS_IMAGES = {
    "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623": {
        "name": "dstack-0.6.5",
        "mrtd": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
        "rtmr1": "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
        "rtmr2": "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b",
        "rtmr0": {
            "027b610ab0555482f8a3868524093bdf3cdbe2539f81dfeeb886864654cb2fe3422f7fc36d4bab6fa46683aad11d1ba7": "tdx.medium",
            "68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96": "tdx.large",
            "fb14dc139f33d6fcf474bc8332cac001259fb31cfbcb6b34d4ceeb552a2c4466884a0cbde45ad98a05c5c060c23ad65a": "tdx.dev",
        },
    },
}


def quote_fields(quote_hex: str) -> dict[str, Any]:
    raw = bytes.fromhex(quote_hex)
    if len(raw) < 632 or raw[:2] != b"\x04\x00" or raw[4:8] != b"\x81\x00\x00\x00":
        raise ValueError("not an Intel TDX version 4 quote")
    body = raw[48:632]
    td_attr = struct.unpack("<Q", body[120:128])[0]
    return {
        "tee_tcb_svn": body[0:16].hex(),
        "mrseam": body[16:64].hex(),
        "td_attributes": hex(td_attr),
        "td_debug": bool(td_attr & 1),
        "sept_ve_disable": bool(td_attr & (1 << 28)),
        "mrtd": body[136:184].hex(),
        "rtmr": [body[328 + 48 * i : 376 + 48 * i].hex() for i in range(4)],
        "report_data": body[520:584].hex(),
    }


def replay_rtmr3(events: list[dict[str, Any]]) -> tuple[str, dict[str, str]]:
    rtmr, payloads = bytes(48), {}
    for ev in events:
        if int(ev["imr"]) != 3:
            continue
        digest = bytes.fromhex(ev["digest"])
        if int(ev["event_type"]) == 0x08000001:
            payload = bytes.fromhex(ev.get("event_payload", ""))
            content = (
                int(ev["event_type"]).to_bytes(4, "little")
                + b":"
                + ev["event"].encode()
                + b":"
                + payload
            )
            if hashlib.sha384(content).digest() != digest:
                raise ValueError(f"RTMR3 event {ev['event']} digest mismatch")
            payloads.setdefault(ev["event"], payload.hex())
        rtmr = hashlib.sha384(rtmr + digest).digest()
    return rtmr.hex(), payloads


def verify_dcap_qvl(quote_hex: str) -> tuple[bool | None, str]:
    try:
        import dcap_qvl  # type: ignore[import-not-found]
    except ImportError:
        return None, "dcap-qvl not installed (pip install dcap-qvl==0.7.1)"
    raw = bytes.fromhex(quote_hex)

    async def _fetch() -> Any:
        return await dcap_qvl.get_collateral(dcap_qvl.INTEL_PCS_URL, raw)

    try:
        collateral = asyncio.run(_fetch())
    except Exception as exc:
        return None, f"Intel PCS collateral unavailable: {exc}"
    try:
        status = dcap_qvl.verify(raw, collateral, int(time.time())).status
        return True, f"dcap-qvl verified locally (TCB {status})"
    except Exception as exc:
        return False, f"dcap-qvl verification failed: {exc}"


def _http_json(url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": "souk-verify/1.0"}
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def check_base_quorum(app_id: str, compose_hash: str) -> dict[str, Any]:
    calldata = "0x2f6622e5" + compose_hash.removeprefix("0x").zfill(64)
    allowed_votes: list[tuple[str, bool]] = []
    for rpc in BASE_RPCS:
        try:
            res = _http_json(
                rpc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "eth_call",
                    "params": [{"to": "0x" + app_id, "data": calldata}, "latest"],
                },
            )
            allowed_votes.append((rpc, int(res["result"], 16) == 1))
        except Exception:
            continue
    trues = [rpc for rpc, ok in allowed_votes if ok]
    falses = [rpc for rpc, ok in allowed_votes if not ok]
    return {
        "agreed_allowed": len(trues) >= 2,
        "agreed_denied": len(falses) >= 2,
        "votes": [{"rpc": r, "allowed": ok} for r, ok in allowed_votes],
    }


def audit_souk_py(source: str) -> dict[str, Any]:
    tree = ast.parse(source)
    ephemeral = False
    max_queries: int | None = None
    allowed_outcomes: list[Any] | None = None
    has_run = False
    has_dynamic = False
    denied: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if (
                        tgt.id == "EPHEMERAL"
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is True
                    ):
                        ephemeral = True
                    elif (
                        tgt.id == "MAX_QUERIES"
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, int)
                    ):
                        max_queries = node.value.value
                    elif tgt.id == "ALLOWED_OUTCOMES" and isinstance(
                        node.value, (ast.Tuple, ast.List)
                    ):
                        allowed_outcomes = [
                            e.value
                            for e in node.value.elts
                            if isinstance(e, ast.Constant)
                        ]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "run":
                has_run = True
            if node.func.id in ("eval", "exec", "compile", "__import__"):
                has_dynamic = True
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef) and fn.name == "before_tool":
            bt = ast.get_source_segment(source, fn) or ""
            for tool in ("revise", "delete", "debug_read"):
                if (f'"{tool}"' in bt or f"'{tool}'" in bt) and "deny(" in bt:
                    denied.add(tool)
    bits = (
        math.log2(len(allowed_outcomes)) * max_queries
        if allowed_outcomes and len(allowed_outcomes) >= 2 and max_queries
        else None
    )
    return {
        "bundle_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "ephemeral_ram_only": ephemeral,
        "uses_llm_run": has_run,
        "has_dynamic_eval": has_dynamic,
        "denied_lifecycle_tools": sorted(denied),
        "max_total_leakage_bits": bits,
        "tier1_ready": bool(
            ephemeral
            and not has_run
            and not has_dynamic
            and {"revise", "delete", "debug_read"} <= denied
        ),
    }


def verify_host(origin: str, *, ephemeral: bool = False) -> dict[str, Any]:
    origin = origin.rstrip("/")
    domain = urllib.parse.urlsplit(origin).hostname or ""
    nonce = os.urandom(32).hex()
    mode = "ephemeral" if ephemeral else "persistent"
    doc = _http_json(f"{origin}/api/sealing?mode={mode}&nonce={nonce}")
    fields = quote_fields(doc["quote"])
    rtmr3, payloads = replay_rtmr3(json.loads(doc["event_log"]))
    pub = base64.b64decode(doc["public_key"], validate=True)
    tag = EPHEMERAL_SEALING_TAG if ephemeral else SEALING_TAG
    expected_rd = hashlib.sha256(tag + pub).hexdigest() + nonce
    compose_sha = hashlib.sha256(doc["app_compose"].encode("utf-8")).hexdigest()
    measured_compose = payloads.get("compose-hash", "")
    app_id = payloads.get("app-id", "")
    os_hash = payloads.get("os-image-hash", "")

    failed: list[str] = []
    if fields["td_debug"]:
        failed.append("CRITICAL: hardware TD attributes have DEBUG=1")
    if fields["report_data"] != expected_rd:
        failed.append("report_data does not match sha256(tag || public_key) || nonce")
    if rtmr3 != fields["rtmr"][3]:
        failed.append("RTMR3 replay mismatch")
    if not measured_compose or compose_sha != measured_compose:
        failed.append("app_compose SHA-256 mismatch against measured compose-hash")
    if domain in ENCLAVES and app_id != ENCLAVES[domain][0]:
        failed.append(f"app_id {app_id} does not match published {ENCLAVES[domain][0]}")
    if os_hash in DSTACK_OS_IMAGES:
        spec = DSTACK_OS_IMAGES[os_hash]
        for idx, reg in ((None, "mrtd"), (1, "rtmr1"), (2, "rtmr2")):
            actual = fields["mrtd"] if idx is None else fields["rtmr"][idx]
            if actual != spec[reg]:
                failed.append(f"OS {reg.upper()} mismatch")
        if fields["rtmr"][0] not in spec["rtmr0"]:
            failed.append("OS RTMR0 profile unrecognized")

    qvl_ok, qvl_msg = verify_dcap_qvl(doc["quote"])
    if qvl_ok is False:
        failed.append(qvl_msg)
    quorum = (
        check_base_quorum(app_id, measured_compose)
        if (app_id and measured_compose)
        else None
    )
    if quorum and not quorum["agreed_allowed"]:
        failed.append("Base L2 2-of-3 RPC quorum did not confirm compose_hash allowed")

    return {
        "host": domain,
        "verified": len(failed) == 0 and qvl_ok is True,
        "td_debug": fields["td_debug"],
        "key_mode": doc.get("key_mode"),
        "ephemeral_ram_key_verified": bool(
            ephemeral and fields["report_data"] == expected_rd
        ),
        "fresh_nonce_verified": fields["report_data"].endswith(nonce),
        "intel_dcap": qvl_msg,
        "compose_hash": measured_compose,
        "app_id": app_id,
        "base_quorum": quorum,
        "failed": failed,
    }


def verify_program(origin: str, souk_id: str) -> dict[str, Any]:
    origin = origin.rstrip("/")
    nonce = os.urandom(32).hex()
    url = f"{origin}/api/program-attestation?souk_id={urllib.parse.quote(souk_id)}&nonce={nonce}"
    doc = _http_json(url)
    fields = quote_fields(doc["quote"])
    rtmr3, payloads = replay_rtmr3(json.loads(doc["event_log"]))
    souk_py: str = doc["souk_py"]
    actual_sha = hashlib.sha256(souk_py.encode("utf-8")).hexdigest()
    expected_rd = (
        hashlib.sha256(
            PROGRAM_REPORT_TAG
            + souk_id.encode("utf-8")
            + b"\0"
            + bytes.fromhex(actual_sha)
        ).hexdigest()
        + nonce
    )
    failed: list[str] = []
    if fields["td_debug"]:
        failed.append("CRITICAL: hardware TD attributes have DEBUG=1")
    if actual_sha != doc.get("bundle_sha256"):
        failed.append("souk.py SHA-256 does not match reported bundle_sha256")
    if fields["report_data"] != expected_rd:
        failed.append(
            "hardware quote report_data does not bind (souk_id, bundle_sha256, nonce)"
        )
    if rtmr3 != fields["rtmr"][3]:
        failed.append("RTMR3 replay mismatch")
    qvl_ok, qvl_msg = verify_dcap_qvl(doc["quote"])
    if qvl_ok is False:
        failed.append(qvl_msg)
    return {
        "souk_id": souk_id,
        "program_hardware_attested": len(failed) == 0 and qvl_ok is True,
        "td_debug": fields["td_debug"],
        "fresh_nonce_verified": fields["report_data"].endswith(nonce),
        "intel_dcap": qvl_msg,
        "compose_hash": payloads.get("compose-hash"),
        "audit": audit_souk_py(souk_py),
        "failed": failed,
    }


def main() -> None:
    args = sys.argv[1:]
    if len(args) >= 2 and args[0] == "host":
        ephemeral = "--ephemeral" in args[2:]
        out = verify_host(args[1], ephemeral=ephemeral)
    elif len(args) >= 3 and args[0] == "program":
        out = verify_program(args[1], args[2])
    else:
        print(
            "Usage:\n  souk_verify.py host <origin> [--ephemeral]\n  souk_verify.py program <origin> <souk_id>"
        )
        sys.exit(2)
    print(json.dumps(out, indent=2))
    sys.exit(0 if not out["failed"] else 1)


if __name__ == "__main__":
    main()
