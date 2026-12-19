"""attest-proxy receipts for driven runs, checked when a driver finishes (docs/drive-the-amin.md).

A receipt says a TDX-hosted witness relayed a session's model calls: each call is a commitment,
the commitments are leaves of an RFC 6962 Merkle tree, the session root hashes the session's
metadata, the tree root and the leaf count, and the witness's quote carries that root (or its
drand-anchored hash) as report_data. `check` ports attest-proxy's `attest.py check` and
`verify-quote` and returns each fact apart; nothing here refuses a run.
Run as a script in the attestation environment, it verifies one quote with dcap-qvl.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

# Leaves the witness writes itself; anything not shown to be one counts as a model call.
MARKER_HOSTS = ("edge-tee.thread", "edge-tee.checker")
# What a witness must measure, replaced key by key from SOUK_ATTEST_PROXY (measured metadata).
# bases: the dstack 0.5.8 image, from attest-proxy's measurements.json. Every CVM on that image
# measures the same, so a receipt also needs its witness named: the CVM's app ID, which its
# quote measures, the witness's source tree, which its tee-daemon binds into a quote, or the
# compose hash its quote measures, which names a standalone witness on any host that runs it.
PIN = {
    "tcb": ["UpToDate"],
    "bases": [
        {
            "mrtd": "f06dfda6dce1cf904d4e2bab1dc370634cf95cefa2ceb2de2eee127c9382698090d7a4a13e14c536ec6c9c3c8fa87077",
            "rtmr0": "027b610ab0555482f8a3868524093bdf3cdbe2539f81dfeeb886864654cb2fe3422f7fc36d4bab6fa46683aad11d1ba7",
            "rtmr1": "b598fde9491427341bc4683b75d10d3e36770af3a36a6954d8b6b7b22aa66358f13e1f172e51b7d6e6710d99a8d8532f",
            "rtmr2": "9284cde236231d5ddace01104a440fd504df5182a2ad1ac3d2138b80c6a7864bd2c30f69041d8264217f3d24541580cf",
        }
    ],
    "app_ids": [],
    "tree_hashes": [],
    "compose_hashes": [],
}
# Offsets in a TDX v4 quote: a 48-byte header, then the TD report.
REGISTERS = {"mrtd": 184, "rtmr0": 376, "rtmr1": 424, "rtmr2": 472, "rtmr3": 520}
UNCHECKED = "not checked here: "


def sha(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    if len(leaves) == 1:
        return sha(b"\x00", leaves[0])
    k = split(len(leaves))
    return sha(b"\x01", merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def root_from(leaf: bytes, index: int, count: int, proof: Iterable[bytes]) -> bytes:
    """The tree root one commitment and its inclusion proof give; siblings come innermost first,
    and a proof with too few or too many is refused."""
    if not 0 <= index < count:
        raise ValueError(f"leaf index {index} outside the tree")
    siblings = iter(proof)

    def climb(size: int, at: int) -> bytes:
        if size == 1:
            return sha(b"\x00", leaf)
        k = split(size)
        if at < k:
            left = climb(k, at)
            return sha(b"\x01", left, next(siblings))
        right = climb(size - k, at - k)
        return sha(b"\x01", next(siblings), right)

    try:
        root = climb(count, index)
    except StopIteration:
        raise ValueError("inclusion proof shorter than the tree") from None
    if next(siblings, None) is not None:
        raise ValueError("inclusion proof longer than the tree")
    return root


def session_root(meta: bytes, tree_root: bytes, count: int) -> bytes:
    return sha(
        b"zktls-root-v2\x00",
        sha(b"zktls-session-v2\x00", meta),
        tree_root,
        count.to_bytes(4, "big"),
    )


def report_data(root: bytes, beacons: Sequence[Mapping[str, Any]]) -> bytes:
    """What the quote carries: the root, or its hash with the first (and last) drand sample."""
    tags = [f"{b['source']}:{b['round']}:{b['randomness']}".encode() for b in beacons]
    if not tags:
        return root
    if len(tags) == 1:
        return sha(b"zktls-anchor-v1\x00", root, tags[0])
    return sha(b"zktls-anchor-v2\x00", root, tags[0], b"\x00", tags[-1])


def content_matches(call: Mapping[str, Any]) -> bool:
    return (
        sha(
            b"zktls-v1\x00",
            call.get("host", "api.anthropic.com").encode(),
            b"\x00",
            call["request_redacted"].encode("latin-1"),
            b"\x00",
            base64.b64decode(call["response_b64"]),
        ).hex()
        == call["commitment"]
    )


def dcap(raw: bytes) -> dict[str, Any]:
    """Intel's verdict on a quote from dcap-qvl, which the image carries in its attestation
    environment: {"status", "advisory_ids"}, {"error"} for a quote that fails, or {"unchecked"}."""
    python = os.environ.get("SOUK_ATTESTATION_PYTHON")
    if not python:
        return {"unchecked": "SOUK_ATTESTATION_PYTHON is unset, so no quote verifier"}
    try:
        done = subprocess.run(
            [python, "-I", __file__],
            input=raw.hex(),
            capture_output=True,
            text=True,
            timeout=120,
            env={},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"unchecked": f"the quote verifier did not run: {error}"}
    if done.returncode:
        return {"unchecked": f"the quote verifier failed: {done.stderr.strip()[-500:]}"}
    return json.loads(done.stdout)


def read_quote(
    evidence: Mapping[str, Any], pin: Mapping[str, Any]
) -> tuple[dict[str, str], bytes, dict[str, str], bool | None, str]:
    """A dstack quote's registers, report_data and measured boot events, and whether it verified:
    True, False, or None when no verifier ran, with the reason."""
    raw = bytes.fromhex(evidence["quote"])
    if len(raw) < 632 or raw[:2] != b"\x04\x00" or raw[4:8] != b"\x81\x00\x00\x00":
        raise ValueError("a TDX v4 quote is required")
    measured = {k: raw[o : o + 48].hex() for k, o in REGISTERS.items()}
    # RTMR3 folds the boot events; a log that replays to it names the app the CVM runs.
    log = json.loads(evidence.get("event_log") or "[]")
    rtmr3 = bytes(48)
    events: dict[str, str] = {}
    for e in log:
        if e.get("imr") == 3:
            payload = e.get("event_payload") or ""
            # Recomputed, never taken from the log, so a payload cannot be swapped under its digest.
            digest = hashlib.sha384(
                int(e["event_type"]).to_bytes(4, "little")
                + f":{e['event']}:".encode()
                + bytes.fromhex(payload)
            ).digest()
            rtmr3 = hashlib.sha384(rtmr3 + digest).digest()
            # dstack names the app at boot; an app can extend RTMR3 later, so the first wins.
            events.setdefault(e.get("event"), payload)
    if rtmr3.hex() != measured["rtmr3"]:
        events = {}
    verdict = dcap(raw)
    if "unchecked" in verdict:
        ok, why = None, verdict["unchecked"]
    elif "error" in verdict:
        ok, why = False, verdict["error"]
    elif raw[168] & 1:
        ok, why = False, "a debug TD"
    elif verdict["status"] not in pin["tcb"]:
        ok, why = False, f"TCB status {verdict['status']}"
    else:
        ok, why = True, verdict["status"]
    return measured, raw[568:632], events, ok, why


def bound_tree(
    binding: Mapping[str, Any],
    measured: Mapping[str, str],
    app_id: str | None,
    pin: Mapping[str, Any],
) -> str | None:
    """The witness source tree its tee-daemon vouches for: a quote from the same CVM whose
    report_data hashes the app's name, tree and key. None unless every part holds.
    The binding is tee-daemon's app-attest v2, as the live witness serves it (2026-11-19): a
    16-byte tag, then the first 48 bytes of the hash. attest.py at 5a4b1fe still checks v1."""
    preimage = binding["preimage"]

    def part(key: str) -> bytes:
        return bytes.fromhex(preimage[key].removeprefix("0x"))

    expected = (
        b"tee-daemon-bind1"
        + hashlib.sha512(
            b"tee-daemon/app-attest/v2"
            + part("app_id")
            + preimage["name"].encode()
            + part("tree_hash")
            + part("app_pubkey")
        ).digest()[:48]
    )
    vouched, data, events, ok, _ = read_quote(binding["binding_quote"], pin)
    same_cvm = all(
        vouched[k] == measured[k] for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2")
    )
    named = app_id and events.get("app-id") == app_id == part("app_id").hex()
    if ok is True and same_cvm and named and data == expected:
        return preimage["tree_hash"].removeprefix("0x")
    return None


def examine(bundle: Any, record: dict[str, Any], pin: Mapping[str, Any]) -> None:
    calls, count = bundle["calls"], bundle["call_count"]
    commitments = [bytes.fromhex(c["commitment"]) for c in calls]
    shown = [c for c in calls if "request_redacted" in c]
    matching = all(content_matches(c) for c in shown)
    indices = [c.get("index", c.get("n", 0) - 1) for c in calls]
    if len(calls) == count and indices == list(range(count)):
        tree = merkle_root(commitments) if commitments else bytes(32)
        included = True
    else:
        # A partial disclosure: each call it lists proves its place under the stated tree root.
        tree = bytes.fromhex(bundle["merkle_root"])
        included = all(
            root_from(leaf, c["index"], count, map(bytes.fromhex, c["inclusion_proof"]))
            == tree
            for leaf, c in zip(commitments, calls)
        )
    if not calls:
        record["commitments_ok"] = UNCHECKED + "the receipt lists no call"
    else:
        record["commitments_ok"] = matching and included
    markers = [c for c in shown if c.get("host") in MARKER_HOSTS]
    record["calls"] = count - len(markers) if matching and included else None
    # The witness's own figures as the receipt carries them, outside every commitment.
    models: set[str] = set()
    for c in calls:
        usage: Mapping[str, Any] = c.get("usage") or {}
        for m in usage.get("models") or ():
            models.add(m)
    record["models_claimed"] = sorted(models)
    root = session_root(base64.b64decode(bundle["session_meta_b64"]), tree, count)
    record["root_ok"] = root.hex() == bundle["session_root"]

    if not bundle.get("quote"):
        record["quote_ok"] = False
        record["failed"].append(f"quote: none ({bundle.get('quote_error')})")
        return
    measured, data, events, ok, why = read_quote(bundle["quote"], pin)
    beacons = bundle.get("beacons") or [b for b in [bundle.get("beacon")] if b]
    record["report_data_ok"] = data == report_data(root, beacons).ljust(64, b"\x00")
    record["quote_ok"] = UNCHECKED + why if ok is None else ok
    if ok is not True:
        record["failed"].append(f"quote: {record['quote_ok'] or why}")
    if any(all(measured[k] == v for k, v in base.items()) for base in pin["bases"]):
        record["measurements"] = "pinned"
    record["witness_app_id"] = events.get("app-id")
    record["witness_compose_hash"] = events.get("compose-hash")
    try:
        record["witness_tree_hash"] = bound_tree(
            bundle["witness"]["binding"], measured, events.get("app-id"), pin
        )
    except (LookupError, TypeError, ValueError, AttributeError):
        pass  # no binding, or one that names no tree: the app ID may still be listed
    if (
        record["witness_app_id"] in pin["app_ids"]
        or record["witness_tree_hash"] in pin["tree_hashes"]
        or record["witness_compose_hash"] in pin["compose_hashes"]
    ):
        record["witness"] = "known"


def check(bundle: object, now: object = time.time) -> dict[str, object]:
    """Every fact a receipt supports, each on its own; `verified` only when all of them hold and
    the quote itself was verified. `failed` names what stands in the way."""
    clock = now if callable(now) else time.time
    failed: list[str] = []
    record: dict[str, object] = dict(
        verified=False,
        commitments_ok=False,
        root_ok=False,
        report_data_ok=False,
        quote_ok=UNCHECKED + "the receipt could not be read",
        measurements="unknown",
        witness="unknown",
        witness_app_id=None,
        witness_tree_hash=None,
        witness_compose_hash=None,
        calls=None,
        models_claimed=[],
        failed=failed,
        checked_at=clock(),
    )
    pin = PIN | json.loads(os.environ.get("SOUK_ATTEST_PROXY") or "{}")
    try:
        examine(bundle, record, pin)
    except (
        LookupError,
        TypeError,
        ValueError,
        AttributeError,
        ArithmeticError,
    ) as error:
        failed.append(f"unreadable receipt: {type(error).__name__}: {error}")
    for fact in ("commitments_ok", "root_ok", "report_data_ok"):
        if record[fact] is False:
            failed.append(fact.removesuffix("_ok"))
    for fact, wanted in (("measurements", "pinned"), ("witness", "known")):
        if record[fact] != wanted:
            failed.append(f"{fact} {record[fact]}")
    record["verified"] = not failed
    return record


if __name__ == "__main__":
    import asyncio
    import importlib

    dcap_qvl: Any = importlib.import_module("dcap_qvl")

    quote = bytes.fromhex(sys.stdin.read())

    async def collateral() -> Any:
        return await dcap_qvl.get_collateral(dcap_qvl.PHALA_PCCS_URL, quote)

    try:
        dcap_qvl.parse_quote(quote)
        try:
            fetched = asyncio.run(collateral())
        except Exception as error:
            raise SystemExit(f"no collateral: {error}") from None
        report = dcap_qvl.verify(quote, fetched, int(time.time()))
        print(json.dumps(dict(status=report.status, advisory_ids=report.advisory_ids)))
    except ValueError as error:
        print(json.dumps(dict(error=str(error))))
