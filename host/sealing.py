"""Sealed requests: members' calls encrypted to a key only this enclave holds (ADR 0019 item 7).

The host derives an X25519 key from dstack KMS, and its quote's report_data commits to the public
half. The connector checks that quote, then seals each request to the key with RFC 9180 HPKE (base
mode, X25519 / HKDF-SHA256 / ChaCha20Poly1305) and reads the answer sealed under a key exported
from the same context. A proxy that terminates TLS carries only ciphertext it can't read or change.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import threading
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, cast

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.DH import (
    import_x25519_private_key,
    import_x25519_public_key,
    key_agreement,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from shapes import SealedRequest

DSTACK = "/var/run/dstack.sock"
INFO = b"souk-sealed/v1"
REPORT_TAG = b"souk-sealing/v1\0"
EPHEMERAL_REPORT_TAG = b"souk-sealing-ephemeral/v1\0"
PROGRAM_REPORT_TAG = b"souk-program/v1\0"
RESPONSE = b"souk-sealed/v1 response"
KEM = b"KEM\x00\x20"
SUITE = b"HPKE\x00\x20\x00\x01\x00\x03"
# A request older or newer than this is refused; a nonce is remembered for twice as long.
WINDOW = 300
FRESH_QUOTE_LIMIT = 30
FRESH_QUOTE_WINDOW = 60.0


def extract(salt: bytes, suite: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.digest(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, "sha256")


def expand(prk: bytes, suite: bytes, label: bytes, info: bytes, length: int) -> bytes:
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out = block = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha256")
        out += block
    return out[:length]


def schedule(
    dh: bytes, enc: bytes, recipient: bytes, info: bytes = INFO
) -> tuple[bytes, bytes, bytes]:
    """HPKE base-mode key, base nonce and exporter secret for one encapsulation."""
    eae = extract(b"", KEM, b"eae_prk", dh)
    shared = expand(eae, KEM, b"shared_secret", enc + recipient, 32)
    context = (
        b"\x00"
        + extract(b"", SUITE, b"psk_id_hash", b"")
        + extract(b"", SUITE, b"info_hash", info)
    )
    secret = extract(shared, SUITE, b"secret", b"")
    return (
        expand(secret, SUITE, b"key", context, 32),
        expand(secret, SUITE, b"base_nonce", context, 12),
        expand(secret, SUITE, b"exp", context, 32),
    )


def report_data(public: bytes, nonce: bytes = b"", *, ephemeral: bool = False) -> str:
    if nonce and len(nonce) != 32:
        raise ValueError("freshness nonce must be 32 bytes")
    tag = EPHEMERAL_REPORT_TAG if ephemeral else REPORT_TAG
    tail = nonce.hex() if nonce else "00" * 32
    return hashlib.sha256(tag + public).hexdigest() + tail


def program_report_data(souk_id: str, bundle_sha256: str, nonce: bytes = b"") -> str:
    """64-byte hardware TDX report_data committing directly to (souk_id, bundle_sha256, nonce)."""
    if nonce and len(nonce) != 32:
        raise ValueError("freshness nonce must be 32 bytes")
    digest_bytes = bytes.fromhex(bundle_sha256)
    if len(digest_bytes) != 32:
        raise ValueError("bundle_sha256 must be 64 hex characters")
    tail = nonce.hex() if nonce else "00" * 32
    return (
        hashlib.sha256(
            PROGRAM_REPORT_TAG + souk_id.encode("utf-8") + b"\0" + digest_bytes
        ).hexdigest()
        + tail
    )


class Dstack(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(DSTACK)


def dstack(method: str, body: Mapping[str, object]) -> dict[str, Any]:
    connection = Dstack("localhost", timeout=30)
    try:
        connection.request(
            "POST", "/" + method, json.dumps(body), {"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"dstack {method}: HTTP {response.status} {raw[:200]!r}")
        return json.loads(raw)
    finally:
        connection.close()


def dstack_key_seed(path: str, algorithm: str = "ed25519") -> bytes:
    seed = dstack("GetKey", {"path": path, "algorithm": algorithm})
    raw = bytes.fromhex(seed["key"].removeprefix("0x"))
    if len(raw) != 32:
        raise ValueError("dstack GetKey returned a key that is not 32 bytes")
    return raw


def dstack_quote(report: str) -> dict[str, Any]:
    quote = dstack("GetQuote", {"report_data": report})
    # The TD report body starts 48 bytes in; its report_data is at 520..584.
    if bytes.fromhex(quote["quote"])[568:632].hex() != report:
        raise ValueError("dstack GetQuote returned a quote over other report_data")
    return quote


class SealingKey:
    def __init__(
        self,
        private: bytes,
        attestation: dict[str, object] | None = None,
        quote_fn: "Callable[[str], dict[str, Any]] | None" = None,
    ) -> None:
        self.private = import_x25519_private_key(private)
        self.public = self.private.public_key().export_key(format="raw")
        # Per-boot RAM-only X25519 key: never derived from KMS, never persisted, wiped on reboot/upgrade.
        self.ephemeral_private = import_x25519_private_key(os.urandom(32))
        self.ephemeral_public = self.ephemeral_private.public_key().export_key(
            format="raw"
        )
        self.attestation = attestation
        self._quote_fn = quote_fn
        # The seen envelopes live in memory, so one sent before a restart is refused, not run again.
        self.started = time.time()
        self.seen: dict[bytes, float] = {}
        self._fresh_times: list[float] = []
        self.lock = threading.Lock()

    @classmethod
    def from_dstack(cls) -> "SealingKey":
        """The enclave's key: the same for every CVM of this app, so a restart keeps it."""
        key = cls(dstack_key_seed("souk/sealing/v1"), quote_fn=dstack_quote)
        quote = dstack_quote(report_data(key.public))
        # The compose the quote's RTMR3 measures, which a member hashes to check its images.
        compose = json.loads(dstack("Info", {})["tcb_info"])["app_compose"]
        key.attestation = {
            "quote": quote["quote"],
            "event_log": quote["event_log"],
            "app_compose": compose,
        }
        return key

    def document(
        self, nonce: str | None = None, *, mode: str = "persistent"
    ) -> "Mapping[str, object]":
        """GET /api/sealing: the public key and the quote that binds it.
        When `mode="ephemeral"`, returns a fresh quote bound to the per-boot in-RAM
        X25519 key (generated via os.urandom, never derived from KMS, destroyed on any
        reboot or compose upgrade). When `nonce` (64 lowercase hex chars) is given,
        binds it live in report_data."""
        if mode not in {"persistent", "ephemeral"}:
            raise ValueError("mode must be 'persistent' or 'ephemeral'")
        is_ephemeral = mode == "ephemeral"
        pub = self.ephemeral_public if is_ephemeral else self.public
        base: dict[str, object] = {
            "public_key": base64.b64encode(pub).decode(),
            "key_mode": mode,
            "key_origin": (
                "in_enclave_ram_csprng_no_kms" if is_ephemeral else "dstack_kms_app_id"
            ),
            "survives_reboot": not is_ephemeral,
            "survives_compose_upgrade": not is_ephemeral,
            "ephemeral_supported": True,
        } | dict(self.attestation or {})
        if not nonce and not is_ephemeral:
            return base
        if self._quote_fn is None:
            if is_ephemeral:
                raise ValueError("ephemeral quotes require a live TDX quote source")
            return base
        raw_nonce = b""
        if nonce:
            try:
                raw_nonce = bytes.fromhex(nonce)
            except ValueError:
                raise ValueError("nonce must be 64 hex characters") from None
            if len(raw_nonce) != 32 or nonce != raw_nonce.hex():
                raise ValueError("nonce must be 64 lowercase hex characters")
        now = time.monotonic()
        with self.lock:
            self._fresh_times = [
                t for t in self._fresh_times if now - t < FRESH_QUOTE_WINDOW
            ]
            if len(self._fresh_times) >= FRESH_QUOTE_LIMIT:
                raise RuntimeError("fresh quote rate limit exceeded; retry shortly")
            self._fresh_times.append(now)
        quote = self._quote_fn(report_data(pub, raw_nonce, ephemeral=is_ephemeral))
        extra: dict[str, object] = {
            "quote": quote["quote"],
            "event_log": quote["event_log"],
        }
        if nonce:
            extra["nonce"] = nonce
        return base | extra

    def attest_program(
        self, souk_id: str, bundle_sha256: str, nonce: str | None = None
    ) -> "Mapping[str, object]":
        """Produce a hardware TDX quote whose report_data cryptographically binds
        (souk_id, bundle_sha256, nonce), closing the gap between /api/program and RTMR3."""
        if self._quote_fn is None:
            raise ValueError("program attestation requires a live TDX quote source")
        raw_nonce = b""
        if nonce:
            try:
                raw_nonce = bytes.fromhex(nonce)
            except ValueError:
                raise ValueError("nonce must be 64 hex characters") from None
            if len(raw_nonce) != 32 or nonce != raw_nonce.hex():
                raise ValueError("nonce must be 64 lowercase hex characters")
        now = time.monotonic()
        with self.lock:
            self._fresh_times = [
                t for t in self._fresh_times if now - t < FRESH_QUOTE_WINDOW
            ]
            if len(self._fresh_times) >= FRESH_QUOTE_LIMIT:
                raise RuntimeError("fresh quote rate limit exceeded; retry shortly")
            self._fresh_times.append(now)
        report = program_report_data(souk_id, bundle_sha256, raw_nonce)
        quote = self._quote_fn(report)
        out: dict[str, object] = {
            "souk_id": souk_id,
            "bundle_sha256": bundle_sha256,
            "report_data": report,
            "quote": quote["quote"],
            "event_log": quote["event_log"],
        }
        if self.attestation and "app_compose" in self.attestation:
            out["app_compose"] = self.attestation["app_compose"]
        if nonce:
            out["nonce"] = nonce
        return out

    def open(
        self, envelope: str, now: float | None = None, *, ephemeral: bool = False
    ) -> "tuple[SealedRequest, Callable[[object], str]]":
        """The request inside an envelope, and a function that seals the answer to its sender.
        Raises ValueError for an envelope this key didn't seal, or one seen before."""
        priv = self.ephemeral_private if ephemeral else self.private
        pub = self.ephemeral_public if ephemeral else self.public
        wire = base64.b64decode(envelope, validate=True)
        if len(wire) < 48:
            raise ValueError("sealed request too short")
        enc = wire[:32]
        dh = cast(
            bytes,
            key_agreement(
                static_priv=priv,
                static_pub=import_x25519_public_key(enc),
                kdf=lambda shared: shared,
            ),
        )
        key, nonce, exporter = schedule(dh, enc, pub)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        try:
            plaintext = cipher.decrypt_and_verify(wire[32:-16], wire[-16:])
        except ValueError:
            raise ValueError("sealed request failed authentication") from None
        request = json.loads(plaintext)
        if not isinstance(request.get("path"), str) or not isinstance(
            request.get("authorization") or "", str
        ):
            raise ValueError("sealed request needs a string path and authorization")
        now = time.time() if now is None else now
        if not abs(now - request["sent_at"]) <= WINDOW:
            raise ValueError("sealed request is stale; check this machine's clock")
        if request["sent_at"] < self.started:
            raise ValueError(
                "sealed request was sent before this host started; send it again"
            )
        with self.lock:
            # Entries go in in expiry order, so the expired ones are at the front.
            while self.seen and next(iter(self.seen.values())) <= now:
                del self.seen[next(iter(self.seen))]
            if enc in self.seen:
                raise ValueError("sealed request was already received")
            self.seen[enc] = now + 2 * WINDOW
        reply = expand(exporter, SUITE, b"sec", RESPONSE, 32)

        def seal(answer: object) -> str:
            nonce = os.urandom(12)
            cipher = ChaCha20_Poly1305.new(key=reply, nonce=nonce)
            sealed, tag = cipher.encrypt_and_digest(json.dumps(answer).encode())
            return base64.b64encode(nonce + sealed + tag).decode()

        return request, seal
