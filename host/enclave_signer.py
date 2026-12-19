"""Universal per-Souk enclave signing primitives (host.pubkey & host.sign).

Persistent Souks derive keys deterministically from dstack KMS (/var/run/dstack.sock)
or, in dev/test outside dstack, HKDF-SHA256 over the host's session/credential secret.
Ephemeral Souks (EPHEMERAL = True) derive strictly from their volatile in-RAM CSPRNG
key (store.ram_key), never touching KMS or disk, so keys vanish on delete or reboot.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_account import Account
from eth_keys.datatypes import PrivateKey
from repin import is_dev_env

if TYPE_CHECKING:
    from store import Store

DSTACK_SOCKET = Path("/var/run/dstack.sock")
CURVES = ("secp256k1", "ed25519")
_KEY_NAME = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_HEX = re.compile(r"^(?:0x)?([0-9a-fA-F]+)$")
MAX_ED25519_MESSAGE_BYTES = 64 * 1024


class SignerUnavailable(ValueError):
    """Raised when the deployment cannot derive a permitted per-Souk signing key."""


def _validate_curve_and_key(curve: str, key_name: str) -> tuple[str, str]:
    if curve not in CURVES:
        raise ValueError(f"curve must be one of {', '.join(CURVES)}")
    if not _KEY_NAME.fullmatch(key_name):
        raise ValueError("key must be 1..64 characters of letters, digits, . _ or -")
    return curve, key_name


def _dstack_derive(path: str, algorithm: str) -> bytes:
    connection = http.client.HTTPConnection("dstack", timeout=2)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.settimeout(2)
    try:
        connection.sock.connect(str(DSTACK_SOCKET))
        connection.request(
            "POST",
            "/GetKey",
            json.dumps({"path": path, "purpose": "signing", "algorithm": algorithm}),
            {"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        raw = response.read(8193)
        if response.status != 200 or len(raw) > 8192:
            raise SignerUnavailable("dstack key derivation failed")
        parsed = cast("dict[str, object]", json.loads(raw))
        key_hex = str(parsed["key"]).removeprefix("0x")
        key = bytes.fromhex(key_hex)
        if len(key) < 32:
            raise SignerUnavailable("dstack returned short signing key")
        return key[:32]
    finally:
        connection.close()


def _hkdf_32(ikm: bytes, info: bytes) -> bytes:
    derived = HKDF(ikm, 32, b"", SHA256, context=info)
    assert isinstance(derived, bytes)
    return derived


def derive_private_key(
    store: Store, souk: str, *, curve: str = "secp256k1", key_name: str = "default"
) -> tuple[bytes, bool]:
    """Derive a 32-byte private key strictly scoped to (souk, curve, key_name)."""
    curve, key_name = _validate_curve_and_key(curve, key_name)
    ram = store.ram_key(souk)
    if ram is not None:
        info = f"souk.signer.ephemeral.v1:{souk}:{curve}:{key_name}".encode()
        return _hkdf_32(ram, info), True
    if DSTACK_SOCKET.exists():
        path = f"souk-signer/{souk}/{curve}/{key_name}"
        return _dstack_derive(path, curve), False
    if not is_dev_env():
        raise SignerUnavailable(
            "Enclave signer requires dstack KMS outside dev, staging and preview"
        )
    seed = os.environ.get("SOUK_SESSION_KEY") or os.environ.get(
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEY"
    )
    if not seed:
        seed = "souk-dev-ephemeral-local-signer"
    info = f"souk.signer.v1:{souk}:{curve}:{key_name}".encode()
    return _hkdf_32(seed.encode("utf-8"), info), False


def _decode_hex(value: str, label: str) -> bytes:
    match = _HEX.fullmatch(value.strip())
    if not match or len(match.group(1)) % 2 != 0:
        raise ValueError(f"{label} must be valid even-length hex")
    return bytes.fromhex(match.group(1))


def pubkey(
    store: Store, souk: str, *, curve: str = "secp256k1", key_name: str = "default"
) -> dict[str, object]:
    """Return the public identity for (souk, curve, key_name) without exposing private bytes."""
    priv, ephemeral = derive_private_key(store, souk, curve=curve, key_name=key_name)
    if curve == "secp256k1":
        pk = PrivateKey(priv)
        compressed = pk.public_key.to_compressed_bytes().hex()
        address = cast(Any, Account).from_key(priv).address
        return {
            "key": key_name,
            "curve": curve,
            "ephemeral": ephemeral,
            "public_key_hex": compressed,
            "address": str(address),
        }
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv)
    pub_bytes = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "key": key_name,
        "curve": curve,
        "ephemeral": ephemeral,
        "public_key_hex": pub_bytes.hex(),
    }


def sign(
    store: Store,
    souk: str,
    *,
    curve: str = "secp256k1",
    key_name: str = "default",
    digest_hex: str | None = None,
    message_hex: str | None = None,
) -> dict[str, object]:
    """Sign a 32-byte digest (secp256k1) or message bytes (ed25519) with this Souk's key."""
    priv, ephemeral = derive_private_key(store, souk, curve=curve, key_name=key_name)
    if curve == "secp256k1":
        if not digest_hex or message_hex is not None:
            raise ValueError("secp256k1 signing requires digest_hex (32 bytes) only")
        digest = _decode_hex(digest_hex, "digest_hex")
        if len(digest) != 32:
            raise ValueError("digest_hex must be exactly 32 bytes (64 hex characters)")
        acct: Any = cast(Any, Account).from_key(priv)
        signed = acct.unsafe_sign_hash(digest)
        pk = PrivateKey(priv)
        v_val = int(signed.v)
        rec_id = v_val - 27 if v_val in (27, 28) else v_val % 2
        return {
            "key": key_name,
            "curve": curve,
            "ephemeral": ephemeral,
            "public_key_hex": pk.public_key.to_compressed_bytes().hex(),
            "address": str(acct.address),
            "signature_hex": bytes(signed.signature).hex(),
            "r": hex(int(signed.r)),
            "s": hex(int(signed.s)),
            "v": v_val,
            "recovery_id": rec_id,
        }
    if not message_hex or digest_hex is not None:
        raise ValueError("ed25519 signing requires message_hex only")
    message = _decode_hex(message_hex, "message_hex")
    if len(message) > MAX_ED25519_MESSAGE_BYTES:
        raise ValueError(f"message_hex exceeds {MAX_ED25519_MESSAGE_BYTES} byte limit")
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv)
    pub_bytes = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig = ed_priv.sign(message)
    return {
        "key": key_name,
        "curve": curve,
        "ephemeral": ephemeral,
        "public_key_hex": pub_bytes.hex(),
        "signature_hex": sig.hex(),
    }
