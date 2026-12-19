"""Derive the router capability without sharing the host's credential root."""

import base64
import os
from pathlib import Path

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF


def routing_secret() -> str:
    value = os.environ.get("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", "").strip()
    if not value:
        raise OSError("host routing root is unavailable")
    root = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    key = HKDF(root, 32, b"", SHA256, context=b"souk model router v1")
    assert isinstance(key, bytes)
    return key.hex()


def write_secret(path: Path) -> None:
    secret = routing_secret()
    temporary = path.with_suffix(".tmp")
    with open(temporary, "w", opener=lambda p, flags: os.open(p, flags, 0o600)) as file:
        file.write(secret)
    temporary.replace(path)


if __name__ == "__main__":
    import sys

    write_secret(Path(sys.argv[1]))
