"""The model provider's attestation, checked on each new model TLS connection (ADR 0005).

The runtime calls `verify` after the handshake and before any request byte; raising refuses the
connection, and nothing falls back to another provider. Measured metadata names the provider
(SOUK_PROVIDER), the model (PROVIDER_MODEL) and what it must measure (SOUK_PROVIDER_ATTESTATION).
Run as a script, it checks the same once (deploy/cvm/verify-attestation.sh).
"""

import asyncio
import hashlib
import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCRIPT = Path(__file__).with_name("near_attestation.py")
TTL_SECONDS = 600
ATTEST_TIMEOUT_SECONDS = 120


async def near_evidence(base_url: str, model: str) -> dict[str, Any]:
    """NEAR's SDK in its own environment, with no secrets in it: the reports are public."""
    process = await asyncio.create_subprocess_exec(
        os.environ["SOUK_ATTESTATION_PYTHON"],
        "-I",
        str(SCRIPT),
        base_url,
        model,
        env={},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    done = False
    try:
        out, err = await asyncio.wait_for(process.communicate(), ATTEST_TIMEOUT_SECONDS)
        done = True
    finally:
        if not done:
            process.kill()
            await asyncio.shield(process.wait())
    if process.returncode:
        raise RuntimeError(f"provider attestation failed: {err.decode()[-2000:]}")
    return json.loads(out)


def check(evidence: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
    """Raise unless the gateway and every model report measure as the metadata says."""
    if not evidence["models"]:
        raise RuntimeError("provider attestation has no model reports")
    for tier, report in [("gateway", evidence["gateway"])] + [
        ("model", m) for m in evidence["models"]
    ]:
        if report["compose_hash"] not in expected[tier]["compose_hash"]:
            raise RuntimeError(
                f"{tier} compose_hash {report['compose_hash']} not expected"
            )
        if report["os"] not in expected[tier]["os"]:
            raise RuntimeError(f"{tier} OS measurement {report['os']} not expected")


class AttestedProviderVerifier:
    def __init__(
        self,
        base_url: str,
        model: str,
        expected: Mapping[str, Any],
        attest: Callable[[str, str], Awaitable[Mapping[str, Any]]] = near_evidence,
    ) -> None:
        if expected["kind"] != "near" or not all(
            isinstance(expected[tier][k], list)
            for tier in ("gateway", "model")
            for k in ("compose_hash", "os")
        ):
            raise ValueError("SOUK_PROVIDER_ATTESTATION: kind near, and lists per tier")
        parts = urlsplit(base_url)
        self.host, self.port = parts.hostname, parts.port or 443
        self.base_url, self.model, self.expected = base_url, model, expected
        self.attest = attest
        self.verified: dict[str, float] = {}
        # Hosts of models a Souk chose itself: outside the attested default, and disclosed.
        self.unattested: set[tuple[str, int]] = set()
        self.lock = asyncio.Lock()

    @classmethod
    def from_environment(cls) -> "AttestedProviderVerifier":
        return cls(
            json.loads(os.environ["SOUK_PROVIDER"])["base_url"],
            os.environ["PROVIDER_MODEL"],
            json.loads(os.environ["SOUK_PROVIDER_ATTESTATION"]),
        )

    async def attested_spki(self) -> str:
        """Fetch and check fresh evidence; the attested TLS key stays trusted for TTL_SECONDS."""
        evidence = await self.attest(self.base_url, self.model)
        check(evidence, self.expected)
        self.verified[evidence["spki"]] = time.monotonic() + TTL_SECONDS
        return evidence["spki"]

    async def verify(
        self, *, hostname: str, port: int, peer_certificate_der: bytes
    ) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        if (hostname, port) in self.unattested:
            return
        if (hostname, port) != (self.host, self.port):
            raise RuntimeError(
                f"model connection to {hostname}:{port} is not the attested provider"
            )
        spki = hashlib.sha256(
            x509.load_der_x509_certificate(peer_certificate_der)
            .public_key()
            .public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).hexdigest()
        async with self.lock:
            if self.verified.get(spki, 0) > time.monotonic():
                return
            if await self.attested_spki() != spki:
                raise RuntimeError(f"provider TLS key {spki} is not the attested one")


if __name__ == "__main__":
    verifier = AttestedProviderVerifier.from_environment()
    print("model provider attested, TLS key", asyncio.run(verifier.attested_spki()))
