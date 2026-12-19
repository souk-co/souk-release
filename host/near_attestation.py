"""NEAR AI Cloud attestation of the model provider, verified by NEAR's SDK.

Runs in its own environment (deploy/host/near-requirements.txt): the SDK needs openai<3 and the
runtime openai 3. Prints what the host compares with its measured metadata (model_verifier.py).
usage: near_attestation.py <base_url> <model>
"""

import asyncio
import hashlib
import importlib
import json
import sys
from typing import Any

_near_sdk: Any = importlib.import_module("nearai_inference_sdk")
AttestationClient: Any = _near_sdk.AttestationClient
AttestationPolicy: Any = _near_sdk.AttestationPolicy
ModelAttestationPolicy: Any = _near_sdk.ModelAttestationPolicy
create_pinned_tls_client: Any = _near_sdk.create_pinned_tls_client
verify_gateway_attestation: Any = _near_sdk.verify_gateway_attestation
verify_model_attestation: Any = _near_sdk.verify_model_attestation

STRICT = ("UpToDate",)


def os_registers(quote_hex: str) -> dict[str, str]:
    """MRTD, RTMR1 and RTMR2 of a TDX v4 quote the SDK has authenticated: the OS the TD booted.
    The os_image_hash in the event log is the guest's own claim, so it is not used."""
    quote = bytes.fromhex(quote_hex)
    if quote[:2] != b"\x04\x00":
        raise ValueError("TDX quote v4 required")

    def field(offset: int) -> str:
        return quote[48 + offset : 48 + offset + 48].hex()

    return {"mrtd": field(136), "rtmr1": field(376), "rtmr2": field(424)}


def measured(verified: Any, quote_hex: str) -> dict[str, Any]:
    """The compose hash is app_compose's, which MRCONFIGID fixes at launch; RTMR3's compose-hash
    event could be appended later, so it must only agree."""
    compose = hashlib.sha256(verified.deployment.app_compose.encode()).hexdigest()
    if compose != verified.deployment.runtime_measurements.compose_hash:
        raise ValueError("RTMR3 compose-hash differs from the launched app_compose")
    return {"compose_hash": compose, "os": os_registers(quote_hex)}


async def verified(gateway: Any, models: Any) -> dict[str, Any]:
    g = await verify_gateway_attestation(
        gateway.attestation,
        gateway.client_binding,
        policy=AttestationPolicy(accepted_tcb_statuses=STRICT),
    )
    if g.tls_binding.kind != "attested":
        raise ValueError("gateway quote does not bind its TLS key")
    if not models.attestations:
        raise ValueError("no model attestations")
    reports: list[dict[str, Any]] = []
    for attestation in models.attestations:
        m = await verify_model_attestation(
            attestation,
            models.client_binding,
            policy=ModelAttestationPolicy(
                accepted_tcb_statuses=STRICT, gpu_evidence="required"
            ),
        )
        if m.gpu_evidence != "verified":
            raise ValueError("model GPU evidence not verified")
        reports.append(measured(m, attestation.intel_quote))
    return {
        "spki": g.tls_binding.spki_fingerprint,
        "gateway": measured(g, gateway.attestation.intel_quote),
        "models": reports,
    }


async def evidence(base_url: str, model: str) -> dict[str, Any]:
    """Fresh reports, each fetched with its own new nonce; the gateway's on the connection whose
    TLS key it must bind."""
    gateway = await AttestationClient(base_url=base_url).fetch_gateway_attestation(
        signing_algo="ecdsa"
    )
    # Model reports come through the same gateway key, as NEAR's own client fetches them.
    async with create_pinned_tls_client(
        gateway.client_binding.spki_fingerprint
    ) as pinned:
        models = await AttestationClient(
            base_url=base_url, http_client=pinned
        ).fetch_model_attestations(model, signing_algo="ecdsa")
    return await verified(gateway, models)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(evidence(*sys.argv[1:]))))
