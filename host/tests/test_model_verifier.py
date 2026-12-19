"""The attested model provider: a connection is refused before any byte unless fresh evidence
binds its TLS key and measures as the metadata says (ADR 0005)."""

import asyncio
import datetime
import hashlib
import importlib.util
import ssl

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("pinned runtime export required", allow_module_level=True)

import httpcore
import model_verifier
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from managed_agent_runtime.adapters.provider_egress import PinnedNetworkBackend
from model_verifier import AttestedProviderVerifier

HOST = "cloud-api.near.ai"
OS = {"mrtd": "a" * 96, "rtmr1": "b" * 96, "rtmr2": "c" * 96}
EXPECTED = {
    "kind": "near",
    "gateway": {"compose_hash": ["1" * 64], "os": [OS]},
    "model": {"compose_hash": ["2" * 64, "3" * 64], "os": [OS]},
}


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), False)
        .sign(key, hashes.SHA256())
    )
    spki = hashlib.sha256(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    return key, cert, spki


KEY, CERT, SPKI = certificate()
DER = CERT.public_bytes(serialization.Encoding.DER)


def evidence(
    spki=SPKI, gateway="1" * 64, models=("2" * 64, "3" * 64), os=OS, gateway_os=OS
):
    return {
        "spki": spki,
        "gateway": {"compose_hash": gateway, "os": gateway_os},
        "models": [{"compose_hash": h, "os": os} for h in models],
    }


def verifier(answer, port=443):
    calls = []

    async def attest(base_url, model):
        calls.append(model)
        if isinstance(answer, Exception):
            raise answer
        return answer

    v = AttestedProviderVerifier(f"https://{HOST}:{port}/v1", "m", EXPECTED, attest)
    return v, calls


def test_verified_key_is_cached_until_it_expires(monkeypatch):
    v, calls = verifier(evidence())
    for _ in range(2):
        asyncio.run(v.verify(hostname=HOST, port=443, peer_certificate_der=DER))
    assert len(calls) == 1
    monkeypatch.setattr(model_verifier, "TTL_SECONDS", -1)
    v.verified.clear()
    asyncio.run(v.verify(hostname=HOST, port=443, peer_certificate_der=DER))
    asyncio.run(v.verify(hostname=HOST, port=443, peer_certificate_der=DER))
    assert len(calls) == 3


@pytest.mark.parametrize(
    "answer, host",
    [
        (evidence(spki="f" * 64), HOST),
        (evidence(gateway="9" * 64), HOST),
        (evidence(models=("2" * 64, "9" * 64)), HOST),
        (evidence(models=()), HOST),
        (evidence(os=OS | {"rtmr2": "d" * 96}), HOST),
        (evidence(gateway_os=OS | {"mrtd": "d" * 96}), HOST),
        (OSError("attestation endpoint unreachable"), HOST),
        (evidence(), "openrouter.ai"),
    ],
    ids=[
        "tls-key",
        "gateway",
        "model",
        "no-models",
        "os",
        "gateway-os",
        "unreachable",
        "other-host",
    ],
)
def test_refused(answer, host):
    v, _ = verifier(answer)
    with pytest.raises((RuntimeError, OSError)):
        asyncio.run(v.verify(hostname=host, port=443, peer_certificate_der=DER))
    assert not v.verified.get(SPKI)


def test_runtime_sends_nothing_on_an_unverified_connection(tmp_path):
    """Through the runtime's own pinned backend: refused, the server never sees a request byte."""
    (tmp_path / "cert.pem").write_bytes(CERT.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_tls.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    client_tls = ssl.create_default_context(cafile=tmp_path / "cert.pem")

    async def run(answer):
        received = bytearray()

        async def serve(reader, writer):
            received.extend(await reader.read(65536))
            if received:
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                await writer.drain()
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_tls)
        port = server.sockets[0].getsockname()[1]
        v, _ = verifier(answer, port)
        backend = PinnedNetworkBackend(
            hostname=HOST, addresses=("127.0.0.1",), connection_verifier=v
        )
        try:
            async with httpcore.AsyncConnectionPool(
                ssl_context=client_tls, network_backend=backend
            ) as pool:
                response = await pool.request("GET", f"https://{HOST}:{port}/v1/models")
                return response.status, bytes(received)
        except httpcore.ConnectError:
            await asyncio.sleep(0.1)
            return None, bytes(received)
        finally:
            server.close()

    assert asyncio.run(run(evidence(spki="f" * 64))) == (None, b"")
    status, received = asyncio.run(run(evidence()))
    assert status == 200 and received.startswith(b"GET /v1/models")


def test_metadata_lists_are_required():
    with pytest.raises(ValueError, match="kind near, and lists per tier"):
        AttestedProviderVerifier(
            f"https://{HOST}/v1",
            "m",
            EXPECTED | {"model": {"compose_hash": "2" * 64, "os": [OS]}},
        )
