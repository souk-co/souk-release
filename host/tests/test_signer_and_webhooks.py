"""Tests for universal per-Souk enclave signer (host.pubkey/host.sign) and inbound webhooks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import textwrap
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import enclave_signer
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from eth_account import Account
from helpers import managed_host, serve_host
from souk_sdk import Joined, Member
from store import Store

SOUKS = Path(__file__).resolve().parents[2] / "templates"


def test_per_souk_signer_isolation_curves_and_ephemeral_separation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOUK_ENV", "prod")
    store = Store(tmp_path / "host.sqlite")
    with pytest.raises(enclave_signer.SignerUnavailable):
        enclave_signer.pubkey(store, "souk-a", curve="secp256k1")

    monkeypatch.setenv("SOUK_ENV", "dev")
    monkeypatch.setenv("SOUK_SESSION_KEY", "test-persistent-root-seed")

    # 1. Persistent rooms get deterministic, distinct keys per (souk, curve, key_name).
    pub_a1 = enclave_signer.pubkey(
        store, "souk-a", curve="secp256k1", key_name="default"
    )
    pub_a2 = enclave_signer.pubkey(
        store, "souk-a", curve="secp256k1", key_name="default"
    )
    pub_b = enclave_signer.pubkey(
        store, "souk-b", curve="secp256k1", key_name="default"
    )
    pub_a_alt = enclave_signer.pubkey(
        store, "souk-a", curve="secp256k1", key_name="treasury"
    )
    assert pub_a1 == pub_a2
    assert pub_a1["ephemeral"] is False
    assert pub_a1["address"] != pub_b["address"]
    assert pub_a1["address"] != pub_a_alt["address"]

    # 2. secp256k1 signature recovers exact Souk EVM address.
    digest = hashlib.sha256(b"release-escrow-order-42").digest()
    signed_evm = enclave_signer.sign(
        store, "souk-a", curve="secp256k1", digest_hex=digest.hex()
    )
    recovered = Account._recover_hash(
        digest, signature=bytes.fromhex(str(signed_evm["signature_hex"]))
    )
    assert recovered == pub_a1["address"]

    # 3. ed25519 signature verifies against Souk's raw 32-byte pubkey (Solana/SSH/etc.).
    pub_ed = enclave_signer.pubkey(store, "souk-a", curve="ed25519", key_name="sol")
    msg = b"solana-transfer-tx-bytes"
    signed_ed = enclave_signer.sign(
        store, "souk-a", curve="ed25519", key_name="sol", message_hex=msg.hex()
    )
    ed_pub_obj = ed25519.Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(str(pub_ed["public_key_hex"]))
    )
    ed_pub_obj.verify(bytes.fromhex(str(signed_ed["signature_hex"])), msg)

    # 4. Ephemeral Souk derives strictly from volatile in-RAM CSPRNG (independent of KMS/session seed).
    store.enable_ephemeral("souk-eph")
    eph_pub = enclave_signer.pubkey(store, "souk-eph", curve="secp256k1")
    assert eph_pub["ephemeral"] is True
    # Changing persistent seed does NOT change live ephemeral key.
    monkeypatch.setenv("SOUK_SESSION_KEY", "completely-different-seed")
    assert enclave_signer.pubkey(store, "souk-eph", curve="secp256k1") == eph_pub
    # Simulated reboot (fresh Store with new RAM key) yields a completely different key!
    store2 = Store(tmp_path / "host2.sqlite")
    store2.enable_ephemeral("souk-eph")
    assert (
        enclave_signer.pubkey(store2, "souk-eph", curve="secp256k1")["address"]
        != eph_pub["address"]
    )


def test_host_sign_and_pubkey_tools_in_program_and_ephemeral_room(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOUK_SESSION_KEY", "unit-test-seed")
    program = textwrap.dedent(
        """
        from souk import Message, ToolDone, allow, call, deny, reply

        EPHEMERAL = True
        ROLES = ("member",)

        def on_event(e, s):
            if isinstance(e, Message) and e.text == "sign":
                return [
                    call("host.pubkey", key="sol", curve="ed25519"),
                    call("host.sign", key="sol", curve="ed25519", message_hex="deadbeef"),
                ]
            if isinstance(e, ToolDone) and e.tool == "host.sign" and e.state == "done":
                return [reply("alice", f"sig={e.result['signature_hex']} eph={e.result['ephemeral']}")]
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {"bundle": {"souk.py": program, "guide.md": "Signer room."}},
        )
        sid = created["souk_id"]
        engine = host.engines[sid]
        engine.receive(Joined(Member("alice", ("member",)), souk=sid))
        host.call("alice", "souk_send", {"souk_id": sid, "text": "sign"})

        inbox = host.call("alice", "souk_inbox", {"souk_id": sid})
        assert any(
            r["kind"] == "Output"
            and "eph=True" in r["payload"]["text"]
            and "sig=" in r["payload"]["text"]
            for r in inbox
        )
        # Agent origin is physically blocked from calling program_only host.sign directly!
        res = engine.guarded(
            None,
            "host.sign",
            {"key": "sol", "curve": "ed25519", "message_hex": "cafe"},
            call_id="agent-try",
            origin="agent",
        )
        assert res["state"] == "denied"


def test_generic_inbound_webhook_hmac_stripe_and_replay_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEY",
        base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
    )
    program = textwrap.dedent(
        """
        from souk import Input, allow, deny, reply

        ROLES = ("member",)
        WEBHOOKS = ("stripe", "github")

        def on_event(e, s):
            if isinstance(e, Input) and e.kind == "webhook:stripe":
                return [reply("alice", f"paid={e.data['body']['amount']}")]
            if isinstance(e, Input) and e.kind == "webhook:github":
                return [reply("alice", f"pr={e.data['body']['pr']}")]
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )
    stripe_secret = "whsec_test_stripe_secret"
    gh_secret = "gh_test_webhook_secret"

    with (
        managed_host(tmp_path, SOUKS, environment="dev") as host,
        serve_host(host) as server,
    ):
        now = int(host.clock())
        created = host.create(
            "creator",
            {
                "bundle": {"souk.py": program, "guide.md": "Webhook room."},
                "tool_keys": {
                    "webhook:stripe": stripe_secret,
                    "webhook:github": gh_secret,
                },
            },
        )
        sid = created["souk_id"]
        engine = host.engines[sid]
        engine.receive(Joined(Member("alice", ("member",)), souk=sid))
        base_url = f"http://127.0.0.1:{server.server_port}"

        def post_hook(
            hook: str, body: bytes, headers: dict[str, str]
        ) -> dict[str, object]:
            req = Request(
                f"{base_url}/api/webhook/{sid}/{hook}",
                data=body,
                headers={"Content-Type": "application/json", **headers},
                method="POST",
            )
            with urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 1. Bad signature rejected with HTTP 403.
        gh_body = json.dumps({"pr": 99}).encode("utf-8")
        with pytest.raises(HTTPError) as err:
            post_hook("github", gh_body, {"X-Hub-Signature-256": "sha256=" + "0" * 64})
        assert err.value.code == 403

        # 2. Valid GitHub X-Hub-Signature-256 delivered once, duplicate delivery deduplicated.
        gh_sig = hmac.new(gh_secret.encode(), gh_body, hashlib.sha256).hexdigest()
        first = post_hook(
            "github",
            gh_body,
            {"X-Hub-Signature-256": f"sha256={gh_sig}", "X-GitHub-Delivery": "deliv-1"},
        )
        assert first["delivered"] is True
        dup = post_hook(
            "github",
            gh_body,
            {"X-Hub-Signature-256": f"sha256={gh_sig}", "X-GitHub-Delivery": "deliv-1"},
        )
        assert dup["delivered"] is False

        # 3. Valid Stripe-Signature delivered cleanly.
        st_body = json.dumps({"amount": 5000}).encode("utf-8")
        st_sig = hmac.new(
            stripe_secret.encode(), f"{now}.".encode() + st_body, hashlib.sha256
        ).hexdigest()
        st_res = post_hook(
            "stripe", st_body, {"Stripe-Signature": f"t={now},v1={st_sig}"}
        )
        assert st_res["delivered"] is True

        inbox = host.call("alice", "souk_inbox", {"souk_id": sid})
        texts = [r["payload"]["text"] for r in inbox if r["kind"] == "Output"]
        assert "pr=99" in texts and "paid=5000" in texts
