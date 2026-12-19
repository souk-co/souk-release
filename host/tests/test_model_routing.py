"""Routing policy reaches the runtime without admitting an unbound direct model."""

import asyncio
from types import SimpleNamespace

import pytest


def test_strict_run_refuses_before_runtime_and_sdk_preserves_policy(monkeypatch):
    from runs import ModelRefused
    from runtime_session import RuntimeSession
    from souk_sdk import run

    assert (
        run("prompt", require_attested_e2ee=True).args["require_attested_e2ee"] is True
    )
    session = object.__new__(RuntimeSession)
    session.provider = SimpleNamespace(endpoint=SimpleNamespace())
    entered = []

    async def execute(*args, **kwargs):
        entered.append(True)

    session._execute = execute
    monkeypatch.delenv("SOUK_MODEL_ROUTER", raising=False)
    with pytest.raises(ModelRefused):
        asyncio.run(
            session.execute(
                "room", {"id": "1", "require_attested_e2ee": True}, None, now=0
            )
        )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")
    with pytest.raises(ModelRefused):
        asyncio.run(
            session.execute(
                "room",
                {"id": "1", "require_attested_e2ee": True, "model": "direct:model"},
                None,
                now=0,
            )
        )
    assert entered == []


def test_creator_routing_read_is_room_scoped_and_survives_restart(tmp_path):
    from helpers import managed_host
    from test_debug_read import PLAIN, SOUKS, a_souk

    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        e = a_souk(host, PLAIN)
        other = a_souk(host, PLAIN)
        evidence = {
            "status": "recorded",
            "attempts": [
                {
                    "provider": "synthetic",
                    "attestation": {"enforced_failed": 0},
                    "waived_checks": ["cpu_gpu_chain", "measured_model_weights"],
                }
            ],
        }
        e.put(
            "runs",
            "1:r",
            {
                "id": "1:r",
                "thread": "thread-1",
                "state": "done",
                "files": {"private": "SECRET"},
            },
            None,
        )
        e.set_run_routing("1:r", evidence)
        evidence["attempts"][0].pop("attestation")
        evidence = {"unavailable": evidence}
        result = host.call("owner", "souk_debug", {"souk_id": e.souk})
        assert result["routing"] == [
            {"run": "1:r", "thread": "thread-1", "evidence": evidence}
        ]
        assert "routing" not in host.call("bob", "souk_debug", {"souk_id": e.souk})
        assert "routing" not in host.call(
            "owner", "souk_debug", {"souk_id": other.souk}
        )
        room = e.souk
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        assert (
            host.call("owner", "souk_debug", {"souk_id": room})["routing"]
            == result["routing"]
        )


def test_runtime_keeps_policy_on_probe_calls_and_retries(monkeypatch):
    from dataclasses import dataclass

    import runtime_session
    from runtime_session import RuntimeSession

    @dataclass
    class Provider:
        endpoint: object
        model: str

    session = object.__new__(RuntimeSession)
    session.provider = Provider(
        SimpleNamespace(base_url="http://127.0.0.1:8337/v1"), "base"
    )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")
    calls, records, executions = [], [], []

    def routing(url, token, policy=None, *, method=None):
        if method == "DELETE":
            return {"deleted": True}
        calls.append((token, policy))
        if policy is not None:
            assert policy == {"require_attested_e2ee": True}
            return {"model": "base~" + token}
        return {
            "require_attested_e2ee": True,
            "attempts": [{"provider": "synthetic", "outcome": "completed"}],
        }

    monkeypatch.setattr(runtime_session, "routing_call", routing)

    async def execute(identity, request, profile, **kwargs):
        assert identity == "room"
        assert kwargs["provider"].model == "base~" + calls[-1][0]
        assert kwargs["service_identity"].endswith(calls[-1][0])
        executions.append(kwargs)
        return "done"

    session._execute = execute
    for attempt in (0, 1):
        assert (
            asyncio.run(
                session.execute(
                    "room",
                    {"id": "1", "retried": attempt, "require_attested_e2ee": True},
                    None,
                    now=0,
                    on_routing=records.append,
                )
            )
            == "done"
        )
    assert calls[0][0] != calls[2][0]
    assert [r["status"] for r in records] == [
        "pending",
        "recorded",
        "pending",
        "recorded",
    ]


def test_runtime_does_not_mask_run_and_evidence_failures(monkeypatch):
    from dataclasses import dataclass

    import runtime_session
    from runtime_session import RuntimeSession

    @dataclass
    class Provider:
        endpoint: object
        model: str

    session = object.__new__(RuntimeSession)
    session.provider = Provider(
        SimpleNamespace(base_url="http://127.0.0.1:8337/v1"), "base"
    )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")

    def routing(url, token, policy=None, *, method=None):
        if policy is not None:
            return {"model": "base~" + token}
        raise OSError("router lost")

    monkeypatch.setattr(runtime_session, "routing_call", routing)

    async def execute(*args, **kwargs):
        raise ValueError("run failed")

    session._execute = execute
    records = []
    with pytest.raises(ValueError, match="run failed"):
        asyncio.run(
            session.execute(
                "room",
                {"id": "1", "require_attested_e2ee": True},
                None,
                now=0,
                on_routing=records.append,
            )
        )
    assert records[-1]["status"] == "evidence_unavailable"
    assert "router lost" in records[-1]["error"]


def test_program_policy_reaches_the_persisted_run(tmp_path):
    from test_host import engine, message, on_message

    e = engine(
        tmp_path,
        on_message('run("work", require_attested_e2ee=True)'),
        bundle={"work": "Synthetic only"},
    )
    message(e, e.open_thread(["alice"]))
    rows = list(e.rows("runs").values())
    assert len(rows) == 1 and rows[0]["require_attested_e2ee"] is True


def test_unflagged_run_keeps_original_runtime_path_without_routing(monkeypatch):
    import runtime_session
    from runtime_session import RuntimeSession

    session = object.__new__(RuntimeSession)
    session.provider = SimpleNamespace(
        endpoint=SimpleNamespace(base_url="http://127.0.0.1:8337/v1")
    )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")

    def routing(*args, **kwargs):
        pytest.fail("unflagged run touched routing")

    monkeypatch.setattr(runtime_session, "routing_call", routing)

    async def execute(identity, request, profile, **kwargs):
        assert identity == "room"
        assert kwargs == {"now": 0, "on_ref": None}
        return "done"

    session._execute = execute
    records = []
    for request in ({"id": "1"}, {"id": "2", "require_attested_e2ee": False}):
        assert (
            asyncio.run(
                session.execute("room", request, None, now=0, on_routing=records.append)
            )
            == "done"
        )
    assert records == []


@pytest.mark.parametrize("registration_fails", [True, False])
def test_registration_backoff_and_post_run_evidence_failure(
    monkeypatch, registration_fails
):
    from dataclasses import dataclass
    from urllib.error import URLError

    import runtime_session
    from runs import RunFailed
    from runtime_session import RuntimeSession

    @dataclass
    class Provider:
        endpoint: object
        model: str

    session = object.__new__(RuntimeSession)
    session.provider = Provider(
        SimpleNamespace(base_url="http://127.0.0.1:8337/v1"), "base"
    )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")
    calls, records = [], []

    def routing(url, token, policy=None, *, method=None):
        if policy is not None and not registration_fails:
            return {"model": "base~" + token}
        raise URLError("synthetic router unavailable")

    monkeypatch.setattr(runtime_session, "routing_call", routing)

    async def execute(*args, **kwargs):
        calls.append(True)
        return "completed"

    session._execute = execute
    task = session.execute(
        "room",
        {"id": "1", "require_attested_e2ee": True},
        None,
        now=0,
        on_routing=records.append,
    )
    if registration_fails:
        with pytest.raises(RunFailed) as failure:
            asyncio.run(task)
        assert failure.value.backoff and not calls
    else:
        assert asyncio.run(task) == "completed"
        assert records[-1]["status"] == "evidence_unavailable"
        assert "synthetic router unavailable" in records[-1]["error"]


def test_routing_tokens_are_random_for_identical_runs(monkeypatch):
    from model_routing import route

    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")
    request = {"id": "1", "require_attested_e2ee": True}
    endpoint = SimpleNamespace(base_url="http://127.0.0.1:8337/v1")
    assert route("room", request, endpoint)[1] != route("room", request, endpoint)[1]


def test_router_secret_is_domain_separated(monkeypatch, tmp_path):
    import base64

    from Crypto.Hash import SHA256
    from Crypto.Protocol.KDF import HKDF
    from router_secret import routing_secret, write_secret
    from tool_keys import sealing_key

    root = bytes(range(32))
    monkeypatch.setenv(
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEY", base64.urlsafe_b64encode(root).decode()
    )
    expected = HKDF(root, 32, b"", SHA256, context=b"souk model router v1").hex()
    assert routing_secret() == expected
    assert bytes.fromhex(expected) not in (root, sealing_key())
    path = tmp_path / "key"
    write_secret(path)
    assert path.read_text() == expected
    assert path.stat().st_mode & 0o777 == 0o600

    import io

    import model_routing

    sent = []

    def open_request(request, **kwargs):
        sent.append(request.get_header("Authorization"))
        return io.StringIO("{}")

    monkeypatch.setattr(
        model_routing, "build_opener", lambda *args: SimpleNamespace(open=open_request)
    )
    model_routing.routing_call(
        "http://127.0.0.1:8337", "a" * 32, {"require_attested_e2ee": True}
    )
    assert sent == ["Bearer " + path.read_text()]


@pytest.mark.parametrize("always_fails", [False, True])
def test_completed_run_survives_evidence_store_failure(
    monkeypatch, caplog, always_fails
):
    from dataclasses import dataclass

    import runtime_session
    from runtime_session import RuntimeSession

    @dataclass
    class Provider:
        endpoint: object
        model: str

    session = object.__new__(RuntimeSession)
    session.provider = Provider(
        SimpleNamespace(base_url="http://127.0.0.1:8337/v1"), "base"
    )
    monkeypatch.setenv("SOUK_MODEL_ROUTER", "http://127.0.0.1:8337")
    calls, records = [], []

    def routing(url, token, policy=None, *, method=None):
        calls.append(method)
        return {"model": "base~" + token} if policy else {"attempts": []}

    def persist(record):
        if record["status"] == "recorded" or (
            always_fails and record["status"] != "pending"
        ):
            raise RuntimeError("synthetic evidence store failure")
        records.append(record)

    async def execute(*args, **kwargs):
        return "completed"

    session._execute = execute
    monkeypatch.setattr(runtime_session, "routing_call", routing)
    assert (
        asyncio.run(
            session.execute(
                "room",
                {"id": "1", "require_attested_e2ee": True},
                None,
                now=0,
                on_routing=persist,
            )
        )
        == "completed"
    )
    assert "DELETE" not in calls
    if always_fails:
        assert "evidence_unavailable" in caplog.text
        assert "synthetic evidence store failure" in caplog.text
    else:
        assert records[-1]["status"] == "evidence_unavailable"
        assert "synthetic evidence store failure" in records[-1]["error"]
