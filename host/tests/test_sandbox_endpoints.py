"""Placement across Docker endpoints, and a sandbox CVM that fails verification is refused."""

import asyncio
import hashlib
import importlib.util
import json
import threading
from types import SimpleNamespace
from uuid import uuid4

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("pinned runtime export required", allow_module_level=True)

import gvisor_sandbox
from gvisor_sandbox import GVisorSandboxProvider
from managed_agent_runtime.domain.sandbox import SandboxSpec
from managed_agent_runtime.ports.sandbox import SandboxError

IMAGE = "ghcr.io/souk-co/souk-host@sha256:" + "a" * 64
REMOTE = dict(
    slots=4,
    app_id="ab" * 20,
    gateway="gw.test",
    compose_hash="c" * 64,
    os_image_hash="d" * 64,
)
CERT = """-----BEGIN CERTIFICATE-----
MIHvMIGioAMCAQICAQEwBQYDK2VwMBQxEjAQBgNVBAMMCXNvdWstaG9zdDAgFw0y
NjAxMDEwMDAwMDBaGA8yMTI2MDEwMTAwMDAwMFowFDESMBAGA1UEAwwJc291ay1o
b3N0MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2imj
FzAVMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAUGAytlcANBABNeMicSzZkAwyBAzKPo
8hLdVUH0IUOeya7Un2Tk2XFPht+dghYVixmN6+2nm2pB1doPdqZQwbkPYpV9lKTr
NAE=
-----END CERTIFICATE-----
"""


def spec():
    return SandboxSpec(
        execution_key=str(uuid4()),
        workspace_snapshot_id=None,
        image=IMAGE,
        cpu=2,
        memory_mb=2048,
        timeout_seconds=180,
        capabilities={"shell"},
        network_policy={"kind": "provider_default"},
    )


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("SOUK_SANDBOX_IMAGE", IMAGE)
    monkeypatch.setenv(
        "SOUK_SANDBOX_ENDPOINTS",
        json.dumps({"local": {"slots": 2}, "souk-sandbox-dev-1": REMOTE}),
    )
    monkeypatch.setattr(gvisor_sandbox.os.path, "exists", lambda path: False)
    provider = GVisorSandboxProvider(io_timeout_seconds=30)
    provider.calls = []

    async def docker(*args, at=(), **kwargs):
        await asyncio.sleep(0)
        provider.calls.append((at, args))
        return 0, b"", b""

    provider._docker = docker
    return provider


def verified(provider, monkeypatch):
    provider.flags["souk-sandbox-dev-1"] = ("--host", "tcp://remote:443")
    provider.images["souk-sandbox-dev-1"] = "sha256:" + "e" * 64
    provider.certs["souk-sandbox-dev-1"] = CERT
    monkeypatch.setattr(
        gvisor_sandbox, "fetch_json", lambda url, body=None: dict(certificate=CERT)
    )


def test_concurrent_opens_fill_the_endpoint_with_most_free_slots(provider, monkeypatch):
    verified(provider, monkeypatch)
    asyncio.run(concurrent_opens(provider))


async def concurrent_opens(provider):
    records = []
    provider.record = lambda kind, body: records.append((kind, body))
    handles = await asyncio.gather(*(provider.open(spec()) for _ in range(6)))
    # Each sandbox's start is a change record naming where it ran and which image.
    assert sorted(
        b["container"] for k, b in records if k == "container_start"
    ) == sorted(h.handle_id for h in handles)
    assert all(b["image"] == provider.images[b["endpoint"]] for _, b in records)
    assert provider.counts() == {"local": 2, "souk-sandbox-dev-1": 4}
    remote = [h for h in handles if h.handle_id.endswith(".souk-sandbox-dev-1")]
    assert len(remote) == 4
    assert all(
        provider.endpoint(h.handle_id) == "local" for h in handles if h not in remote
    )
    # Every Docker call for a remote sandbox goes to the remote daemon, with its image.
    for at, args in provider.calls:
        named = [a for a in args if str(a).startswith("souk-gvisor-")]
        if named and named[0].endswith(".souk-sandbox-dev-1"):
            assert at == ("--host", "tcp://remote:443")
        elif named:
            assert at == ()
    runs = [
        args for at, args in provider.calls if args[0] == "run" and "--name" in args
    ]
    assert sum(provider.images["souk-sandbox-dev-1"] in args for args in runs) == 4
    extra = await provider.open(spec())
    assert provider.counts() == {"local": 3, "souk-sandbox-dev-1": 4}
    await provider.terminate(extra)
    await provider.terminate(remote[0])
    assert provider.counts() == {"local": 2, "souk-sandbox-dev-1": 3}


def test_runs_past_the_slots_wait_for_one(provider):
    held = [provider.slot() for _ in range(6)]
    for slot in held:
        slot.__enter__()
    entered = threading.Event()

    def seventh():
        with provider.slot():
            entered.set()

    waiter = threading.Thread(target=seventh)
    waiter.start()
    assert not entered.wait(0.2)
    held.pop().__exit__(None, None, None)
    assert entered.wait(2)
    waiter.join()
    assert provider.held == 5


def test_a_handle_names_its_endpoint(provider):
    assert provider.endpoint("souk-gvisor-" + "0" * 32) == "local"
    assert provider.endpoint("souk-gvisor-" + "0" * 32 + ".souk-sandbox-dev-1") == (
        "souk-sandbox-dev-1"
    )
    for foreign in ("souk-gvisor-" + "0" * 32 + ".elsewhere", "other-" + "0" * 32):
        with pytest.raises(SandboxError):
            provider.endpoint(foreign)


def verdict(cert=CERT, **app):
    binding = hashlib.sha256(gvisor_sandbox.ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    return dict(
        is_valid=True,
        reason=None,
        details=dict(
            quote_verified=True,
            event_log_verified=True,
            os_image_hash_verified=True,
            report_data=binding.ljust(128, "0"),
            app_info={k: REMOTE[k] for k in ("app_id", "compose_hash", "os_image_hash")}
            | app,
        ),
    )


@pytest.mark.parametrize(
    "answer",
    [
        verdict(compose_hash="f" * 64),
        dict(verdict(), is_valid=False, reason="bad quote"),
        dict(verdict(), details=dict(verdict()["details"], report_data="0" * 128)),
    ],
)
def test_a_sandbox_cvm_that_fails_verification_is_refused(
    provider, monkeypatch, answer
):
    provider.client = ("key", "cert")
    evidence = dict(attestation="a", vm_config="{}", certificate=CERT)
    monkeypatch.setattr(
        gvisor_sandbox,
        "fetch_json",
        lambda url, body=None: answer if body else evidence,
    )
    # Remote has the most free slots, so it is chosen and must refuse rather than fall back.
    with pytest.raises(SandboxError, match="sandbox CVM"):
        asyncio.run(provider.open(spec()))
    assert provider.calls == []
    assert provider.counts() == {"local": 0, "souk-sandbox-dev-1": 0}
    assert "souk-sandbox-dev-1" not in provider.flags


def test_the_verifier_verdict_that_matches_passes():
    gvisor_sandbox.check_quote(verdict(), CERT, REMOTE)


def test_a_run_past_its_deadline_leaves_no_sandbox(provider, tmp_path, monkeypatch):
    from engine import RunDeadline
    from runtime_runner import AgentRunner
    from test_host import message
    from test_run_deadline import FakeRuntime, setup

    verified(provider, monkeypatch)
    e = setup(tmp_path / "host.sqlite")
    message(e, e.open_thread(["alice", "bob"]), "work")
    run_id = str(uuid4())
    terminated = []
    terminate = provider.terminate

    async def recorded(handle):
        terminated.append(handle.execution_key)
        await terminate(handle)

    provider.terminate = recorded

    async def _run(
        self, request, prompt, tools, bridge, workspace, seeded, final, times
    ):
        self.record_ref(request["id"], {"run_id": run_id})
        await provider.open(
            spec().model_copy(update={"execution_key": f"{run_id}:1:k"})
        )
        await provider.open(spec())  # another run's
        # A stalled run that swallows its cancellation and never unwinds.
        while True:
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                pass

    monkeypatch.setattr(AgentRunner, "_run", _run)
    runner = AgentRunner(e, FakeRuntime(0.3, provider))
    with pytest.raises(RunDeadline):
        e.run_next(runner)
    assert terminated == [f"{run_id}:1:k"]
    assert provider.counts() == {"local": 0, "souk-sandbox-dev-1": 1}


@pytest.mark.parametrize("passes", [True, False])
def test_a_restarted_sandbox_cvm_is_verified_again(provider, monkeypatch, passes):
    verified(provider, monkeypatch)
    provider.client = ("key", "cert")
    restarted = gvisor_sandbox.client_identity(b"\x01" * 32)[1]
    evidence = dict(
        attestation="a",
        vm_config='{"cpu_count": 4, "os_image_hash": "f"}',
        certificate=restarted,
    )
    answer = verdict(restarted) if passes else verdict()
    checked = []

    def fetch(url, body=None):
        checked.append(body)
        return answer if body else evidence

    monkeypatch.setattr(gvisor_sandbox, "fetch_json", fetch)
    if passes:
        asyncio.run(provider.open(spec()))
        assert provider.certs["souk-sandbox-dev-1"] == restarted
        assert provider.flags["souk-sandbox-dev-1"] != ("--host", "tcp://remote:443")
    else:
        with pytest.raises(SandboxError, match="does not bind"):
            asyncio.run(provider.open(spec()))
        assert "souk-sandbox-dev-1" not in provider.flags
    # The attestation went to the verifier, to be checked against the pinned image.
    assert checked[1]["attestation"] == "a"
    assert json.loads(checked[1]["vm_config"]) == dict(
        cpu_count=4, os_image_hash=REMOTE["os_image_hash"]
    )


def test_a_draining_endpoint_takes_no_sandbox_and_an_added_one_frees_a_slot(
    provider, monkeypatch
):
    verified(provider, monkeypatch)
    remote = asyncio.run(provider.open(spec()))
    assert remote.handle_id.endswith(".souk-sandbox-dev-1")
    assert not provider.drain("souk-sandbox-dev-1")
    asyncio.run(provider.terminate(remote))
    assert provider.drain("souk-sandbox-dev-1")
    assert provider.capacity() == 2
    handles = [asyncio.run(provider.open(spec())) for _ in range(3)]
    assert all(provider.endpoint(h.handle_id) == "local" for h in handles)
    for handle in handles:
        asyncio.run(provider.terminate(handle))
    provider.remove("souk-sandbox-dev-1")
    held = [provider.slot() for _ in range(2)]
    for slot in held:
        slot.__enter__()
    entered = threading.Event()

    def third():
        with provider.slot():
            entered.set()

    waiter = threading.Thread(target=third)
    waiter.start()
    assert not entered.wait(0.2)
    provider.add("souk-sandbox-dev-2", dict(REMOTE, instance_id="ef" * 20))
    assert entered.wait(2)
    waiter.join()
    assert provider.address(provider.endpoints["souk-sandbox-dev-2"]) == (
        "https://" + "ef" * 20 + "-8080.gw.test/",
        "tcp://" + "ef" * 20 + "-2376s.gw.test:443",
    )


def test_a_machine_without_the_gateway_is_dialed_at_its_own_name():
    assert GVisorSandboxProvider.address(dict(REMOTE, host="gate.test")) == (
        "http://gate.test:8080/",
        "tcp://gate.test:2376",
    )


def test_a_replica_must_quote_its_own_instance_id():
    replica = dict(REMOTE, instance_id="ef" * 20)
    gvisor_sandbox.check_quote(verdict(instance_id="ef" * 20), CERT, replica)
    with pytest.raises(SandboxError, match="instance_id"):
        gvisor_sandbox.check_quote(verdict(instance_id="01" * 20), CERT, replica)


POOL = dict(
    REMOTE,
    source="cvm_src",
    prefix="souk-sandbox-dev-auto-",
    node="n",
    max=2,
    idle_seconds=0,
    ready_seconds=60,
)


GATE = dict(
    slots=4,
    host="gate.test",
    app_id="ab" * 20,
    compose_hash="c" * 64,
    os_image_hash="f" * 64,
)


def autoscaler(provider, monkeypatch, listed, gce=None, **config):
    """An autoscaler over a fake proxy: listed is id -> [name, status, instance_id], gce is
    name -> status, and start, like the proxy, refuses a CVM that isn't stopped."""
    import sandbox_pool

    calls, threads = [], []

    def phala(method, path, body=None):
        calls.append((method, path))
        if path.startswith("/gce/"):
            name = path.split("/")[2]
            if method == "GET":
                return dict(name=name, status=gce[name])
            if path.endswith("/start"):
                if gce[name] != "stopped":
                    raise OSError(f"refused: {name} is {gce[name]}, not stopped")
                gce[name] = "running"
            else:
                gce[name] = "stopped"
            return {}
        cvm_id = path.split("/")[2] if path.count("/") > 1 else None
        if method == "GET" and path == "/cvms":
            return [
                dict(id=i, name=n, status=s, instance_id=x)
                for i, (n, s, x) in listed.items()
            ]
        if method == "GET":
            return dict(id=cvm_id, instance_id=listed[cvm_id][2])
        if method == "DELETE":
            del listed[cvm_id]
        elif path.endswith("/start"):
            if listed[cvm_id][1] != "stopped":
                raise OSError(f"refused: {cvm_id} is {listed[cvm_id][1]}, not stopped")
            listed[cvm_id][1] = "running"
        elif path.endswith("/replicas"):
            listed["cvm_new"] = ["souk-sandbox-dev-auto-rep-new", "starting", None]
            return dict(id="cvm_new", name="souk-sandbox-dev-auto-rep-new")
        return None

    monkeypatch.setattr(sandbox_pool, "phala", phala)
    monkeypatch.setattr(
        sandbox_pool.threading,
        "Thread",
        lambda target, args=(), **kw: SimpleNamespace(
            start=lambda: threads.append((target, args))
        ),
    )
    monkeypatch.setattr(sandbox_pool.time, "sleep", lambda seconds: None)
    monkeypatch.setenv("SOUK_PHALA_CONTROL_PROXY_URL", "https://proxy.test")
    if gce:
        config["gce"] = dict.fromkeys(gce, GATE)
    scaler = sandbox_pool.Autoscaler(provider, dict(POOL, **config))
    threads.clear()  # the loop
    return scaler, calls, threads


def connects(provider, monkeypatch, probes):
    """The gateway answers each probe with the next of probes (an exception is a replica still
    booting); a verified replica gets Docker flags and the sandbox image."""
    import sandbox_pool

    def fetch(url, body=None):
        probes.append(url)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    answers = []
    monkeypatch.setattr(sandbox_pool, "fetch_json", fetch)

    async def connect(name, endpoint, evidence, steps):
        steps["image"] = 0.1
        at = endpoint.get("instance_id", endpoint.get("host"))
        provider.flags[name] = ("--host", f"tcp://{at}:443")
        provider.images[name] = "sha256:" + "e" * 64

    provider._connect = connect
    return answers


def phala_calls(calls):
    return [c for c in calls if c != ("GET", "/cvms")]


def test_startup_adopts_stopped_replicas_and_powers_off_running_ones(
    provider, monkeypatch
):
    import sandbox_pool

    listed = {
        "cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20],
        "cvm_b": ["souk-sandbox-dev-auto-rep-b", "running", "bb" * 20],
        "cvm_c": ["souk-sandbox-dev-auto-rep-c", "stopped", "cc" * 20],
    }
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    answers = connects(provider, monkeypatch, probes := [])
    for _ in range(5):
        scaler.tick()
    # Listed once; the third is above the cap.
    assert calls == [("GET", "/cvms"), ("DELETE", "/cvms/cvm_c")]
    assert {n: c["state"] for n, c in scaler.cvms.items()} == {
        "souk-sandbox-dev-auto-rep-a": "stopped",
        "souk-sandbox-dev-auto-rep-b": "starting",
    }
    # The running one may hold a previous process's sandboxes: verified, then powered off.
    answers.append(dict(certificate="x"))
    [(target, args)] = threads
    target(*args)
    assert probes == ["https://" + "bb" * 20 + "-8080.gw.test/"]
    at, run = provider.calls[-1]
    assert at == ("--host", "tcp://" + "bb" * 20 + ":443")
    assert run[-1] == sandbox_pool.POWEROFF
    assert scaler.cvms["souk-sandbox-dev-auto-rep-b"]["state"] == "stopped"
    assert "souk-sandbox-dev-auto-rep-b" not in provider.endpoints
    assert len(calls) == 2


def test_a_poweroff_that_did_not_land_is_caught_at_the_gateway(provider, monkeypatch):
    listed = {"cvm_b": ["souk-sandbox-dev-auto-rep-b", "running", "bb" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    answers = connects(provider, monkeypatch, [])
    scaler.tick()
    answers.append(dict(certificate="x"))
    target, args = threads.pop()
    target(*args)
    cvm = scaler.cvms["souk-sandbox-dev-auto-rep-b"]
    assert cvm["state"] == "stopped"
    [(check, args)] = threads
    answers.append(OSError("502"))
    check(*args)  # gateway gone: stopped
    assert cvm["state"] == "stopped"
    answers.append(dict(certificate="x"))
    check(*args)  # gateway still answering, with no Phala call
    assert cvm["state"] == "failed" and calls == [("GET", "/cvms")]


def test_a_burst_calls_phala_only_to_start(provider, monkeypatch):
    import sandbox_pool

    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    answers = connects(provider, monkeypatch, probes := [])
    provider.demand = 5  # 2 local slots
    scaler.tick()
    scaler.tick()  # one start at a time
    assert phala_calls(calls) == [("POST", "/cvms/cvm_a/start")]
    # Ready is the gateway answering and the replica verifying, with no Phala call.
    answers.extend([OSError("502"), OSError("502"), dict(certificate="x")])
    [(target, args)] = threads
    target(*args)
    assert len(probes) == 3
    assert scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] == "ready"
    assert provider.endpoints["souk-sandbox-dev-auto-rep-a"]["instance_id"] == "aa" * 20
    # Idle, it drains and powers itself off over its Docker channel.
    provider.demand = 0
    scaler.tick()
    at, run = provider.calls[-1]
    assert at == ("--host", "tcp://" + "aa" * 20 + ":443")
    assert run[:6] == (
        "run",
        "--rm",
        "--privileged",
        "--user=0",
        "--pid=host",
        "--network=none",
    )
    assert run[-1] == sandbox_pool.POWEROFF
    assert "souk-sandbox-dev-auto-rep-a" not in provider.endpoints
    assert scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] == "stopped"
    for _ in range(5):
        scaler.tick()
    assert phala_calls(calls) == [("POST", "/cvms/cvm_a/start")]


def test_a_start_waits_for_the_poweroff_to_land(provider, monkeypatch):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopping", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    scaler.tick()
    cvm = scaler.cvms["souk-sandbox-dev-auto-rep-a"]
    assert cvm["state"] == "stopped" and cvm["retry"] > cvm["since"] > 0
    provider.demand = 5
    scaler.tick()
    assert phala_calls(calls) == []  # not before SETTLE_SECONDS
    cvm["retry"] = 0
    scaler.tick()
    scaler.tick()
    # Refused while Phala has it stopping, and tried again only after a wait.
    assert phala_calls(calls) == [("POST", "/cvms/cvm_a/start")]
    assert cvm["state"] == "stopped" and threads == []
    listed["cvm_a"][1] = "stopped"
    cvm["retry"] = 0
    scaler.tick()
    assert phala_calls(calls)[-1] == ("POST", "/cvms/cvm_a/start")
    assert cvm["state"] == "starting"


def test_a_stop_that_never_lands_fails_the_replica(provider, monkeypatch):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopping", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    scaler.tick()
    cvm = scaler.cvms["souk-sandbox-dev-auto-rep-a"]
    cvm.update(since=1, retry=0)
    provider.demand = 5
    scaler.tick()
    assert cvm["state"] == "failed"
    scaler.tick()
    # Deleted, and the demand makes a new one.
    assert phala_calls(calls)[-2:] == [
        ("DELETE", "/cvms/cvm_a"),
        ("POST", "/cvms/cvm_src/replicas"),
    ]


def test_a_new_replica_is_polled_for_its_instance_id_then_probed(provider, monkeypatch):
    scaler, calls, threads = autoscaler(provider, monkeypatch, {})
    answers = connects(provider, monkeypatch, probes := [])
    provider.demand = 5
    scaler.tick()
    assert calls == [("GET", "/cvms"), ("POST", "/cvms/cvm_src/replicas")]
    answers.append(dict(certificate="x"))
    [(target, args)] = threads
    poll = 0

    def booted(*a):
        nonlocal poll
        poll += 1
        listed_id = "dd" * 20 if poll > 1 else None
        return dict(instance_id=listed_id)

    import sandbox_pool

    monkeypatch.setattr(sandbox_pool, "phala", lambda *a: booted(*a))
    target(*args)
    assert poll == 2
    assert probes == ["https://" + "dd" * 20 + "-8080.gw.test/"]
    assert scaler.cvms["souk-sandbox-dev-auto-rep-new"]["state"] == "ready"


def test_a_replica_not_ready_in_time_fails(provider, monkeypatch):
    import sandbox_pool

    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    probes = []
    provider.demand = 5
    scaler.tick()
    clock = iter(range(0, 10_000, 7))
    monkeypatch.setattr(sandbox_pool.time, "time", lambda: next(clock))
    connects(provider, monkeypatch, probes).extend([OSError("502")] * 1000)
    [(target, args)] = threads
    target(*args)
    assert scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] == "failed"
    assert 0 < len(probes) < 20 and scaler.next_create > 0


def test_a_refused_poweroff_fails_the_replica(provider, monkeypatch):
    scaler, calls, threads = autoscaler(provider, monkeypatch, {})
    scaler.tick()
    scaler.cvms["p-a"] = {
        "id": "c1",
        "instance_id": "aa" * 20,
        "state": "ready",
        "idle_since": 0,
    }
    provider.add("p-a", REMOTE)
    provider.flags["p-a"], provider.images["p-a"] = ("--host", "x"), "sha256:e"

    async def refused(*args, at=(), **kwargs):
        return 1, b"", b"privileged mode is disabled"

    provider._docker = refused
    with pytest.raises(SandboxError, match="privileged"):
        scaler.tick()
    assert scaler.cvms["p-a"]["state"] == "failed"
    assert "p-a" not in provider.endpoints
    with pytest.raises(RuntimeError):
        scaler.delete("souk-host-dev", "cvm_host")


def test_a_failed_listing_is_retried(provider, monkeypatch):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    import sandbox_pool

    real = sandbox_pool.phala

    def down(*a):
        raise OSError("lit down")

    monkeypatch.setattr(sandbox_pool, "phala", down)
    with pytest.raises(OSError, match="lit down"):
        scaler.tick()
    monkeypatch.setattr(sandbox_pool, "phala", real)
    scaler.tick()
    assert scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] == "stopped"


def test_a_failed_tick_relists_and_drops_replicas_phala_no_longer_has(
    provider, monkeypatch
):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = autoscaler(provider, monkeypatch, listed)
    scaler.tick()
    provider.add("souk-sandbox-dev-auto-rep-a", REMOTE)
    scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] = "ready"
    del listed["cvm_a"]
    scaler.adopted = False  # what the loop does after a failed tick
    scaler.tick()
    assert scaler.cvms == {}
    assert "souk-sandbox-dev-auto-rep-a" not in provider.endpoints


def test_a_start_refused_as_running_is_adopted_and_probed_briefly(
    provider, monkeypatch
):
    import sandbox_pool

    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = autoscaler(
        provider, monkeypatch, listed, ready_seconds=900
    )
    connects(provider, monkeypatch, probes := []).extend([OSError("502")] * 1000)
    scaler.tick()
    cvm = scaler.cvms["souk-sandbox-dev-auto-rep-a"]
    clock = iter(range(10_000, 100_000, 7))
    monkeypatch.setattr(sandbox_pool.time, "time", lambda: next(clock))
    cvm["since"] = sandbox_pool.time.time()
    # Its start's answer was lost, or Phala has yet to see its poweroff.
    listed["cvm_a"][1] = "running"
    provider.demand = 5
    scaler.tick()
    assert cvm["state"] == "starting"
    [(target, args)] = threads
    target(*args)
    # Silent at its gateway for minutes, not ready_seconds: started again once Phala catches up.
    assert cvm["state"] == "stopped" and 0 < len(probes) < 30
    listed["cvm_a"][1] = "stopped"
    cvm["retry"] = 0
    scaler.tick()
    assert phala_calls(calls)[-1] == ("POST", "/cvms/cvm_a/start")


def test_a_refused_instance_id_poll_is_not_taken_for_booting(provider, monkeypatch):
    import sandbox_pool

    scaler, calls, threads = autoscaler(provider, monkeypatch, {})
    provider.demand = 5
    scaler.tick()
    [(target, args)] = threads

    def refused(*a):
        raise OSError("refused: caller is not the Souk Dev host")

    monkeypatch.setattr(sandbox_pool, "phala", refused)
    target(*args)
    assert scaler.cvms["souk-sandbox-dev-auto-rep-new"]["state"] == "failed"


def gce_scaler(provider, monkeypatch, listed, status, fails=()):
    """An autoscaler with GCE instance gate-1 whose startup stop has landed and is due to start;
    a /gce call whose path ends in one of fails raises."""
    import sandbox_pool

    scaler, calls, threads = autoscaler(
        provider, monkeypatch, listed, {"gate-1": status}
    )
    fake = sandbox_pool.phala

    def phala(method, path, body=None):
        if path.startswith("/gce/") and path.endswith(tuple(fails)):
            calls.append((method, path))
            raise OSError(f"proxy {method} {path}: HTTP 502")
        return fake(method, path, body)

    monkeypatch.setattr(sandbox_pool, "phala", phala)
    return scaler, calls, threads


def due(scaler):
    """Every start and GCE stop due now."""
    for cvm in scaler.cvms.values():
        cvm.update(retry=0, stop_at=0)


def test_a_gce_instance_is_started_verified_and_stopped_through_the_proxy(
    provider, monkeypatch
):
    scaler, calls, threads = gce_scaler(provider, monkeypatch, {}, "stopped")
    answers = connects(provider, monkeypatch, probes := [])
    scaler.tick()
    # Stopped at startup whatever its state: running, it may hold old sandboxes.
    assert calls == [("GET", "/cvms"), ("POST", "/gce/gate-1/stop")]
    threads.clear()  # its stop check
    due(scaler)
    provider.demand = 5
    scaler.tick()
    # Stopped, it is started before any replica is created.
    assert calls[-1] == ("POST", "/gce/gate-1/start")
    answers.extend([OSError("connection refused"), dict(certificate="x")])
    [(target, args)] = threads
    target(*args)
    assert probes == ["http://gate.test:8080/"] * 2
    assert scaler.cvms["gate-1"]["state"] == "ready"
    assert provider.endpoints["gate-1"] == GATE
    assert "gate-1" in provider.configured
    # Idle, it is stopped through the proxy, not by a guest poweroff.
    provider.demand = 0
    scaler.tick()
    assert calls[-1] == ("POST", "/gce/gate-1/stop")
    assert "gate-1" not in provider.endpoints
    assert not any(run[0] == "run" for _, run in provider.calls)
    assert scaler.cvms["gate-1"]["state"] == "stopped"
    # Its stop is checked with GCE, not at the gate; not stopped, it is stopped again.
    [(check, args)] = threads[1:]
    check(*args)
    assert calls[-1] == ("GET", "/gce/gate-1")
    assert scaler.cvms["gate-1"]["state"] == "stopped"
    import sandbox_pool

    sandbox_pool.phala("POST", "/gce/gate-1/start")  # started elsewhere
    check(*args)
    assert scaler.cvms["gate-1"]["state"] == "failed"
    due(scaler)
    scaler.tick()
    assert calls[-1] == ("POST", "/gce/gate-1/stop")
    assert scaler.cvms["gate-1"]["state"] == "stopped"


def test_a_running_gce_instance_is_stopped_at_startup_and_not_counted_in_max(
    provider, monkeypatch
):
    listed = {
        "cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20],
        "cvm_b": ["souk-sandbox-dev-auto-rep-b", "stopped", "bb" * 20],
    }
    scaler, calls, threads = gce_scaler(provider, monkeypatch, listed, "running")
    scaler.tick()
    assert calls == [("GET", "/cvms"), ("POST", "/gce/gate-1/stop")]
    assert {n: c["state"] for n, c in scaler.cvms.items()} == dict.fromkeys(
        ["gate-1", "souk-sandbox-dev-auto-rep-a", "souk-sandbox-dev-auto-rep-b"],
        "stopped",
    )
    # A relist keeps it, though Phala doesn't list it.
    scaler.adopted = False
    scaler.tick()
    assert "gate-1" in scaler.cvms and calls[-1] == ("GET", "/cvms")


def test_failing_gce_routes_never_hold_back_replica_adoption_or_scaling(
    provider, monkeypatch
):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = gce_scaler(
        provider, monkeypatch, listed, "running", fails=("/stop", "/start", "-1")
    )
    provider.demand = 5
    assert scaler.step() == 5 and scaler.error is None
    assert scaler.cvms["souk-sandbox-dev-auto-rep-a"]["state"] == "starting"
    assert scaler.cvms["gate-1"]["state"] == "failed"
    assert calls == [
        ("GET", "/cvms"),
        ("POST", "/gce/gate-1/stop"),
        ("POST", "/cvms/cvm_a/start"),
    ]
    # Its stop is retried, but not every tick.
    scaler.step()
    assert calls.count(("POST", "/gce/gate-1/stop")) == 1


def test_a_gce_start_error_passes_over_to_a_stopped_replica(provider, monkeypatch):
    listed = {"cvm_a": ["souk-sandbox-dev-auto-rep-a", "stopped", "aa" * 20]}
    scaler, calls, threads = gce_scaler(
        provider, monkeypatch, listed, "stopped", fails=("/start",)
    )
    scaler.tick()
    due(scaler)
    provider.demand = 5
    assert scaler.step() == 5
    assert calls[-1] == ("POST", "/gce/gate-1/start")
    assert scaler.cvms["gate-1"]["state"] == "failed"
    assert scaler.step() == 5
    # Stopped again, and passed over until its retry: the replica starts.
    assert calls[-2:] == [("POST", "/gce/gate-1/stop"), ("POST", "/cvms/cvm_a/start")]
    assert scaler.cvms["gate-1"]["retry"] > scaler.cvms["gate-1"]["since"] + 600


def test_a_gce_instance_failing_admission_passes_over_to_a_new_replica(
    provider, monkeypatch
):
    import sandbox_pool

    scaler, calls, threads = gce_scaler(provider, monkeypatch, {}, "stopped")
    scaler.tick()
    threads.clear()
    due(scaler)
    provider.demand = 5
    scaler.tick()
    clock = iter(range(0, 100_000, 7))
    monkeypatch.setattr(sandbox_pool.time, "time", lambda: next(clock))
    connects(provider, monkeypatch, []).extend([OSError("refused")] * 1000)
    [(target, args)] = threads
    target(*args)
    assert scaler.cvms["gate-1"]["state"] == "failed" and scaler.next_create == 0
    scaler.tick()
    # Stopped, not deleted, and the demand makes a replica instead.
    assert calls[-2:] == [
        ("POST", "/gce/gate-1/stop"),
        ("POST", "/cvms/cvm_src/replicas"),
    ]
    assert not any(method == "DELETE" for method, _ in calls)


def test_a_gce_start_refused_as_running_stops_it_first(provider, monkeypatch):
    scaler, calls, threads = gce_scaler(provider, monkeypatch, {}, "stopped")
    scaler.tick()
    due(scaler)
    import sandbox_pool

    sandbox_pool.phala("POST", "/gce/gate-1/start")  # started elsewhere
    provider.demand = 5
    scaler.tick()
    assert scaler.cvms["gate-1"]["state"] == "stray" and len(threads) == 1
    scaler.cvms["gate-1"]["stop_at"] = 0
    scaler.tick()
    # Stopped, and passed over while it settles: the demand makes a replica.
    assert calls[-2:] == [
        ("POST", "/gce/gate-1/stop"),
        ("POST", "/cvms/cvm_src/replicas"),
    ]
    assert scaler.cvms["gate-1"]["state"] == "stopped"


def test_phala_calls_are_signed_requests_to_the_proxy(monkeypatch):
    import contextlib
    import io
    import time
    import urllib.error

    import sandbox_pool
    from eth_account import Account
    from eth_utils import keccak

    account = Account.create()
    monkeypatch.setattr(sandbox_pool, "caller", lambda: (account, ["0x01", "0x02"]))
    monkeypatch.setenv("SOUK_PHALA_CONTROL_PROXY_URL", "https://proxy.test")
    sent = []

    def urlopen(request, timeout):
        sent.append(request)
        return contextlib.nullcontext(io.BytesIO(b"[]"))

    monkeypatch.setattr(sandbox_pool.urllib.request, "urlopen", urlopen)
    assert sandbox_pool.phala("GET", "/cvms") == []
    request = sent[0]
    params = json.loads(request.data)
    assert request.full_url == "https://proxy.test"
    assert set(params) == {"req", "sig", "chain"}
    assert params["chain"] == ["0x01", "0x02"]
    req = json.loads(params["req"])
    assert (req["method"], req["path"], req["body"]) == ("GET", "/cvms", None)
    assert abs(req["ts"] - time.time()) < 5
    digest = keccak(b"souk/phala-proxy/request/1\n" + params["req"].encode())
    assert Account._recover_hash(digest, signature=params["sig"]) == account.address

    def refused(request, timeout):
        raise urllib.error.HTTPError(
            "https://proxy.test", 403, "", {}, io.BytesIO(b"refused: stale request")
        )

    monkeypatch.setattr(sandbox_pool.urllib.request, "urlopen", refused)
    with pytest.raises(OSError, match="HTTP 403 b'refused: stale request'"):
        sandbox_pool.phala("DELETE", "/cvms/cvm_x")


def test_the_pool_needs_the_proxy_url(provider, monkeypatch):
    import sandbox_pool

    monkeypatch.delenv("SOUK_PHALA_CONTROL_PROXY_URL", raising=False)
    with pytest.raises(RuntimeError, match="SOUK_PHALA_CONTROL_PROXY_URL"):
        sandbox_pool.Autoscaler(provider, POOL)


def test_failed_ticks_back_off_to_a_cap_and_are_reported_until_one_succeeds(
    provider, monkeypatch
):
    import sandbox_pool

    scaler, calls, threads = autoscaler(provider, monkeypatch, {})

    def down(*a):
        raise OSError("proxy GET /cvms: HTTP 502 b'PHALA_API_KEY is not set'")

    monkeypatch.setattr(sandbox_pool, "phala", down)
    assert [scaler.step() for _ in range(7)] == [60, 120, 240, 480, 900, 900, 900]
    assert "PHALA_API_KEY is not set" in scaler.error
    monkeypatch.setattr(sandbox_pool, "phala", lambda *a: [])
    assert scaler.step() == 5
    assert scaler.error is None and scaler.failures == 0


def exec_transport(provider, receipts, *, wait_code=0):
    """Fake Docker for exec_recoverable: each waiter call takes the next of `receipts` after
    sleeping its bound when that entry is None, as the in-sandbox waiter would. A failing
    waiter (wait_code) is a container that died under it."""
    handle = gvisor_sandbox.SandboxHandle(
        handle_id="souk-gvisor-" + uuid4().hex, execution_key="run-1:sandbox"
    )
    provider.waits = []

    async def docker(*args, at=(), **kwargs):
        provider.calls.append(args)
        if args[0] == "ps":
            state = "exited" if wait_code and provider.waits else "running"
            return 0, json.dumps([state, "1", handle.execution_key]).encode(), b""
        if gvisor_sandbox._WAIT in args:
            bound = float(args[-1])
            provider.waits.append(bound)
            receipt = receipts.pop(0)
            if receipt is None:
                await asyncio.sleep(bound)
            stored = provider.request_json if receipt != "forged" else "{}"
            return (
                wait_code,
                json.dumps([stored, receipt and json.dumps(receipt)]).encode(),
                b"gone",
            )
        return (1 if wait_code and args[-1] == "/usr/bin/true" else 0), b"", b""

    provider._docker = docker
    return handle


def recoverable(provider, handle, request, *, recover=False):
    provider.request_json = json.dumps(request.model_dump(mode="json"), sort_keys=True)
    return provider.exec_recoverable(
        handle, request, execution_id=str(uuid4()), recover=recover
    )


DONE = dict(
    exit_code=0,
    stdout="x" * 5_000_000,
    stderr="",
    timed_out=False,
    started=1.0,
    ended=3.5,
)


def test_exec_waits_on_the_receipt_and_logs_its_timing(provider, caplog):
    from managed_agent_runtime.domain.sandbox import ExecRequest

    caplog.set_level("INFO")
    provider.wait_seconds = 0.05
    handle = exec_transport(provider, [None, None, DONE])
    provider.timing[handle.handle_id] = (
        0.0,
        1.0,
        dict(wait=0, verify=0, image=0),
        dict(network=0.1, rules=0.2, container=0.3, resolv=0.4),
    )
    result = asyncio.run(
        recoverable(provider, handle, ExecRequest(command="true", timeout_seconds=5))
    )
    assert result.ok and len(result.stdout) == 5_000_000
    # One ps, one dispatch and one waiter per bound: no per-poll spawns.
    assert [a[0] for a in provider.calls] == ["ps", "exec", "exec", "exec", "exec"]
    assert provider.waits == [0.05] * 3
    lines = [r.getMessage().split() for r in caplog.records]
    fields = {line[0]: dict(f.split("=", 1) for f in line[1:]) for line in lines}
    assert fields["souk_sandbox_exec"]["command_ms"] == "2500"
    assert fields["souk_sandbox_exec"]["rounds"] == "3"
    first = fields["souk_sandbox_first_command"]
    assert {
        "open_ms",
        "wait_ms",
        "create_ms",
        "first_command_ms",
        "container_ms",
        "gap_ms",
        "exec_ms",
    } <= set(first)
    assert first["command_ms"] == "2500" and first["rules_ms"] == "200"


def test_receipt_waits_are_bounded_and_end_at_the_deadline(provider):
    from managed_agent_runtime.domain.sandbox import ExecRequest
    from managed_agent_runtime.ports.sandbox import SandboxTimeout

    provider.io_timeout_seconds, provider.wait_seconds = 0.2, 0.1
    handle = exec_transport(provider, [None] * 20)
    with pytest.raises(SandboxTimeout) as caught:
        asyncio.run(
            recoverable(
                provider,
                handle,
                ExecRequest(command="sleep 9", timeout_seconds=1),
                recover=True,
            )
        )
    assert not caught.value.command_stopped
    # Every wait is bounded below the io timeout, the last by what is left of the deadline.
    assert len(provider.waits) > 10 and max(provider.waits) == 0.1
    assert sum(provider.waits) == pytest.approx(1.2, abs=0.1)
    assert provider.waits[-1] < 0.1
    assert not any("-d" in a for a in provider.calls)


def test_a_receipt_is_authoritative_and_failures_surface(provider):
    from managed_agent_runtime.domain.sandbox import ExecRequest
    from managed_agent_runtime.ports.sandbox import SandboxGone, SandboxTimeout

    request = ExecRequest(command="exit 3", timeout_seconds=5)
    old = dict(exit_code=3, stdout="", stderr="", timed_out=False)
    handle = exec_transport(provider, [old])
    assert (
        asyncio.run(recoverable(provider, handle, request, recover=True)).exit_code == 3
    )
    handle = exec_transport(provider, [dict(old, timed_out=True, started=0, ended=1)])
    with pytest.raises(SandboxTimeout) as caught:
        asyncio.run(recoverable(provider, handle, request))
    assert caught.value.command_stopped
    handle = exec_transport(provider, ["forged"])
    with pytest.raises(SandboxError, match="identity mismatch"):
        asyncio.run(recoverable(provider, handle, request, recover=True))
    # A lost waiter is an error, not another poll.
    handle = exec_transport(provider, [None], wait_code=137)
    with pytest.raises(SandboxGone):
        asyncio.run(recoverable(provider, handle, request, recover=True))
