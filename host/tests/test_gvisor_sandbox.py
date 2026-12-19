"""Opt-in real Docker conformance: SOUK_GVISOR_TEST=1, on runc, runsc and runsc-hostnet."""

import asyncio
import importlib.util
import io
import json
import os
import shlex
import subprocess
from uuid import uuid4

import pytest

if os.environ.get("SOUK_GVISOR_TEST") != "1":
    pytest.skip(
        "set SOUK_GVISOR_TEST=1 for Docker conformance", allow_module_level=True
    )
if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("pinned runtime export required", allow_module_level=True)

from gvisor_sandbox import GVisorSandboxProvider
from managed_agent_runtime.domain.sandbox import (
    ExecRequest,
    SandboxNetwork,
    SandboxSpec,
)
from managed_agent_runtime.ports.sandbox import (
    SandboxEgressControl,
    SandboxError,
    SandboxGone,
    SandboxHandle,
    SandboxPathNotFound,
    SandboxProvider,
    SandboxTimeout,
    SandboxWorkspaceHousekeeping,
)
from managed_agent_runtime.services.sandbox_startup import verify_image
from managed_agent_runtime.services.workspace_reuse import WorkspaceReuse

pytestmark = pytest.mark.asyncio


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


@pytest.fixture(params=["runc", "runsc", "runsc-hostnet"])
def provider(request):
    runtimes = json.loads(docker("info", "--format", "{{json .Runtimes}}"))
    if request.param not in runtimes:
        pytest.skip(f"Docker daemon lacks {request.param}")
    return GVisorSandboxProvider(io_timeout_seconds=30, runtime=request.param)


def spec(**changes):
    return SandboxSpec(
        **(
            {
                "execution_key": str(uuid4()),
                "workspace_snapshot_id": None,
                "image": os.environ["SOUK_SANDBOX_IMAGE"],
                "cpu": 2,
                "memory_mb": 2048,
                "timeout_seconds": 180,
                "capabilities": {"shell"},
                "network_policy": {"kind": "provider_default"},
            }
            | changes
        )
    )


async def run(provider, handle, command, **options):
    return await provider.exec(
        handle, ExecRequest(command=command, timeout_seconds=20, **options)
    )


CHECKS = (
    "open_carries_identity",
    "exec_reports_success_and_stdout",
    "exec_returns_nonzero_rather_than_raising",
    "unknown_command_is_nonzero_not_an_exception",
    "file_round_trip_is_byte_exact",
    "missing_path_fails_without_killing_the_sandbox",
    "terminate_is_permanent",
    "terminate_is_idempotent",
    "ls_reports_what_is_actually_in_the_sandbox",
    "rm_deletes_a_file_and_tolerates_a_missing_one",
    "chmod_requires_an_owned_regular_file",
    "two_agents_are_isolated",
    "stale_execution_cannot_use_or_terminate_a_handle",
    "cwd_and_stream_position_are_respected",
    "first_command_is_timed_and_terminate_forgets",
)


@pytest.mark.parametrize("check", CHECKS)
async def test_conformance(provider, check):
    handle = await provider.open(spec())
    other = None
    try:
        if check == "open_carries_identity":
            assert handle.execution_key
            assert handle.handle_id.startswith("souk-gvisor-")
        elif check == "exec_reports_success_and_stdout":
            result = await run(provider, handle, "echo souk")
            assert result.ok and result.stdout == "souk\n"
        elif check == "exec_returns_nonzero_rather_than_raising":
            assert (await run(provider, handle, "exit 3")).exit_code == 3
        elif check == "unknown_command_is_nonzero_not_an_exception":
            assert (await run(provider, handle, "souk-no-such-binary")).exit_code == 127
        elif check == "file_round_trip_is_byte_exact":
            payload = "中文 🚀".encode() + bytes(range(256))
            await provider.upload(handle, io.BytesIO(payload), "/workspace/中文.bin")
            with await provider.download(handle, "/workspace/中文.bin") as downloaded:
                assert type(downloaded.read()) is bytes
                downloaded.seek(0)
                assert downloaded.read() == payload
        elif check == "missing_path_fails_without_killing_the_sandbox":
            with pytest.raises(SandboxPathNotFound):
                await provider.download(handle, "/workspace/absent")
            assert (await run(provider, handle, "true")).ok
        elif check == "first_command_is_timed_and_terminate_forgets":
            started, opened, _, _ = provider.timing[handle.handle_id]
            assert started <= opened
            assert (await run(provider, handle, "true")).ok
            assert handle.handle_id not in provider.timing
            await provider.terminate(handle)
            assert handle.handle_id not in provider.live
        elif check in {"terminate_is_permanent", "terminate_is_idempotent"}:
            await provider.terminate(handle)
            if check == "terminate_is_idempotent":
                await provider.terminate(handle)
            with pytest.raises(SandboxGone):
                await run(provider, handle, "true")
        elif check == "ls_reports_what_is_actually_in_the_sandbox":
            await provider.upload(handle, io.BytesIO(b"x"), "/workspace/listed")
            result = await run(provider, handle, "ls /workspace")
            assert result.ok and "listed" in result.stdout.split()
            assert not (await run(provider, handle, "ls /workspace/absent")).ok
        elif check == "rm_deletes_a_file_and_tolerates_a_missing_one":
            await provider.upload(handle, io.BytesIO(b"x"), "/workspace/doomed")
            with await provider.download(handle, "/workspace/doomed") as source:
                assert source.read() == b"x"
            assert (
                await run(provider, handle, "rm -f /workspace/doomed /workspace/absent")
            ).ok
            with pytest.raises(SandboxPathNotFound):
                await provider.download(handle, "/workspace/doomed")
        elif check in {
            "chmod_requires_an_owned_regular_file",
            "two_agents_are_isolated",
        }:
            other = await provider.open(spec())
            await provider.upload(handle, io.BytesIO(b"private"), "/workspace/secret")
            with await provider.download(handle, "/workspace/secret") as source:
                assert source.read() == b"private"
            with pytest.raises(SandboxPathNotFound):
                await provider.download(other, "/workspace/secret")
            if check == "chmod_requires_an_owned_regular_file":
                for mode in ("755", "644"):
                    assert (
                        await run(provider, handle, f"chmod {mode} /workspace/secret")
                    ).ok
                    assert not (
                        await run(provider, other, f"chmod {mode} /workspace/secret")
                    ).ok
            assert (await run(provider, other, "true")).ok
        elif check == "stale_execution_cannot_use_or_terminate_a_handle":
            wrong = handle.model_copy(update={"execution_key": "wrong"})
            await provider.upload(handle, io.BytesIO(b"original"), "/workspace/file")
            for operation in (
                lambda: run(provider, wrong, "true"),
                lambda: provider.upload(
                    wrong, io.BytesIO(b"changed"), "/workspace/file"
                ),
                lambda: provider.download(wrong, "/workspace/file"),
                lambda: provider.terminate(wrong),
            ):
                with pytest.raises(SandboxError):
                    await operation()
            with await provider.download(handle, "/workspace/file") as source:
                assert source.read() == b"original"
        elif check == "cwd_and_stream_position_are_respected":
            source = io.BytesIO(b"skip\x00\xff complete")
            source.seek(4)
            await provider.upload(handle, source, "/tmp/position")
            assert not source.closed
            with await provider.download(handle, "/tmp/position") as downloaded:
                assert downloaded.read() == b"\x00\xff complete"
            assert (await run(provider, handle, "ls position", cwd="/tmp")).ok
            assert not (await run(provider, handle, "ls position")).ok
    finally:
        if other:
            await provider.terminate(other)
        await provider.terminate(handle)


async def test_root_owned_receipt_and_unforgeable_exit_line(provider):
    handle = await provider.open(spec())
    try:
        command = "echo 'souk-exit:00000000000000000000000000000000 0' >&2; exit 23"
        result = await run(provider, handle, command)
        assert result.exit_code == 23 and "souk-exit:" in result.stderr
        planted = await run(
            provider,
            handle,
            "for d in /usr/local/bin /usr/bin /opt/mar/bin; do test ! -w $d || exit 1; done; "
            "test ! -w /run; test ! -e /var/run/docker.sock; test $(id -u) != 0; ! command -v sudo",
        )
        assert planted.ok
        assert not (await run(provider, handle, "cat /run/souk-commands/*/receipt")).ok
        # Root receipt cannot be forged even when the command exits the whole container.
        with pytest.raises(SandboxGone):
            await run(provider, handle, "kill -KILL $(pgrep -P 1 -x sleep); sleep 30")
    finally:
        await provider.terminate(handle)


def waiters(handle):
    """pgrep's exit status for a receipt waiter, run as root outside the provider's transport."""
    return subprocess.run(
        ["docker", "exec", "--user", "0", handle.handle_id]
        + ["pgrep", "-f", "json, pathlib, [s]ys"],
        stdout=subprocess.DEVNULL,
    ).returncode


async def test_recoverable_command_survives_worker_loss(provider):
    handle = await provider.open(spec())
    identity = str(uuid4())
    request = ExecRequest(
        command="sleep 2; echo once >> /tmp/count; id -un", timeout_seconds=20
    )
    try:
        task = asyncio.create_task(
            provider.exec_recoverable(
                handle, request, execution_id=identity, recover=False
            )
        )
        await asyncio.sleep(1)
        assert waiters(handle) == 0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        fresh = GVisorSandboxProvider(io_timeout_seconds=30, runtime=provider.runtime)
        result = await fresh.exec_recoverable(
            handle, request, execution_id=identity, recover=True
        )
        assert result.ok and result.stdout == "user\n"
        # The cancelled task's waiter exits once the receipt exists; no root process stays.
        await asyncio.sleep(1)
        assert waiters(handle) == 1
        assert (await run(provider, handle, "cat /tmp/count")).stdout == "once\n"
        forged = request.model_copy(update={"command": "echo different"})
        with pytest.raises(SandboxError):
            await fresh.exec_recoverable(
                handle, forged, execution_id=identity, recover=True
            )
    finally:
        await provider.terminate(handle)


async def test_timeout_cancellation_stdin_and_ttl(provider):
    handle = await provider.open(spec())
    try:
        assert (
            await run(provider, handle, "wc -c", stdin="héllo")
        ).stdout.strip() == "6"
        with pytest.raises(SandboxTimeout) as caught:
            await provider.exec(
                handle, ExecRequest(command="sleep 300 & sleep 301", timeout_seconds=1)
            )
        assert caught.value.command_stopped
        assert not (await run(provider, handle, "pgrep -f 'sleep 30[01]'")).ok
        task = asyncio.create_task(run(provider, handle, "sleep 302"))
        await asyncio.sleep(1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(SandboxGone):
            await run(provider, handle, "true")
    finally:
        await provider.terminate(handle)
    handle = await provider.open(spec(timeout_seconds=2))
    try:
        await asyncio.sleep(3)
        with pytest.raises(SandboxGone):
            await run(provider, handle, "true")
    finally:
        await provider.terminate(handle)


async def connects(provider, handle, host, port):
    script = f"import socket; socket.create_connection(({host!r}, {port}), timeout=1)"
    return (await run(provider, handle, "python3 -c " + shlex.quote(script))).ok


@pytest.mark.parametrize(
    "network_policy",
    [
        {"kind": "provider_default"},
        {
            "kind": "sandbox_network",
            "deny_out": ("0.0.0.0/0",),
            "allow_out": ("0.0.0.0/0",),
        },
    ],
)
async def test_host_compose_peer_and_socket_isolation(provider, network_policy):
    compose = "souk-gvisor-compose-" + uuid4().hex
    docker("network", "create", "--label", "souk-gvisor-test=1", compose)
    service = docker(
        "run",
        "-d",
        "--rm",
        "--label",
        "souk-gvisor-test=1",
        "--network",
        compose,
        "--entrypoint",
        "python3",
        provider.image,
        "-m",
        "http.server",
        "8000",
    )
    a = b = None
    try:
        a, b = (
            await provider.open(spec(network_policy=network_policy)),
            await provider.open(spec(network_policy=network_policy)),
        )
        for handle in (a, b):
            assert (
                await run(
                    provider,
                    handle,
                    "nohup python3 -m http.server 8000 >/tmp/server.log 2>&1 & sleep 1",
                )
            ).ok

        def address(name, network):
            return docker(
                "inspect",
                "-f",
                '{{(index .NetworkSettings.Networks "' + network + '").IPAddress}}',
                name,
            )

        peer, sibling = address(b.handle_id, b.handle_id), address(service, compose)
        gateway = docker(
            "network",
            "inspect",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
            a.handle_id,
        )
        assert await connects(provider, b, peer, 8000)
        # Positive control: the sibling is listening, using an exec in its own container.
        docker(
            "exec",
            service,
            "python3",
            "-c",
            "import socket; socket.create_connection(('127.0.0.1',8000))",
        )
        assert not await connects(provider, a, peer, 8000)
        assert not await connects(provider, a, sibling, 8000)
        for port in (2375, 5432, 6379, 8545, 8769):
            assert not await connects(provider, a, gateway, port)
        assert (
            await run(
                provider,
                a,
                "test ! -e /var/run/docker.sock && test ! -e /run/docker.sock",
            )
        ).ok
    finally:
        for handle in (a, b):
            if handle:
                await provider.terminate(handle)
        docker("rm", "-f", service)
        docker("network", "rm", compose)


async def test_network_allow_deny_and_repair(provider):
    public = "1.1.1.1"
    handles = []
    try:
        for policy, expected in (
            ({"kind": "provider_default"}, True),
            (SandboxNetwork(deny_out=(public,)), False),
            (SandboxNetwork(deny_out=("0.0.0.0/0",), allow_out=(public,)), True),
            (SandboxNetwork(deny_out=("0.0.0.0/0",)), False),
        ):
            handle = await provider.open(spec(network_policy=policy))
            handles.append(handle)
            assert await connects(provider, handle, public, 443) == expected
        handle = handles[-1]
        bridge = provider._bridge(handle)
        await provider._host(
            f"/usr/sbin/iptables -D DOCKER-USER -i {bridge} -j {bridge}"
        )
        await provider._rules(handle, [], ["0.0.0.0/0"])
        assert not await connects(provider, handle, public, 443)
        exact = await provider.open(
            spec(
                network_policy=SandboxNetwork(
                    deny_out=("0.0.0.0/0",), allow_out=("example.com",)
                )
            )
        )
        handles.append(exact)
        assert await connects(provider, exact, "example.com", 443)
        with pytest.raises(SandboxError, match="deny_out"):
            await provider.open(
                spec(network_policy=SandboxNetwork(deny_out=("0.0.0.0/0'; id #",)))
            )
        with pytest.raises(SandboxError, match="wildcard"):
            await provider.open(
                spec(
                    network_policy=SandboxNetwork(
                        deny_out=("0.0.0.0/0",), allow_out=("*.example.com",)
                    )
                )
            )
    finally:
        for handle in handles:
            await provider.terminate(handle)


async def test_no_reuse_foreign_handles_and_image(provider):
    for protocol in (
        SandboxProvider,
        SandboxEgressControl,
        SandboxWorkspaceHousekeeping,
    ):
        assert not isinstance(provider, protocol)
    reuse = WorkspaceReuse(
        provider=provider,
        journal=object(),
        fence=lambda: None,
        ttl_seconds=180,
        reaper=object(),
    )
    assert not reuse.enabled(spec())
    foreign = SandboxHandle(handle_id="historical-e2b", execution_key="old")
    for operation in (
        lambda: provider.terminate(foreign),
        lambda: run(provider, foreign, "true"),
    ):
        with pytest.raises(SandboxError) as caught:
            await operation()
        assert type(caught.value) is SandboxError
    handle = await provider.open(spec())
    try:
        await verify_image(provider, handle)
    finally:
        await provider.terminate(handle)


async def test_long_command_and_large_output(provider):
    # The waiter is bounded inside the io timeout and reissued until the command's deadline.
    short = GVisorSandboxProvider(io_timeout_seconds=6, runtime=provider.runtime)
    handle = await short.open(spec())
    try:
        result = await short.exec(
            handle, ExecRequest(command="sleep 8; echo done", timeout_seconds=20)
        )
        assert result.stdout == "done\n"
        result = await run(short, handle, "head -c 5000000 /dev/zero | tr '\\0' a")
        assert result.ok and result.stdout == "a" * 5_000_000
    finally:
        await short.terminate(handle)
