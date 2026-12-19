"""Local, networkless compute for fixture workspace runs; never production."""

import asyncio
import io
import shlex
import subprocess
from functools import cache
from hashlib import sha256
from threading import Lock
from typing import BinaryIO
from uuid import uuid4

from managed_agent_runtime.contracts.paths import SandboxPath, validate_sandbox_path
from managed_agent_runtime.domain.sandbox import ExecRequest, ExecResult, SandboxSpec
from managed_agent_runtime.ports.sandbox import (
    SandboxError,
    SandboxGone,
    SandboxHandle,
    SandboxPathNotFound,
    SandboxTimeout,
)
from managed_agent_runtime.sandboxes.image import (
    BASE_IMAGE_DIGEST,
    BASE_IMAGE_REPOSITORY,
    REQUIRED_TOOLS,
    WORKSPACE_DIRECTORIES,
)

WORKSPACE_TOOLS = {
    name: REQUIRED_TOOLS[name]
    for name in ("bash", "git", "grep", "tar", "python3", "pillow")
}
RECIPE = f"""FROM {BASE_IMAGE_REPOSITORY}@{BASE_IMAGE_DIGEST}
RUN apt-get update && apt-get install -y --no-install-recommends bash git grep tar \\
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pillow=={WORKSPACE_TOOLS["pillow"]}
RUN useradd --create-home user && mkdir -p {" ".join(WORKSPACE_DIRECTORIES)} \\
    && chown -R user:user /workspace
WORKDIR /workspace
"""
_BUILD_LOCK = Lock()


@cache
def _build_image():
    tag = "souk-workspace-fixture:" + sha256(RECIPE.encode()).hexdigest()
    try:
        subprocess.run(
            ["docker", "build", "--platform", "linux/amd64", "-t", tag, "-"],
            input=RECIPE.encode(),
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise SandboxError(f"fixture image build failed: {error}") from error
    return tag


def _image():
    with _BUILD_LOCK:
        return _build_image()


# Resolve inside the container, so symlinks cannot turn file I/O into root access.
_FILE_PATH = """import pathlib, sys
path = pathlib.Path(sys.argv[1]).resolve()
if not any(path == root or root in path.parents
           for root in (pathlib.Path('/workspace'), pathlib.Path('/tmp'))):
    sys.exit(2)
"""


class DockerSandboxProvider:
    # shortcut: no recovery or credential egress; add only for fixtures exercising those ports.
    def __init__(self, *, io_timeout_seconds: int):
        self.io_timeout_seconds = io_timeout_seconds
        self.handles: dict[str, SandboxHandle] = {}

    async def _docker(self, *args, data=None, timeout=None):
        try:
            process = await asyncio.create_subprocess_exec(
                "docker",
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise SandboxError("Docker could not start") from error
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(data), timeout=timeout
            )
        except BaseException:
            if process.returncode is None:
                process.kill()
            await process.wait()
            raise
        return process.returncode, stdout, stderr

    async def _checked(self, *args, data=None):
        try:
            code, stdout, stderr = await self._docker(
                *args, data=data, timeout=self.io_timeout_seconds
            )
        except TimeoutError as error:
            raise SandboxTimeout("Docker control operation timed out") from error
        if code:
            raise SandboxError(stderr.decode(errors="replace"))
        return stdout

    async def open(self, spec: SandboxSpec) -> SandboxHandle:
        if spec.capabilities != frozenset({"shell"}):
            raise SandboxError("fixture supports shell only")
        if spec.network_policy.kind != "provider_default":
            raise SandboxError("fixture does not support credential egress")
        tag = await asyncio.to_thread(_image)
        handle = SandboxHandle(
            handle_id="souk-fixture-" + uuid4().hex,
            execution_key=spec.execution_key,
        )
        self.handles[handle.handle_id] = handle
        try:
            await self._checked(
                "run",
                "--detach",
                "--rm",
                "--network",
                "none",
                "--platform",
                "linux/amd64",
                "--name",
                handle.handle_id,
                "--cpus",
                str(spec.cpu),
                "--memory",
                f"{spec.memory_mb}m",
                tag,
                "sleep",
                str(spec.timeout_seconds),
            )
        except BaseException:
            await self.terminate(handle)
            raise
        return handle

    def _owned(self, handle):
        if self.handles.get(handle.handle_id) != handle:
            raise SandboxGone("fixture sandbox has no matching allocation")

    async def _execute(self, handle, command, *, cwd, data, timeout):
        self._owned(handle)
        validate_sandbox_path(cwd)
        try:
            code, stdout, stderr = await self._docker(
                "exec",
                "--interactive",
                "--user",
                "user",
                "--workdir",
                cwd,
                handle.handle_id,
                "bash",
                "-c",
                command,
                data=data,
                timeout=timeout,
            )
        except (TimeoutError, asyncio.CancelledError) as error:
            # Killing only the Docker client leaves its command running in the container.
            await self.terminate(handle)
            if isinstance(error, asyncio.CancelledError):
                raise
            raise SandboxTimeout(
                "fixture command timed out; container removed", command_stopped=True
            ) from error
        if code:
            running = await self._checked(
                "ps", "--quiet", "--no-trunc", "--filter", f"name=^/{handle.handle_id}$"
            )
            if not running.strip():
                raise SandboxGone("fixture sandbox expired or was removed")
        return code, stdout, stderr

    async def exec(self, handle: SandboxHandle, request: ExecRequest) -> ExecResult:
        code, stdout, stderr = await self._execute(
            handle,
            request.command,
            cwd=request.cwd,
            data=None if request.stdin is None else request.stdin.encode(),
            timeout=request.timeout_seconds,
        )
        return ExecResult(
            exit_code=code,
            stdout=stdout.decode(errors="backslashreplace"),
            stderr=stderr.decode(errors="backslashreplace"),
            timed_out=False,
        )

    async def _file(self, handle, path, script, data=None):
        validate_sandbox_path(path)
        return await self._execute(
            handle,
            f"python3 -c {shlex.quote(_FILE_PATH + script)} {shlex.quote(path)}",
            cwd="/tmp",
            data=data,
            timeout=self.io_timeout_seconds,
        )

    async def upload(
        self, handle: SandboxHandle, source: BinaryIO, path: SandboxPath
    ) -> None:
        code, _, stderr = await self._file(
            handle,
            path,
            "path.parent.mkdir(parents=True, exist_ok=True)\n"
            "path.write_bytes(sys.stdin.buffer.read())\n",
            source.read(),
        )
        if code:
            raise SandboxError(
                f"fixture upload failed: {stderr.decode(errors='replace')}"
            )

    async def download(self, handle: SandboxHandle, path: SandboxPath) -> BinaryIO:
        code, data, stderr = await self._file(
            handle,
            path,
            "try:\n    sys.stdout.buffer.write(path.read_bytes())\n"
            "except FileNotFoundError:\n    sys.exit(3)\n",
        )
        if code == 3:
            raise SandboxPathNotFound(path)
        if code:
            raise SandboxError(
                f"fixture download failed: {stderr.decode(errors='replace')}"
            )
        return io.BytesIO(data)

    async def terminate(self, handle: SandboxHandle) -> None:
        if handle.handle_id not in self.handles:
            return
        self._owned(handle)
        # Expiry uses --rm, so removal must also accept an already absent container.
        present = await self._checked(
            "ps", "--all", "--quiet", "--filter", f"name=^/{handle.handle_id}$"
        )
        if present.strip():
            await self._checked("rm", "--force", handle.handle_id)
        self.handles.pop(handle.handle_id)
