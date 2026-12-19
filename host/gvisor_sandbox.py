"""TRIAL Docker/runsc adapter composed through the runtime sandbox-provider seam."""

import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol, TypeAlias
from uuid import UUID, uuid4

import stats

if TYPE_CHECKING:
    import sandbox_pool

    SandboxPath: TypeAlias = str

    def validate_sandbox_path(path: SandboxPath) -> SandboxPath: ...

    class _NetworkPolicy(Protocol):
        kind: str
        deny_out: Sequence[str]
        allow_out: Sequence[str]

    class SandboxSpec(Protocol):
        capabilities: frozenset[str]
        network_policy: _NetworkPolicy
        execution_key: str
        cpu: float
        memory_mb: int
        timeout_seconds: int
        image: str

    class ExecRequest(Protocol):
        timeout_seconds: float
        cwd: str

        def model_dump(self, *, mode: str = ...) -> dict[str, Any]: ...

    class ExecResult:
        timed_out: bool

        @classmethod
        def model_validate(cls, obj: object) -> "ExecResult": ...

    class SandboxHandle:
        handle_id: str
        execution_key: str

        def __init__(self, *, handle_id: str, execution_key: str) -> None: ...

    class SandboxError(Exception): ...

    class SandboxCommandNotStarted(SandboxError): ...

    class SandboxGone(SandboxError): ...

    class SandboxOpenRefused(SandboxError): ...

    class SandboxPathNotFound(SandboxError): ...

    class SandboxTimeout(SandboxError):
        def __init__(
            self, message: str = "", *, command_stopped: bool = False
        ) -> None: ...

else:
    from sandbox_types import (
        ExecRequest,
        ExecResult,
        SandboxCommandNotStarted,
        SandboxError,
        SandboxGone,
        SandboxHandle,
        SandboxOpenRefused,
        SandboxPath,
        SandboxPathNotFound,
        SandboxSpec,
        SandboxTimeout,
        validate_sandbox_path,
    )

LABEL = "souk.gvisor"
KEY = "souk.execution-key"
# A remote endpoint's sandboxes carry its name; a bare handle is the host's own Docker.
HANDLE = re.compile(r"souk-gvisor-[0-9a-f]{32}(?:\.([a-z0-9-]+))?\Z")
DSTACK = "/var/run/dstack.sock"
# Set at boot in a CVM and served on /api/health, so a sandbox CVM's compose can pin it.
CLIENT_CERT: str | None = None
VERIFIER = "http://127.0.0.1:8091/verify"
IMAGE = re.compile(r"(?:[^\s]+@)?sha256:[0-9a-f]{64}\Z")
SAFE_PATH = "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/mar/bin"
PRIVATE = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
)
# Root owns the supervisor, request and atomic receipt; no user text becomes control output.
_RUN = r"""
import json, os, pathlib, signal, subprocess, sys, time
started = time.time()
root = pathlib.Path('/run/souk-commands')
root.mkdir(mode=0o700, exist_ok=True)
directory = root / sys.argv[1]
request = json.loads(sys.argv[2])
try:
    directory.mkdir(mode=0o700)
except FileExistsError:
    sys.exit(4)
(directory / 'request.tmp').write_text(sys.argv[2])
os.replace(directory / 'request.tmp', directory / 'request')
try:
    if not pathlib.Path(request['cwd']).is_dir():
        raise NotADirectoryError(request['cwd'])
    process = subprocess.Popen(
        ['/usr/bin/setpriv', '--reuid=user', '--regid=user', '--init-groups',
         '/bin/bash', '-c', 'cd -- "$1" || exit 125; exec /bin/bash -c "$2"',
         'souk-command', request['cwd'], request['command']],
        cwd='/', env={'HOME':'/home/user', 'USER':'user', 'LOGNAME':'user',
                      'PATH':sys.argv[3], 'LANG':'C.UTF-8'},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        out, err = process.communicate(
            None if request['stdin'] is None else request['stdin'].encode(),
            timeout=request['timeout_seconds'])
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        out, err = process.communicate()
    result = {'exit_code':process.returncode, 'stdout':out.decode(errors='backslashreplace'),
              'stderr':err.decode(errors='backslashreplace'), 'timed_out':timed_out}
except NotADirectoryError:
    result = {'path_not_found':True}
except OSError:
    result = {'not_started':True}
result.update(started=started, ended=time.time())
(directory / 'receipt.tmp').write_text(json.dumps(result))
os.replace(directory / 'receipt.tmp', directory / 'receipt')
"""
# Root; blocks up to argv[2] seconds for the receipt, then prints [request, receipt] (null if absent).
_WAIT = r"""
import json, pathlib, sys, time
directory = pathlib.Path('/run/souk-commands') / sys.argv[1]
end = time.monotonic() + float(sys.argv[2])
while not (directory / 'receipt').exists() and time.monotonic() < end:
    time.sleep(0.02)
print(json.dumps([(directory / n).read_text() if (directory / n).exists() else None
                  for n in ('request', 'receipt')]))
"""
_FILE = r"""
import pathlib, sys
p = pathlib.Path(sys.argv[2]).resolve()
if not any(p == r or r in p.parents for r in (pathlib.Path('/workspace'), pathlib.Path('/tmp'))):
    sys.exit(2)
try:
    if sys.argv[1] == 'upload':
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open('wb') as f:
            import shutil
            shutil.copyfileobj(sys.stdin.buffer, f)
    else:
        with p.open('rb') as f:
            import shutil
            shutil.copyfileobj(f, sys.stdout.buffer)
except FileNotFoundError:
    sys.exit(3)
"""


def client_identity(seed: bytes, named: bool = False) -> tuple[str, str]:
    """The host's Docker client key and its self-signed certificate, both fixed by the seed, so a
    sandbox CVM can pin the certificate across host releases. named: the subject carries the key's
    hash, so a CVM that admits several hosts can tell their certificates apart."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = Ed25519PrivateKey.from_private_bytes(seed)
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    common = (
        f"souk-host-{hashlib.sha256(raw).hexdigest()[:16]}" if named else "souk-host"
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2126, 1, 1, tzinfo=UTC))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(key, None)
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        certificate.public_bytes(serialization.Encoding.PEM).decode(),
    )


def dstack_client_identity(named: bool = False) -> tuple[str, str]:
    from sealing import dstack

    try:
        key = dstack(
            "GetKey", {"path": "souk/sandbox-client/ed25519", "algorithm": "ed25519"}
        )["key"]
    except RuntimeError as error:
        raise SandboxError(str(error)) from None
    return client_identity(bytes.fromhex(key), named)


def check_quote(
    verdict: Mapping[str, Any],
    certificate: str,
    endpoint: Mapping[str, Any],
    error: type[Exception] = SandboxError,
    what: str = "sandbox CVM",
) -> None:
    """Raise unless the verifier's verdict names this endpoint's CVM and binds its certificate."""
    details = verdict["details"]
    flags = ("quote_verified", "event_log_verified", "os_image_hash_verified")
    if verdict["is_valid"] is not True or not all(details[f] is True for f in flags):
        raise error(f"{what} quote did not verify: {verdict['reason']}")
    binding = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest()
    if details["report_data"] != binding.ljust(128, "0"):
        raise error(f"{what} quote does not bind its TLS certificate")
    info = details["app_info"]
    for key in ("app_id", "instance_id", "compose_hash", "os_image_hash"):
        if key in endpoint and info[key] != endpoint[key]:
            raise error(f"{what} {key} {info[key]} != {endpoint[key]}")


def fetch_json(url: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        json.dumps(body).encode() if body else None,
        {"Content-Type": "application/json"},
    )
    # The gate serves its evidence from memory; the verifier may first fetch collateral.
    with urllib.request.urlopen(request, timeout=300 if body else 30) as response:
        return json.load(response)


class GVisorSandboxProvider:
    # Appends a signed change record (records.py); serve.py sets it inside a CVM.
    record: Callable[[str, dict[str, Any]], object] | None = None

    def __init__(self, *, io_timeout_seconds: int, runtime: str = "runsc") -> None:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", runtime):
            raise SandboxError("invalid Docker runtime")
        self.io_timeout_seconds = io_timeout_seconds
        # Each receipt wait ends well inside _docker's io timeout and is then reissued.
        self.wait_seconds = min(10, io_timeout_seconds / 2)
        self.runtime = runtime
        self.image = os.environ.get("SOUK_SANDBOX_IMAGE", "")
        # handle id -> handle, and the open's timing until its first command
        self.live: dict[str, SandboxHandle] = {}
        self.timing: dict[
            str, tuple[float, float, dict[str, float], dict[str, float]]
        ] = {}
        # Runtime runs that ended: a stalled one that opens late is refused, not leaked.
        self.ended: set[str] = set()
        if not IMAGE.fullmatch(self.image):
            raise SandboxError("SOUK_SANDBOX_IMAGE must be digest-pinned")
        # name -> {"slots": n} for the host's own Docker ("local"), plus app_id, gateway (or host,
        # the machine's own name), compose_hash and os_image_hash for a sandbox CVM (and instance_id
        # for a replica).
        # Rebound, never mutated: other threads read it. A draining endpoint takes no new sandbox.
        self.endpoints: dict[str, Mapping[str, Any]] = json.loads(
            os.environ.get("SOUK_SANDBOX_ENDPOINTS", '{"local":{"slots":2}}')
        )
        if "local" not in self.endpoints or not all(
            re.fullmatch(r"[a-z0-9-]+", n) for n in self.endpoints
        ):
            raise SandboxError("SOUK_SANDBOX_ENDPOINTS needs local and [a-z0-9-] names")
        if sum(e["slots"] for e in self.endpoints.values()) < 1:
            raise SandboxError("SOUK_SANDBOX_ENDPOINTS has no slots")
        self.configured: set[str] = set(self.endpoints)
        self.flags: dict[str, tuple[str, ...]] = {"local": ()}
        self.certs: dict[str, str] = {}
        self.images: dict[str, str] = {"local": self.image}
        self.locks: dict[str, asyncio.Lock] = {}
        self.held, self.room = 0, threading.Condition()
        # Runs queued or active, set by the host for the autoscaler.
        self.demand = 0
        self.client: tuple[str, str] | None = None
        # In a CVM the client certificate is printed at every boot: a sandbox CVM's compose pins it.
        # Printed, since the runtime's logging isn't configured yet.
        if os.path.exists(DSTACK):
            self.client = dstack_client_identity()
            cert = base64.b64encode(self.client[1].encode()).decode()
            globals()["CLIENT_CERT"] = cert
            print(f"souk_sandbox_client cert={cert}", flush=True)
        self.autoscaler: sandbox_pool.Autoscaler | None = None
        if os.environ.get("SOUK_SANDBOX_POOL"):
            from sandbox_pool import Autoscaler

            self.autoscaler = Autoscaler(
                self, json.loads(os.environ["SOUK_SANDBOX_POOL"])
            )

    def endpoint(self, handle_id: str) -> str:
        match = HANDLE.fullmatch(handle_id)
        if not match:
            raise SandboxError("foreign sandbox handle")
        name = match[1] or "local"
        if name not in self.endpoints:
            raise SandboxError(f"unknown sandbox endpoint {name}")
        return name

    def counts(self) -> dict[str, int]:
        names = [self.endpoint(h) for h in list(self.live)]
        return {name: names.count(name) for name in self.endpoints}

    def capacity(self) -> int:
        return sum(
            int(e["slots"]) for e in self.endpoints.values() if not e.get("draining")
        )

    def add(self, name: str, endpoint: Mapping[str, Any]) -> None:
        """A verified sandbox CVM joins the pool; workers waiting for a slot see it."""
        with self.room:
            self.endpoints = {**self.endpoints, name: endpoint}
            self.room.notify_all()

    def drain(self, name: str) -> bool:
        """Stop placing on an endpoint that holds no sandbox, unless the runs already holding
        slots would then overfill the rest."""
        with self.room:
            endpoint = self.endpoints[name]
            if self.counts()[name] or self.held > self.capacity() - endpoint["slots"]:
                return False
            self.endpoints = {**self.endpoints, name: {**endpoint, "draining": True}}
            return True

    def remove(self, name: str, gone: bool = False) -> None:
        """gone: the CVM no longer runs, so its sandboxes are lost with it."""
        with self.room:
            if self.counts()[name] and not gone:
                raise SandboxError(f"endpoint {name} still holds sandboxes")
            for handle in [h for h in self.live if self.endpoint(h) == name]:
                self.live.pop(handle)
                self.timing.pop(handle, None)
            self.endpoints = {n: e for n, e in self.endpoints.items() if n != name}
        for held in (self.flags, self.certs, self.images):
            held.pop(name, None)

    @contextmanager
    def slot(self) -> Iterator[None]:
        """Held by a run worker around each run, so runs past the sandbox room stay queued.
        Every configured endpoint counts: one is verified at its first open, and a failed check
        refuses that run."""
        with self.room:
            self.room.wait_for(lambda: self.held < self.capacity())
            self.held += 1
        try:
            yield
        finally:
            with self.room:
                self.held -= 1
                self.room.notify()

    @staticmethod
    def address(endpoint: Mapping[str, Any]) -> tuple[str, str]:
        """The gate's evidence URL and Docker host: through Phala's gateway, or at the machine's own
        name (endpoint "host"), where the evidence is plain HTTP since it authenticates itself."""
        if "host" in endpoint:
            return f"http://{endpoint['host']}:8080/", f"tcp://{endpoint['host']}:2376"
        # A replica shares its app id with the others; the gateway also routes by instance id.
        name = endpoint.get("instance_id", endpoint["app_id"])
        return (
            f"https://{name}-8080.{endpoint['gateway']}/",
            f"tcp://{name}-2376s.{endpoint['gateway']}:443",
        )

    async def _at(
        self, handle: SandboxHandle, steps: dict[str, float] | None = None
    ) -> tuple[str, ...]:
        """Docker flags for the handle's endpoint. An open (with steps) first checks a sandbox CVM's
        certificate: a CVM or gate restart makes a new one, verified like the first."""
        name = self.endpoint(handle.handle_id)
        opening, steps = steps is not None, {} if steps is None else steps
        if name == "local" or (name in self.flags and not opening):
            return self.flags[name]
        async with self.locks.setdefault(name, asyncio.Lock()):
            started = time.monotonic()
            try:
                endpoint = self.endpoints[name]
                evidence = await asyncio.to_thread(
                    fetch_json, self.address(endpoint)[0]
                )
                if self.certs.get(name) != evidence["certificate"]:
                    self.flags.pop(name, None)
                    self.certs.pop(name, None)
                    await self._connect(name, endpoint, evidence, steps)
            except Exception as error:
                # The runtime keeps only the run's outcome; this is where the cause shows.
                logging.error(
                    "souk_sandbox_endpoint_refused endpoint=%s error=%r", name, error
                )
                raise
            steps["verify"] = time.monotonic() - started - steps.get("image", 0)
        return self.flags[name]

    async def connect(
        self,
        name: str,
        endpoint: Mapping[str, Any],
        evidence: Mapping[str, Any],
        steps: dict[str, float],
    ) -> None:
        await self._connect(name, endpoint, evidence, steps)

    async def _connect(
        self,
        name: str,
        endpoint: Mapping[str, Any],
        evidence: Mapping[str, Any],
        steps: dict[str, float],
    ) -> None:
        """Verify a sandbox CVM, before its first use and whenever its certificate changes, and
        load the sandbox image into it."""
        if self.client is None:
            raise SandboxError("remote sandbox endpoints need the dstack socket")
        # The verifier checks the measured image against our pin, never the gate's own claim.
        vm_config = dict(
            json.loads(evidence["vm_config"]), os_image_hash=endpoint["os_image_hash"]
        )
        verdict = await asyncio.to_thread(
            fetch_json,
            VERIFIER,
            dict(attestation=evidence["attestation"], vm_config=json.dumps(vm_config)),
        )
        check_quote(verdict, evidence["certificate"], endpoint)
        loading = time.monotonic()
        directory = os.path.join(tempfile.gettempdir(), f"souk-sandbox-{name}")
        os.makedirs(directory, 0o700, exist_ok=True)
        for file, text in zip(
            ("cacert.pem", "key.pem", "cert.pem"),
            (evidence["certificate"], *self.client),
        ):
            with open(os.path.join(directory, file), "w") as f:
                f.write(text)
        flags = (
            "--host",
            self.address(endpoint)[1],
            "--tlsverify",
            *(f"--tls{k}={directory}/{k}.pem" for k in ("cacert", "cert", "key")),
        )
        image = (
            (await self._checked("image", "inspect", "--format", "{{.Id}}", self.image))
            .decode()
            .strip()
        )
        # shortcut: the host loads its sandbox image into each CVM (the package is private and the
        # CVM holds no registry credential); a registry the CVM can read would skip the copy.
        if (await self._docker("image", "inspect", image, at=flags))[0]:
            process = await asyncio.create_subprocess_exec(
                "bash",
                "-o",
                "pipefail",
                "-c",
                'docker save "$0" | docker "$@" load -q',
                self.image,
                *flags,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, err = await asyncio.wait_for(
                process.communicate(), self.io_timeout_seconds
            )
            if process.returncode:
                raise SandboxError(f"sandbox image load into {name} failed: {err!r}")
            await self._checked("image", "inspect", image, at=flags)
        # A stopped container keeps the image through the CVM's prune of unused images at boot.
        await self._checked("rm", "-f", "souk-gvisor-image", at=flags)
        await self._checked(
            "create",
            "--name",
            "souk-gvisor-image",
            "--network",
            "none",
            image,
            at=flags,
        )
        steps["image"] = time.monotonic() - loading
        logging.info("souk_sandbox_endpoint_verified endpoint=%s image=%s", name, image)
        self.images[name] = image
        self.flags[name] = flags
        self.certs[name] = evidence["certificate"]

    async def _docker(
        self,
        *args: str,
        at: Sequence[str] = (),
        data: bytes | None = None,
        source: BinaryIO | None = None,
        target: BinaryIO | None = None,
    ) -> tuple[int | None, bytes, bytes]:
        try:
            process = await asyncio.create_subprocess_exec(
                "docker",
                *at,
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=target if target is not None else asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise SandboxError("Docker client could not start") from error
        try:

            async def exchange() -> tuple[bytes | None, bytes]:
                if source is None:
                    return await process.communicate(data)
                stdin, stdout, stderr = process.stdin, process.stdout, process.stderr
                if stdin is None or stderr is None:
                    raise SandboxError("Docker client streams unavailable")

                async def feed(src: BinaryIO) -> None:
                    try:
                        while chunk := src.read(65536):
                            stdin.write(chunk)
                            await stdin.drain()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    finally:
                        stdin.close()

                async def read_stdout() -> bytes | None:
                    return None if stdout is None else await stdout.read()

                _, out, err, _ = await asyncio.gather(
                    feed(source), read_stdout(), stderr.read(), process.wait()
                )
                return out, err

            out, err = await asyncio.wait_for(exchange(), self.io_timeout_seconds)
        except BaseException as error:
            if process.returncode is None:
                process.kill()
            await process.wait()
            if isinstance(error, TimeoutError):
                raise SandboxTimeout(
                    "Docker operation timed out; outcome unconfirmed"
                ) from error
            raise
        return process.returncode, out or b"", err

    async def checked(
        self, *args: str, at: Sequence[str] = (), data: bytes | None = None
    ) -> bytes:
        return await self._checked(*args, at=at, data=data)

    async def _checked(
        self, *args: str, at: Sequence[str] = (), data: bytes | None = None
    ) -> bytes:
        code, out, err = await self._docker(*args, at=at, data=data)
        if code:
            raise SandboxError(err.decode(errors="replace"))
        return out

    async def resolve_image(self, image: str) -> str:
        # Runtime's E2B alias is deliberately mapped to the operator's pinned Docker image.
        if self.image.count(":") == 1:
            return self.image
        return (
            (await self._checked("image", "inspect", "--format", "{{.Id}}", self.image))
            .decode()
            .strip()
        )

    def _name(self, handle: SandboxHandle) -> str:
        self.endpoint(handle.handle_id)
        return handle.handle_id

    async def _present(self, handle: SandboxHandle) -> str:
        name = self._name(handle)
        rows = await self._checked(
            "ps",
            "-a",
            "--filter",
            f"name=^/{name}$",
            "--format",
            '[{{json .State}},{{json (.Label "souk.gvisor")}},{{json (.Label "souk.execution-key")}}]',
            at=await self._at(handle),
        )
        if not rows.strip():
            return ""
        state, owner, key = json.loads(rows)
        if owner != "1" or key != handle.execution_key:
            raise SandboxError("sandbox allocation identity mismatch")
        return state

    async def _attach(self, handle: SandboxHandle) -> None:
        if await self._present(handle) != "running":
            raise SandboxGone("sandbox expired or was removed")

    def _exec_args(
        self, handle: SandboxHandle, *, root: bool = False
    ) -> tuple[str, ...]:
        return (
            "exec",
            "-i",
            "--user",
            "0" if root else "user",
            "--workdir",
            "/",
            "--env",
            f"PATH={SAFE_PATH}",
            self._name(handle),
        )

    async def _failure(self, handle: SandboxHandle, err: bytes) -> SandboxError:
        code, _, _ = await self._docker(
            *self._exec_args(handle, root=True),
            "/usr/bin/true",
            at=await self._at(handle),
        )
        if code and await self._present(handle) != "running":
            return SandboxGone("sandbox expired or was removed")
        return SandboxError(err.decode(errors="replace"))

    @staticmethod
    def _bridge(handle: SandboxHandle) -> str:
        return "sg" + handle.handle_id[32:44]

    async def _host(self, handle: SandboxHandle, script: str) -> bytes:
        # Runs next to the daemon it guards, from the image that endpoint holds.
        return await self._checked(
            "run",
            "--rm",
            "--runtime",
            "runc",
            "--network",
            "host",
            "--mount",
            "type=bind,src=/run,dst=/host-run",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--user",
            "0",
            "--entrypoint",
            "/bin/sh",
            self.images[self.endpoint(handle.handle_id)],
            "-ec",
            script,
            at=await self._at(handle),
        )

    async def _rules(
        self,
        handle: SandboxHandle,
        allow: Sequence[str],
        deny: Sequence[str],
        *,
        remove: bool = False,
    ) -> None:
        bridge = self._bridge(handle)
        hooks = [
            f"-A {hook} -i {bridge} -j {bridge}" for hook in ("INPUT", "DOCKER-USER")
        ]
        rules = [
            f":{bridge} - [0:0]",
            f"-A {bridge} -m addrtype --dst-type LOCAL -j DROP",
        ]
        rules += [f"-A {bridge} -d {net} -j DROP" for net in PRIVATE]
        rules += [f"-A {bridge} -d {net} -j ACCEPT" for net in allow]
        rules += [f"-A {bridge} -d {net} -j DROP" for net in deny]
        rules += [f"-A {bridge} -j ACCEPT"]
        # A single restore transaction also repairs partial rules without exposing live workloads.
        selected = " ".join(f"-e '{h}'" for h in hooks)
        additions = "\n".join(h.replace("-A ", "-I ", 1) for h in hooks)
        body = "\n".join(rules)
        if remove:
            body, additions = f":{bridge} - [0:0]", f"-X {bridge}"
        await self._host(
            handle,
            f"exec 9>/host-run/souk-gvisor-egress.lock; /usr/bin/flock 9\n"
            f"r=$(/usr/sbin/iptables -S)\n"
            f"{{ printf '%s\\n' '*filter' '{body}'; "
            f"printf '%s\\n' \"$r\" | /usr/bin/grep -Fx {selected} | /usr/bin/sed 's/^-A/-D/'; "
            f"printf '%s\\n' '{additions}' COMMIT; }} | /usr/sbin/iptables-restore --wait --noflush",
        )

    async def open(self, spec: SandboxSpec) -> SandboxHandle:
        started = time.monotonic()
        if spec.capabilities != frozenset({"shell"}):
            raise SandboxError("gVisor supports shell only")
        if spec.network_policy.kind == "connector_egress":
            raise SandboxError("gVisor does not support ConnectorEgressPolicy")
        if spec.execution_key.split(":")[0] in self.ended:
            raise SandboxError("sandbox open after its run ended")
        # Reserve the slot before the first await, and under the lock a drain takes.
        with self.room:
            counts = self.counts()
            free: dict[str, int] = {
                n: int(e["slots"]) - counts[n]
                for n, e in self.endpoints.items()
                if not e.get("draining")
            }
            name = max(free, key=free.__getitem__)
            # Runs wait for a slot first, so this shows a leak or a drain racing a held slot.
            if free[name] < 1:
                logging.warning("souk_sandbox_oversubscribed counts=%s", counts)
            handle = SandboxHandle(
                handle_id="souk-gvisor-"
                + uuid4().hex
                + ("" if name == "local" else f".{name}"),
                execution_key=spec.execution_key,
            )
            self.live[handle.handle_id] = handle
        # A replica's generated name counts as "replica".
        label = name if name in self.configured else "replica"
        ok = False
        try:
            opened = await self._open(spec, handle, started)
            ok = True
        finally:
            if not ok:
                self.live.pop(handle.handle_id, None)
                stats.count("sandbox", label, "failed")
        stats.count("sandbox", label, "ok")
        return opened

    async def _resolve_egress(
        self, spec: SandboxSpec
    ) -> tuple[list[str], list[str], list[str]]:
        allow: list[str] = []
        deny: list[str] = []
        hosts: list[str] = []
        if spec.network_policy.kind != "sandbox_network":
            return allow, deny, hosts
        try:
            deny = [
                str(ipaddress.IPv4Network(value))
                for value in spec.network_policy.deny_out
            ]
        except ValueError:
            raise SandboxError("deny_out takes IPv4 addresses or CIDRs") from None
        for value in spec.network_policy.allow_out:
            if value.startswith("*."):
                raise SandboxError("wildcard egress domains are unsupported")
            try:
                allow.append(str(ipaddress.IPv4Network(value)))
            except ValueError:
                try:
                    answers = await asyncio.wait_for(
                        asyncio.get_running_loop().getaddrinfo(
                            value,
                            None,
                            family=socket.AF_INET,
                            type=socket.SOCK_STREAM,
                        ),
                        self.io_timeout_seconds,
                    )
                except (OSError, TimeoutError) as error:
                    raise SandboxError("egress domain resolution failed") from error
                for address in sorted({str(row[4][0]) for row in answers}):
                    allow.append(address + "/32")
                    hosts.extend(("--add-host", f"{value}:{address}"))
        return allow, deny, hosts

    def _container_run_args(
        self, spec: SandboxSpec, handle: SandboxHandle, hosts: list[str]
    ) -> list[str]:
        return [
            "run",
            "-d",
            "--rm",
            "--init",
            "--name",
            handle.handle_id,
            "--runtime",
            self.runtime,
            "--network",
            handle.handle_id,
            "--dns",
            "1.1.1.1",
            "--sysctl",
            "net.ipv6.conf.all.disable_ipv6=1",
            "--security-opt",
            "no-new-privileges",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "DAC_OVERRIDE",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "SETUID",
            "--cap-add",
            "SETGID",
            "--cap-add",
            "KILL",
            "--pids-limit",
            "1152" if self.runtime.startswith("runsc") else "512",
            "--cpus",
            str(spec.cpu),
            "--memory",
            f"{spec.memory_mb}m",
            "--memory-swap",
            f"{spec.memory_mb}m",
            "--label",
            f"{LABEL}=1",
            "--label",
            f"{KEY}={spec.execution_key}",
            *hosts,
            "--user",
            "user",
            "--entrypoint",
            "/bin/sleep",
            self.images[self.endpoint(handle.handle_id)],
            str(spec.timeout_seconds),
        ]

    async def _open(
        self, spec: SandboxSpec, handle: SandboxHandle, started: float
    ) -> SandboxHandle:
        # A sandbox CVM that fails verification refuses the run; it never falls back to local.
        steps: dict[str, float] = {"verify": 0.0, "image": 0.0}
        at = await self._at(handle, steps)
        # Waiting while another open verifies the endpoint and loads its image.
        steps["wait"] = time.monotonic() - started - steps["verify"] - steps["image"]
        if spec.image != self.image and spec.image != await self.resolve_image(
            spec.image
        ):
            raise SandboxError("sandbox image differs from configured pinned image")
        allow, deny, hosts = await self._resolve_egress(spec)
        bridge = self._bridge(handle)
        laps = [time.monotonic()]
        await self._checked(
            "network",
            "create",
            "--label",
            f"{LABEL}=1",
            "--label",
            f"{KEY}={spec.execution_key}",
            "--opt",
            "com.docker.network.bridge.enable_icc=false",
            "--opt",
            f"com.docker.network.bridge.name={bridge}",
            handle.handle_id,
            at=at,
        )
        laps.append(time.monotonic())
        try:
            await self._rules(handle, allow, deny)
            laps.append(time.monotonic())
            await self._checked(*self._container_run_args(spec, handle, hosts), at=at)
            laps.append(time.monotonic())
            # Bypass Docker's embedded resolver, which would evade IP egress rules.
            await self._checked(
                *self._exec_args(handle, root=True),
                "/bin/sh",
                "-c",
                "printf 'nameserver 1.1.1.1\n' > /etc/resolv.conf",
                at=at,
            )
            laps.append(time.monotonic())
        except BaseException as error:
            await self.terminate(handle)
            if type(error) is SandboxError:
                raise SandboxOpenRefused(
                    "sandbox allocation refused and removed"
                ) from error
            raise
        names = ("network", "rules", "container", "resolv")
        calls = {k: b - a for k, a, b in zip(names, laps, laps[1:])}
        self.timing[handle.handle_id] = (started, time.monotonic(), steps, calls)
        # shortcut: the short-lived rule and image-holder helpers aren't recorded; record them once
        # members audit endpoints rather than runs.
        if self.record:
            name = self.endpoint(handle.handle_id)
            self.record(
                "container_start",
                {
                    "endpoint": name,
                    "image": self.images[name],
                    "container": handle.handle_id,
                    "run": spec.execution_key,
                },
            )
        return handle

    async def exec(self, handle: SandboxHandle, request: ExecRequest) -> ExecResult:
        try:
            return await self.exec_recoverable(
                handle, request, execution_id=str(uuid4()), recover=False
            )
        except asyncio.CancelledError:
            await asyncio.shield(self.terminate(handle))
            raise

    async def _wait_receipt(
        self,
        handle: SandboxHandle,
        identity: str,
        request_json: str,
        timeout_seconds: float,
        root: Sequence[str],
        at: Sequence[str],
    ) -> tuple[str, int]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds + self.io_timeout_seconds
        rounds = 0
        receipt: str | None = None
        while receipt is None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SandboxTimeout("command receipt unavailable; outcome unknown")
            rounds += 1
            code, out, err = await self._docker(
                *root,
                "/usr/local/bin/python3",
                "-I",
                "-c",
                _WAIT,
                identity,
                str(min(self.wait_seconds, remaining)),
                at=at,
            )
            if code:
                raise await self._failure(handle, err)
            try:
                stored, receipt = json.loads(out)
            except ValueError as error:
                raise SandboxError(
                    f"unreadable receipt wait output: {out!r}"
                ) from error
            if stored is not None and stored != request_json:
                raise SandboxError("recoverable request identity mismatch")
        return receipt, rounds

    async def exec_recoverable(
        self,
        handle: SandboxHandle,
        request: ExecRequest,
        *,
        execution_id: str,
        recover: bool,
    ) -> ExecResult:
        identity = str(UUID(execution_id))
        entered = time.monotonic()
        await self._attach(handle)
        # Only the first command is timed, even if it fails.
        timing = self.timing.pop(handle.handle_id, None)
        request_json = json.dumps(request.model_dump(mode="json"), sort_keys=True)
        root = self._exec_args(handle, root=True)
        at = await self._at(handle)
        attached = time.monotonic()
        if not recover:
            try:
                code, _, err = await self._docker(
                    "exec",
                    "-d",
                    "--user",
                    "0",
                    "--workdir",
                    "/",
                    self._name(handle),
                    "/usr/local/bin/python3",
                    "-I",
                    "-c",
                    _RUN,
                    identity,
                    request_json,
                    SAFE_PATH,
                    at=at,
                )
            except SandboxError as error:
                if isinstance(error.__cause__, OSError):
                    raise SandboxCommandNotStarted(
                        "Docker client did not dispatch command"
                    ) from error
                raise
            if code:
                raise await self._failure(handle, err)
        dispatched = time.monotonic()
        receipt, rounds = await self._wait_receipt(
            handle, identity, request_json, request.timeout_seconds, root, at
        )
        waited = time.monotonic()
        payload: dict[str, Any] = json.loads(receipt)
        # A receipt from before the supervisor recorded its clock has no command time.
        cmd_started, cmd_ended = (
            payload.pop("started", None),
            payload.pop("ended", None),
        )
        command_ms = -1.0 if cmd_started is None else (cmd_ended - cmd_started) * 1000
        run, endpoint = (
            handle.execution_key.split(":")[0],
            self.endpoint(handle.handle_id),
        )
        logging.info(
            "souk_sandbox_exec run=%s endpoint=%s first=%d recover=%d attach_ms=%d"
            " dispatch_ms=%d receipt_wait_ms=%d exec_ms=%d command_ms=%d rounds=%d",
            run,
            endpoint,
            timing is not None,
            recover,
            (attached - entered) * 1000,
            (dispatched - attached) * 1000,
            (waited - dispatched) * 1000,
            (waited - entered) * 1000,
            command_ms,
            rounds,
        )
        if payload.get("path_not_found"):
            raise SandboxPathNotFound(request.cwd)
        if payload.get("not_started"):
            raise SandboxCommandNotStarted("command spawn failed")
        result = ExecResult.model_validate(payload)
        if result.timed_out:
            raise SandboxTimeout("sandbox command timed out", command_stopped=True)
        if timing:
            self._log_first_command(run, endpoint, timing, entered, waited, command_ms)
        return result

    def _log_first_command(
        self,
        run: str,
        endpoint: str,
        timing: tuple[float, float, dict[str, float], dict[str, float]],
        entered: float,
        waited: float,
        command_ms: float,
    ) -> None:
        started, opened, steps, calls = timing
        logging.info(
            "souk_sandbox_first_command run=%s endpoint=%s open_ms=%d"
            " wait_ms=%d verify_ms=%d image_ms=%d create_ms=%d first_command_ms=%d"
            " network_ms=%d rules_ms=%d container_ms=%d resolv_ms=%d"
            " gap_ms=%d exec_ms=%d command_ms=%d",
            run,
            endpoint,
            (opened - started) * 1000,
            steps["wait"] * 1000,
            steps["verify"] * 1000,
            steps["image"] * 1000,
            (opened - started - sum(steps.values())) * 1000,
            (time.monotonic() - started) * 1000,
            *(v * 1000 for v in calls.values()),
            (entered - opened) * 1000,
            (waited - entered) * 1000,
            command_ms,
        )

    async def _file(
        self,
        handle: SandboxHandle,
        action: str,
        path: SandboxPath,
        *,
        source: BinaryIO | None = None,
        target: BinaryIO | None = None,
    ) -> bytes:
        validate_sandbox_path(path)
        await self._attach(handle)
        code, out, err = await self._docker(
            *self._exec_args(handle),
            "/usr/local/bin/python3",
            "-I",
            "-c",
            _FILE,
            action,
            path,
            source=source,
            target=target,
            at=await self._at(handle),
        )
        if code == 3:
            raise SandboxPathNotFound(path)
        if code:
            raise await self._failure(handle, err)
        return out

    async def start_pipe(
        self, handle: SandboxHandle, *command: str
    ) -> asyncio.subprocess.Process:
        """Start an interactive piped process inside the gVisor container (used for MCP relay)."""
        await self._attach(handle)
        at = await self._at(handle)
        return await asyncio.create_subprocess_exec(
            "docker",
            *at,
            *self._exec_args(handle),
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

    async def upload(
        self, handle: SandboxHandle, source: BinaryIO, path: SandboxPath
    ) -> None:
        await self._file(handle, "upload", path, source=source)

    async def download(self, handle: SandboxHandle, path: SandboxPath) -> BinaryIO:
        target = tempfile.TemporaryFile()
        ok = False
        try:
            await self._file(handle, "download", path, target=target)
            target.seek(0)
            ok = True
            return target
        finally:
            if not ok:
                target.close()

    async def release(self, run_id: str) -> None:
        """Remove the sandboxes a finished run left open: on its deadline the runtime abandons
        them without terminate."""
        self.ended.add(run_id)
        for handle in [
            h for h in self.live.values() if h.execution_key.startswith(f"{run_id}:")
        ]:
            logging.warning(
                "souk_sandbox_released run=%s handle=%s", run_id, handle.handle_id
            )
            await self.terminate(handle)

    async def terminate(self, handle: SandboxHandle) -> None:
        # One at a time per sandbox: a cancelled run's own cleanup can race release.
        async with self.locks.setdefault(handle.handle_id, asyncio.Lock()):
            await self._terminate(handle)

    async def _terminate(self, handle: SandboxHandle) -> None:
        # Checks the certificate like an open: after a gate restart the cached flags would fail.
        at = await self._at(handle, {})
        present = await self._present(handle)
        if present:
            await self._checked("rm", "-f", self._name(handle), at=at)
            if self.record:
                self.record("container_stop", {"container": handle.handle_id})
        networks = await self._checked(
            "network",
            "ls",
            "--filter",
            f"name=^{self._name(handle)}$",
            "--format",
            "{{.Name}}",
            at=at,
        )
        if networks.strip():
            network = json.loads(
                await self._checked("network", "inspect", handle.handle_id, at=at)
            )[0]
            if (
                network["Labels"].get(LABEL) != "1"
                or network["Labels"].get(KEY) != handle.execution_key
            ):
                raise SandboxError("foreign sandbox network")
            await self._rules(handle, [], [], remove=True)
            await self._checked("network", "rm", handle.handle_id, at=at)
        self.live.pop(handle.handle_id, None)
        self.timing.pop(handle.handle_id, None)
