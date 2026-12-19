"""Provider-neutral sandbox contracts with zero required managed-agent-runtime dependency."""

from __future__ import annotations

import importlib
import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Any, TypeAlias, cast

SandboxPath: TypeAlias = str

_EGRESS_HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"\.[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def _native_validate_sandbox_path(value: str) -> str:
    if (
        "\x00" in value
        or "\\" in value
        or posixpath.normpath(value) != value
        or ".." in value.split("/")
        or not any(
            value == root or value.startswith(f"{root}/")
            for root in ("/workspace", "/tmp")
        )
    ):
        raise ValueError("sandbox path must be normalized below /workspace or /tmp")
    return value


def _is_ipv4_network(value: str) -> bool:
    try:
        IPv4Network(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class _NativeSandboxNetwork:
    allow_out: tuple[str, ...] = ()
    deny_out: tuple[str, ...] = ("0.0.0.0/0",)
    kind: str = "sandbox_network"

    def __post_init__(self) -> None:
        if not self.deny_out:
            raise ValueError("deny_out must contain at least one IPv4 address or CIDR")
        for entry in self.allow_out:
            if not _is_ipv4_network(entry) and not _EGRESS_HOST.fullmatch(
                entry.removeprefix("*.")
            ):
                raise ValueError(
                    "allow_out takes an IPv4 address, CIDR, domain or *.domain"
                )
        if not all(_is_ipv4_network(entry) for entry in self.deny_out):
            raise ValueError("deny_out takes an IPv4 address or CIDR")
        object.__setattr__(self, "allow_out", tuple(sorted(set(self.allow_out))))
        object.__setattr__(self, "deny_out", tuple(sorted(set(self.deny_out))))


@dataclass(frozen=True)
class _NativeSandboxSpec:
    execution_key: str
    workspace_snapshot_id: object
    image: str
    cpu: float
    memory_mb: int
    timeout_seconds: int
    capabilities: frozenset[str]
    network_policy: Any

    def __post_init__(self) -> None:
        if not self.execution_key or not self.image:
            raise ValueError("execution_key and image must be non-empty")
        if "shell" not in self.capabilities:
            raise ValueError("SandboxSpec requires shell capability")


@dataclass(frozen=True)
class _NativeExecRequest:
    command: str
    timeout_seconds: int
    cwd: str = "/workspace"
    stdin: str | None = None

    def __post_init__(self) -> None:
        if not self.command or "\x00" in self.command:
            raise ValueError("command must be non-empty and free of NUL")
        _native_validate_sandbox_path(self.cwd)
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    def model_dump(self, *, mode: str = "json") -> dict[str, Any]:
        _ = mode
        return {
            "command": self.command,
            "cwd": self.cwd,
            "stdin": self.stdin,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(frozen=True)
class _NativeExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    @classmethod
    def model_validate(cls, obj: object) -> _NativeExecResult:
        if not isinstance(obj, Mapping):
            raise ValueError("ExecResult payload must be a mapping")
        raw = cast("Mapping[str, object]", obj)
        exit_code = raw.get("exit_code")
        stdout = raw.get("stdout")
        stderr = raw.get("stderr")
        timed_out = raw.get("timed_out")
        if (
            type(exit_code) is not int
            or not isinstance(stdout, str)
            or not isinstance(stderr, str)
            or type(timed_out) is not bool
        ):
            raise ValueError("invalid ExecResult payload fields")
        return cls(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
        )


@dataclass(frozen=True)
class _NativeSandboxHandle:
    handle_id: str
    execution_key: str
    provider_origin_key: str | None = None


class _NativeSandboxError(Exception):
    pass


class _NativeSandboxTimeout(_NativeSandboxError):
    def __init__(self, detail: str = "", *, command_stopped: bool = False) -> None:
        super().__init__(detail)
        self.command_stopped = command_stopped


class _NativeSandboxPathNotFound(_NativeSandboxError):
    pass


class _NativeSandboxGone(_NativeSandboxError):
    pass


class _NativeSandboxCommandNotStarted(_NativeSandboxError):
    pass


class _NativeSandboxOpenRefused(_NativeSandboxError):
    pass


def _load_contracts() -> tuple[Any, ...]:
    try:
        paths_mod = importlib.import_module("managed_agent_runtime.contracts.paths")
        dom_mod = importlib.import_module("managed_agent_runtime.domain.sandbox")
        ports_mod = importlib.import_module("managed_agent_runtime.ports.sandbox")
        return (
            paths_mod.validate_sandbox_path,
            dom_mod.SandboxNetwork,
            dom_mod.SandboxSpec,
            dom_mod.ExecRequest,
            dom_mod.ExecResult,
            ports_mod.SandboxHandle,
            ports_mod.SandboxError,
            ports_mod.SandboxTimeout,
            ports_mod.SandboxPathNotFound,
            ports_mod.SandboxGone,
            ports_mod.SandboxCommandNotStarted,
            ports_mod.SandboxOpenRefused,
        )
    except (ImportError, ModuleNotFoundError):
        return (
            _native_validate_sandbox_path,
            _NativeSandboxNetwork,
            _NativeSandboxSpec,
            _NativeExecRequest,
            _NativeExecResult,
            _NativeSandboxHandle,
            _NativeSandboxError,
            _NativeSandboxTimeout,
            _NativeSandboxPathNotFound,
            _NativeSandboxGone,
            _NativeSandboxCommandNotStarted,
            _NativeSandboxOpenRefused,
        )


(
    validate_sandbox_path,
    SandboxNetwork,
    SandboxSpec,
    ExecRequest,
    ExecResult,
    SandboxHandle,
    SandboxError,
    SandboxTimeout,
    SandboxPathNotFound,
    SandboxGone,
    SandboxCommandNotStarted,
    SandboxOpenRefused,
) = _load_contracts()

__all__: Sequence[str] = (
    "ExecRequest",
    "ExecResult",
    "SandboxCommandNotStarted",
    "SandboxError",
    "SandboxGone",
    "SandboxHandle",
    "SandboxNetwork",
    "SandboxOpenRefused",
    "SandboxPath",
    "SandboxPathNotFound",
    "SandboxSpec",
    "SandboxTimeout",
    "validate_sandbox_path",
)
