"""Disposable Docker PostgreSQL and Redis for runtime integration tests."""

import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = Path(
    os.environ.get("RUNTIME_REPOSITORY", ROOT.parent.parent / "managed-agent-runtime")
)
PYTHON = RUNTIME_DIR / ".venv/bin/python"
_PIN_FILE = ROOT.parent / "deploy/host/runtime.pin"
PIN = _PIN_FILE.read_text().strip() if _PIN_FILE.is_file() else ""
# Used when the checkout has no compose.local.yml: the images the runtime's compose pins.
IMAGES = {"postgres": "postgres:16.15-alpine", "redis": "redis:7.4.10-alpine"}


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


@contextmanager
def infrastructure(monkeypatch, *, object_mode="fixture-objects"):
    if (RUNTIME_DIR / ".git").exists():
        assert command("git", "-C", str(RUNTIME_DIR), "rev-parse", "HEAD") == PIN
    elif not (RUNTIME_DIR / "managed_agent_runtime" / "embedding.py").is_file():
        raise RuntimeError(
            "RUNTIME_REPOSITORY has neither a git checkout nor managed_agent_runtime.embedding"
        )
    compose_file = RUNTIME_DIR / "compose.local.yml"
    compose = (
        yaml.safe_load(compose_file.read_text())["services"]
        if compose_file.is_file()
        else {name: {"image": image} for name, image in IMAGES.items()}
    )
    ids = []
    try:
        urls = {}
        for name, port in [("postgres", 5432), ("redis", 6379)]:
            spec = next(
                v for v in compose.values() if v.get("image", "").startswith(name + ":")
            )
            options = (
                [
                    "-e",
                    "POSTGRES_DB=runtime",
                    "-e",
                    "POSTGRES_USER=runtime",
                    "-e",
                    "POSTGRES_PASSWORD=runtime-local",
                ]
                if name == "postgres"
                else []
            )
            if (
                name == "postgres"
                and os.environ.get("SOUK_SANDBOX_PROVIDER") == "gvisor"
            ):
                options = ["--tmpfs", "/var/lib/postgresql/data", *options]
            ident = command(
                "docker",
                "run",
                "--rm",
                "-d",
                *(
                    ["--label", "souk-gvisor-test=1"]
                    if os.environ.get("SOUK_SANDBOX_PROVIDER") == "gvisor"
                    else []
                ),
                "-p",
                f"127.0.0.1::{port}",
                *options,
                spec["image"],
            )
            ids.append(ident)
            mapped = command("docker", "port", ident, str(port)).rsplit(":", 1)[1]
            urls[name] = (
                f"postgresql://runtime:runtime-local@127.0.0.1:{mapped}/runtime"
                if name == "postgres"
                else f"redis://127.0.0.1:{mapped}/0"
            )
            # Readiness polling is orchestration, not a runtime timeout or admission limit.
            while subprocess.run(
                [
                    "docker",
                    "exec",
                    ident,
                    *(
                        ["pg_isready", "-U", "runtime"]
                        if name == "postgres"
                        else ["redis-cli", "ping"]
                    ),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode:
                time.sleep(0.1)
        monkeypatch.setenv("DATABASE_URL", urls["postgres"])
        monkeypatch.setenv("REDIS_URL", urls["redis"])
        if object_mode != "s3":
            monkeypatch.delenv("E2B_API_KEY", raising=False)
        env = dict(
            os.environ,
            DATABASE_URL=urls["postgres"],
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONPATH=str(RUNTIME_DIR),
        )
        subprocess.run(
            [
                str(PYTHON),
                "-m",
                "alembic",
                "-c",
                str(RUNTIME_DIR / "alembic.ini"),
                "upgrade",
                "head",
            ],
            cwd=RUNTIME_DIR,
            env=env,
            check=True,
        )
        yield urls
    finally:
        for ident in reversed(ids):
            subprocess.run(
                ["docker", "rm", "-f", "-v", ident], stdout=subprocess.DEVNULL
            )
