"""Self-contained gVisor sandbox image tool pins and cold-start self-check specification."""

from __future__ import annotations

WORKSPACE_ROOT = "/workspace"
WORKSPACE_DIRECTORIES: tuple[str, ...] = (
    f"{WORKSPACE_ROOT}/projects",
    f"{WORKSPACE_ROOT}/user-files",
    f"{WORKSPACE_ROOT}/.mar/skills",
    f"{WORKSPACE_ROOT}/.mar/memory",
    f"{WORKSPACE_ROOT}/.mar/apps",
    f"{WORKSPACE_ROOT}/.mar/artifacts",
    f"{WORKSPACE_ROOT}/.mar/cache",
)

SELF_CHECK_PATH = "/usr/local/bin/mar-selfcheck"
OPERATION_RUNNER_PATH = "/opt/mar/bin/run-operation"
OPERATION_RUNNER_NAME = "run-operation"

PARSE_LIBRARIES: dict[str, str] = {
    "pandas": "3.1.0",
    "numpy": "2.5.4",
    "openpyxl": "3.1.5",
    "xlrd": "2.0.2",
    "python-docx": "1.2.0",
    "python-pptx": "1.0.2",
    "pdfplumber": "0.11.10",
    "pdfminer.six": "20260107",
    "pypdfium2": "5.14.0",
    "python-dateutil": "3.0.0",
    "et_xmlfile": "2.0.0",
    "lxml": "6.1.3",
    "typing_extensions": "4.16.0",
    "XlsxWriter": "3.3.1",
    "charset-normalizer": "3.5.2",
    "cryptography": "50.0.2",
    "cffi": "2.1.1",
    "pycparser": "3.12",
    "six": "1.17.0",
    "tzdata": "2026.6",
}

REQUIRED_TOOLS: dict[str, str] = {
    "bash": "5.2.15",
    "git": "2.39.5",
    "grep": "3.8",
    "curl": "7.88.1",
    "tar": "1.34",
    "python3": "3.13.8",
    "pillow": "12.3.0",
    "pandas": PARSE_LIBRARIES["pandas"],
    "openpyxl": PARSE_LIBRARIES["openpyxl"],
    "xlrd": PARSE_LIBRARIES["xlrd"],
    "python-docx": PARSE_LIBRARIES["python-docx"],
    "python-pptx": PARSE_LIBRARIES["python-pptx"],
    "pdfplumber": PARSE_LIBRARIES["pdfplumber"],
    "uv": "0.9.2",
    "node": "22.20.0",
    "npm": "10.9.3",
    "pdfinfo": "22.12.0",
    OPERATION_RUNNER_NAME: "1.0.0",
}


def _installed_version(distribution: str) -> tuple[str, ...]:
    """Read package version from wheel metadata without importing heavy modules on cold start."""
    return (
        "python3",
        "-c",
        f"'import importlib.metadata as m; print(m.version(\"{distribution}\"))'",
    )


_PROBES: dict[str, tuple[str, ...]] = {
    "bash": ("bash", "--version"),
    "git": ("git", "--version"),
    "grep": ("grep", "--version"),
    "curl": ("curl", "--version"),
    "tar": ("tar", "--version"),
    "python3": ("python3", "--version"),
    "pillow": ("python3", "-c", "'import PIL; print(PIL.__version__)'"),
    "pandas": _installed_version("pandas"),
    "openpyxl": _installed_version("openpyxl"),
    "xlrd": _installed_version("xlrd"),
    "python-docx": _installed_version("python-docx"),
    "python-pptx": _installed_version("python-pptx"),
    "pdfplumber": _installed_version("pdfplumber"),
    "uv": ("uv", "--version"),
    "node": ("node", "--version"),
    "npm": ("npm", "--version"),
    "pdfinfo": ("pdfinfo", "-v"),
    OPERATION_RUNNER_NAME: (OPERATION_RUNNER_PATH, "--version"),
}


def _build_self_check_command() -> str:
    lines = [
        "set -u",
        "mar_probe() {",
        "  name=$1",
        "  shift",
        '  command -v "$1" >/dev/null 2>&1 || return 0',
        '  output=$("$@" 2>&1) || return 0',
        '  printf \'%s=%s\\n\' "$name" "$(printf \'%s\\n\' "$output" | head -n 1)"',
        "}",
    ]
    lines.extend(
        f"mar_probe {name} {' '.join(_PROBES[name])}" for name in REQUIRED_TOOLS
    )
    return "\n".join(lines)


SELF_CHECK_COMMAND = _build_self_check_command()
