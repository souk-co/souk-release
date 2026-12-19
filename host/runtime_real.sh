#!/usr/bin/env bash
# Local disposable integration harness (never a deployment); the env contract is in RUNTIME_SEAMS.md.
# PROVIDER_API_KEY enables live BYOK; PROVIDER_KEY / PROVIDER_MODEL default to deepseek / deepseek-flash.
# The S3 names from runtime_s3.py (plus E2B_API_KEY for workspace runs) select real storage;
# WEB_SEARCH_*_API_KEY and SOUK_DEV_PUBLIC_DNS=1 are optional.
# Tests set their own database, Redis and fixed test keys in the test process only.
set -euo pipefail
host_dir="$(cd "$(dirname "$0")" && pwd)"
runtime_dir="${RUNTIME_REPOSITORY:-$(dirname "$(dirname "$host_dir")")/managed-agent-runtime}"
export PYTHONPATH="$runtime_dir:$host_dir"
export PYTHONDONTWRITEBYTECODE=1
export SOUK_RUNTIME_REAL=1
cd "$host_dir"
exec "$runtime_dir/.venv/bin/python" -m pytest -q -s tests/test_runtime_runner.py
