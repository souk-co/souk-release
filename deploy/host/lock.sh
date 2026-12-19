#!/usr/bin/env bash
# Regenerate hash-pinned host dependencies strictly from host/pyproject.toml.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
uv pip compile "$repo/host/pyproject.toml" --generate-hashes \
  --python-version 3.13 --python-platform x86_64-manylinux_2_28 \
  --custom-compile-command "bash deploy/host/lock.sh" \
  --output-file "$work/requirements.txt"
cp "$work/requirements.txt" "$repo/deploy/host/requirements.txt"
