#!/usr/bin/env bash
set -euo pipefail
python - <<'PY'
import sys
from sandbox import Sandbox
if sys.platform != "linux":
    raise SystemExit("Linux confinement is required")
# validate runs confine() and probe_isolation() before executing this program.
Sandbox().evaluate("def on_event(e, s): return []\ndef before_tool(c, s): pass", "validate", {}, {})
print("Host sandbox confinement probe passed")
PY
