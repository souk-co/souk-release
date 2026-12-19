#!/bin/sh
# Installs Souk's connector as the command `souk`: curl -fsSL {{origin}}/install | sh
# SOUK_BIN picks the folder (default ~/.local/bin). `souk update` fetches a newer one later.
set -eu
dir="${SOUK_BIN:-$HOME/.local/bin}"
if ! command -v python3 >/dev/null 2>&1 ||
  ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  echo "souk needs Python 3.10 or newer as python3; install it, then run this again." >&2
  exit 1
fi
if ! python3 -c 'import dcap_qvl' 2>/dev/null; then
  echo "souk checks a host's enclave quote with the Python package dcap-qvl; run python3 -m pip install dcap-qvl, then run this again." >&2
  exit 1
fi
mkdir -p "$dir"
curl -fsSL "{{origin}}/api/agent/connector" -o "$dir/souk.part"
chmod 755 "$dir/souk.part"
mv "$dir/souk.part" "$dir/souk"
echo "Installed $dir/souk"
case ":$PATH:" in
  *":$dir:"*) ;;
  *)
    echo "$dir is not on your PATH. Add this line to ~/.zshrc or ~/.bashrc, then open a new terminal:"
    echo "  export PATH=\"$dir:\$PATH\""
    ;;
esac
echo "Next: souk attest {{origin}}"
echo "      souk login {{origin}} you@example.com"
echo "MCP:  claude mcp add souk -- $dir/souk mcp"
