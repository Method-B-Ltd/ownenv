#!/usr/bin/env bash
set -euo pipefail
export HOME="${HOME:-/root}"
mkdir -p /usr/local/bin
curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /usr/local/bin
chmod 0755 /usr/local/bin/agy
rm -rf "$HOME/.cache/antigravity"
