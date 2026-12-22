#!/bin/bash
set -euo pipefail
curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /usr/local/bin
chmod 0755 /usr/local/bin/agy
rm -rf "${HOME:-/root}/.cache/antigravity"
