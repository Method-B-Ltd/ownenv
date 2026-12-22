#!/bin/bash
set -euo pipefail
export UV_INSTALL_DIR=/usr/local/bin
curl -LsSf https://astral.sh/uv/install.sh | sh
mkdir -p /var/cache/ownenv/uv
chown 1000:1000 /var/cache/ownenv/uv
