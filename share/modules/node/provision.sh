#!/bin/bash
set -euo pipefail
npm install -g --silent pnpm
mkdir -p /var/cache/ownenv/pnpm
chown 1000:1000 /var/cache/ownenv/pnpm
cat > /etc/npmrc <<'EOF'
store-dir=/var/cache/ownenv/pnpm
EOF
