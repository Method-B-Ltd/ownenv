#!/bin/bash
set -euo pipefail
PROXY=${OWNENV_PROXY:-http://127.0.0.1:8080}
mkdir -p /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/http-proxy.conf <<EOF
[Service]
Environment="HTTP_PROXY=$PROXY"
Environment="HTTPS_PROXY=$PROXY"
Environment="NO_PROXY=localhost,127.0.0.1"
EOF
getent group docker >/dev/null || groupadd --system docker
usermod -aG docker user
systemctl enable docker.service 2>/dev/null || true
