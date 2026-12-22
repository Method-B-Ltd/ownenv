#!/usr/bin/env bash
# One-time, root: the machine-wide half of the integration test environment.
#
#   sudo test/integration/setup-host.sh [USER]
#
# USER (default: whoever ran sudo) is the one whose projects are tested; see
# README.md for the whole sequence. Idempotent. Everything it creates is for
# testing only -- a stand-in CA, a wildcard certificate for test.example.com,
# and a second local account with deliberately hostile project files.
set -euo pipefail

user=${1:-${SUDO_USER:?run with sudo, or name the user}}
other=bob
here=$(cd "$(dirname "$0")" && pwd)

# The packages ownenv needs at runtime, what its tests use, and whatever both
# debian/control files say the packages need to build -- read from them, so this
# list cannot drift from theirs.
repo=$(cd "$here/../.." && pwd)
build_deps() {
    sed -n '/^Build-Depends:/,/^[A-Z]/p' "$1" | sed '1s/^Build-Depends://; /^[A-Z]/d; /^#/d' \
        | tr -d '\n' | sed 's/,\s*$//'
}
apt-get install -y -q --no-install-recommends \
    qemu-utils nginx polkitd \
    git curl openssl python3 python3-cryptography dpkg-dev >/dev/null
apt-get satisfy -y -q "$(build_deps "$repo/debian/control"), $(build_deps "$repo/mitmproxy/debian/control")" >/dev/null
# uv runs the Python test suite (uv run --with pytest); its installer is the
# documented route where the distribution does not package it.
command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

# kvm for /dev/kvm, which the user's own Cloud Hypervisor opens. `ownenv` is the
# gate for ownenv itself (and admits to the reverse proxy and the package
# cache). The packages create it, so on a fresh machine it does not exist yet:
# say so, and run this again after installing them.
for g in kvm ownenv; do
    if getent group "$g" >/dev/null; then
        usermod -aG "$g" "$user"
    else
        echo "setup-host: no $g group yet; run this again after installing the ownenv debs" >&2
    fi
done

# The names test/egress-addon.sh and the expose tests use, at the reverse
# proxy's front address (proxy.toml's `front`).
mark="# ownenv integration tests"
if ! grep -qF "$mark" /etc/hosts; then
    printf '%s\n127.1.0.1 exposetest.test.example.com other.test.example.com intercepted.test.example.com\n' \
        "$mark" >> /etc/hosts
fi

# A stand-in for a public CA, and a certificate from it covering the names
# above, in the root-only directory proxy.toml names files in.
#
# The CA is name-constrained to .test.example.com, critically. It goes into the
# system trust store below, and its key stays on disk; unconstrained, anyone who
# got that key could vouch for any site to this machine. Constrained, the worst
# it can do is vouch for test names -- which matters if this is ever run on a
# machine that is not disposable. A CA from an earlier, unconstrained run is
# replaced, with the certificate it signed.
certs=/etc/ownenv/proxy/certs
install -d -m 0700 "$certs"
ca=/etc/ownenv/proxy/test-ca
if [ -f "$ca.crt" ] && ! openssl x509 -in "$ca.crt" -noout -ext nameConstraints 2>/dev/null \
        | grep -q "DNS:.test.example.com"; then
    rm -f "$ca.crt" "$ca.key" "$ca.srl" "$certs/fullchain.pem" "$certs/privkey.pem"
fi
if [ ! -f "$ca.crt" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
        -subj "/CN=ownenv test CA" -keyout "$ca.key" -out "$ca.crt" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "nameConstraints=critical,permitted;DNS:.test.example.com" 2>/dev/null
    chmod 600 "$ca.key"
fi
if [ ! -f "$certs/fullchain.pem" ]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=*.test.example.com" -keyout "$certs/privkey.pem" -out "$certs/req.csr" 2>/dev/null
    openssl x509 -req -in "$certs/req.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial \
        -days 825 -extfile <(printf 'subjectAltName=DNS:*.test.example.com\n') \
        -out "$certs/fullchain.pem" 2>/dev/null
    rm -f "$certs/req.csr"
    chmod 600 "$certs"/*
fi
if ! grep -q '^\[\[certificate\]\]' /etc/ownenv/proxy.toml 2>/dev/null; then
    cat >> /etc/ownenv/proxy.toml <<'EOF'

[[certificate]]
names = ["*.test.example.com"]
cert = "fullchain.pem"
key = "privkey.pem"
EOF
fi
# So the test user's tools trust what the proxy serves.
install -m 0644 "$ca.crt" /usr/local/share/ca-certificates/ownenv-test-ca.crt
update-ca-certificates >/dev/null

# A second user whose project files attack the proxy helper, which reads them
# as root: a name that claims the first user's hostname, names the certificate
# does not cover, values that are not ports, nginx-config injection and path
# traversal in hostnames, and a symlink to /etc/shadow. None may be served, and
# none may affect the first user's routes.
id "$other" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$other"
getent group ownenv >/dev/null && usermod -aG ownenv "$other"
projects=$(getent passwd "$other" | cut -d: -f6)/.config/ownenv/projects
install -d -o "$other" -g "$other" "$projects"
cat > "$projects/bobproj.toml" <<EOF
paths = ["/home/$other"]
expose = [8000]
hostnames = {"exposetest.test.example.com" = 8000, "notcovered.example.org" = 8000}
EOF
cat > "$projects/evil.toml" <<'EOF'
expose = [8000, "8001", true, 70000]
hostnames = {"x.test.example.com; } server { listen 127.2.3.232:443" = 8000, "../../etc.test.example.com" = 8000, "ok.test.example.com" = 99}
EOF
ln -sfn /etc/shadow "$projects/shadow.toml"
chown -h "$other:$other" "$projects"/*

# ownenv's units run in the user's systemd manager, which only exists while the
# user is logged in. Lingering keeps it up for tests driven over sudo; started
# by hand instead, systemd stops it again as idle, cancelling whatever session
# job is starting at the time.
loginctl enable-linger "$user"
echo "host ready for $user; next: $here/setup-user.sh (as $user)"
