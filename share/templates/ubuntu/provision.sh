#!/bin/bash
# Provision an Ubuntu ownenv base image (no NIC; all network traffic goes
# through the vsock egress proxy on 127.0.0.1:8080). Selected modules are
# staged under /run/ownenv-build/.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

say() { printf '\n=== %s ===\n' "$1"; }

PROXY=http://127.0.0.1:8080
export OWNENV_PROXY="$PROXY"
STAGE=/run/ownenv-build

say "trust the egress CA"
update-ca-certificates

say "environment"
cat > /etc/environment <<EOF
HTTP_PROXY=$PROXY
HTTPS_PROXY=$PROXY
http_proxy=$PROXY
https_proxy=$PROXY
NO_PROXY=localhost,127.0.0.1
no_proxy=localhost,127.0.0.1
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EOF

set -a
# shellcheck disable=SC1091
. /etc/environment
set +a
if [ -r "$STAGE/env.sh" ]; then
    # shellcheck disable=SC1091
    . "$STAGE/env.sh"
fi

say "apt"
cat > /etc/apt/apt.conf.d/01ownenv-proxy <<EOF
Acquire::http::Proxy "$PROXY/";
Acquire::https::Proxy "$PROXY/";
EOF
apt-get update -q
pkgs=(git curl ca-certificates)
if [ -r "$STAGE/packages.txt" ]; then
    while IFS= read -r pkg; do
        [ -n "$pkg" ] && pkgs+=("$pkg")
    done < "$STAGE/packages.txt"
fi
apt-get install -y -q --no-install-recommends "${pkgs[@]}"
apt-get clean

say "disable motd phone-home"
rm -f /etc/apt/apt.conf.d/20apt-esm-hook.conf
if [ -f /etc/default/motd-news ]; then
    sed -i 's/^ENABLED=1/ENABLED=0/' /etc/default/motd-news
fi
systemctl disable --now motd-news.timer 2>/dev/null || true

say "configure uid 1000 as 'user'"
if id ubuntu >/dev/null 2>&1; then
    usermod --login user --home /home/user --move-home ubuntu
    groupmod --new-name user ubuntu
elif ! getent passwd 1000 >/dev/null; then
    useradd --create-home --uid 1000 --user-group --shell /bin/bash user
fi
[ "$(id -u user)" = 1000 ] || { echo "uid 1000 is not called user" >&2; exit 1; }
getent group kvm >/dev/null || groupadd --system kvm
usermod -aG kvm user

# Carry subordinate uid/gid ranges across the rename so rootless containers work.
for kind in uid gid; do
    f=/etc/sub$kind
    touch "$f"
    if grep -q '^user:' "$f"; then
        continue
    elif grep -q '^ubuntu:' "$f"; then
        sed -i 's/^ubuntu:/user:/' "$f"
    else
        usermod "--add-sub${kind}s" 100000-165535 user
    fi
done

printf 'user ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/90-ownenv
chmod 0440 /etc/sudoers.d/90-ownenv
visudo -cqf /etc/sudoers.d/90-ownenv

say "resolv.conf and systemd/profile proxy env"
rm -f /etc/resolv.conf
cat > /etc/resolv.conf <<EOF
# ownenv: this VM has no network interface and no DNS.
# All egress goes through the proxy at $PROXY, which resolves names on the host.
# "Could not resolve host" means the tool is ignoring HTTP_PROXY/HTTPS_PROXY.
EOF
chattr +i /etc/resolv.conf 2>/dev/null || true

mkdir -p /etc/systemd/system.conf.d
cat > /etc/systemd/system.conf.d/10-ownenv-proxy.conf <<EOF
[Manager]
DefaultEnvironment=HTTP_PROXY=$PROXY HTTPS_PROXY=$PROXY http_proxy=$PROXY https_proxy=$PROXY NO_PROXY=localhost,127.0.0.1
EOF
cat > /etc/profile.d/ownenv-proxy.sh <<'EOF'
set -a
. /etc/environment
set +a
if [ -r /etc/ownenv/module.env ]; then
    . /etc/ownenv/module.env
fi
EOF

if [ -d "$STAGE/scripts" ]; then
    for script in "$STAGE"/scripts/*.sh; do
        [ -e "$script" ] || continue
        say "module $(basename "$script" .sh)"
        bash "$script"
    done
fi

say "boot units"
systemctl disable --now systemd-networkd-wait-online.service 2>/dev/null || true
systemctl enable ownenv-egress.service 2>/dev/null || true
