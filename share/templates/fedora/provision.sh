#!/bin/bash
# Provision a Fedora ownenv base image (no NIC; all network traffic goes
# through the vsock egress proxy on 127.0.0.1:8080). Selected modules are
# staged under /run/ownenv-build/.
set -euo pipefail

say() { printf '\n=== %s ===\n' "$1"; }

PROXY=http://127.0.0.1:8080
export OWNENV_PROXY="$PROXY"
STAGE=/run/ownenv-build

say "trust the egress CA"
update-ca-trust
# Provide the Debian-style bundle path used by modules (REQUESTS_CA_BUNDLE,
# NODE_EXTRA_CA_CERTS) and container instructions.
ln -sfn /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt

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

say "dnf repos and proxy"
# Override vendor repos (under /usr/share/dnf5/repos.d/) to disable metalink
# redirects and point directly at dl.fedoraproject.org, while inheriting
# Fedora's own GPG key paths and surviving fedora-repos package upgrades.
mkdir -p /etc/dnf/repos.override.d
cat > /etc/dnf/repos.override.d/99-ownenv.repo <<'EOF'
[fedora-cisco-openh264]
enabled=0

[fedora]
enabled=1
metalink=
baseurl=https://dl.fedoraproject.org/pub/fedora/linux/releases/$releasever/Everything/$basearch/os/
countme=0

[updates]
enabled=1
metalink=
baseurl=https://dl.fedoraproject.org/pub/fedora/linux/updates/$releasever/Everything/$basearch/
countme=0
EOF

if grep -q '^proxy=' /etc/dnf/dnf.conf 2>/dev/null; then
    sed -i "s|^proxy=.*|proxy=$PROXY|" /etc/dnf/dnf.conf
else
    printf 'proxy=%s\n' "$PROXY" >> /etc/dnf/dnf.conf
fi

pkgs=(git curl ca-certificates sudo tar gzip xz)
if [ -r "$STAGE/packages.txt" ]; then
    while IFS= read -r pkg; do
        [ -n "$pkg" ] && pkgs+=("$pkg")
    done < "$STAGE/packages.txt"
fi
dnf install -y --setopt=install_weak_deps=False "${pkgs[@]}"
dnf clean all

say "configure uid 1000 as 'user'"
if id fedora >/dev/null 2>&1; then
    usermod --login user --home /home/user --move-home fedora
    groupmod --new-name user fedora
elif ! getent passwd 1000 >/dev/null; then
    useradd --create-home --uid 1000 --user-group --shell /bin/bash user
fi
[ "$(id -u user)" = 1000 ] || { echo "uid 1000 is not called user" >&2; exit 1; }
getent group kvm >/dev/null || groupadd --system kvm
usermod -aG kvm user

# Ensure subordinate uid/gid ranges exist so rootless containers work.
for kind in uid gid; do
    f=/etc/sub$kind
    touch "$f"
    if grep -q '^user:' "$f"; then
        continue
    elif grep -q '^fedora:' "$f"; then
        sed -i 's/^fedora:/user:/' "$f"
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

say "selinux and boot units"
if [ -d /sys/fs/selinux ]; then
    chcon -R -t bin_t /usr/local/lib/ownenv 2>/dev/null || true
    restorecon -R /home/user /etc/systemd/system/ownenv-*.service 2>/dev/null || true
fi
systemctl disable --now NetworkManager-wait-online.service systemd-networkd-wait-online.service 2>/dev/null || true
systemctl enable ownenv-egress.service 2>/dev/null || true
