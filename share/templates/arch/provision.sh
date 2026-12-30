#!/bin/bash
# Provision an Arch Linux ownenv base image (no NIC; all network traffic goes
# through the vsock egress proxy on 127.0.0.1:8080). Selected modules are
# staged under /run/ownenv-build/.
set -euo pipefail

say() { printf '\n=== %s ===\n' "$1"; }

PROXY=http://127.0.0.1:8080
export OWNENV_PROXY="$PROXY"
STAGE=/run/ownenv-build

say "trust the egress CA"
update-ca-trust
if [ ! -e /etc/ssl/certs/ca-certificates.crt ]; then
    ln -sfn /etc/ca-certificates/extracted/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt
fi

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

say "pacman mirrorlist and packages"
cat > /etc/pacman.d/mirrorlist <<'EOF'
Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch
EOF

# Wait for first-boot keyring setup if active, or initialise if incomplete.
if systemctl list-unit-files pacman-init.service >/dev/null 2>&1; then
    systemctl start pacman-init.service || true
fi
if [ ! -s /etc/pacman.d/gnupg/trustdb.gpg ] || {
    [ ! -s /etc/pacman.d/gnupg/pubring.gpg ] && [ ! -s /etc/pacman.d/gnupg/pubring.kbx ]
}; then
    pacman-key --init
    pacman-key --populate archlinux
fi

# Refresh the keyring before upgrading so slightly older cloud images verify cleanly.
pacman -Sy --noconfirm --needed archlinux-keyring

# Arch upgrades `linux` in place, replacing /usr/lib/modules/$(uname -r).
# Pre-load modules needed by build-time module scripts (e.g. rootless podman)
# while the running kernel's module tree is still present.
modprobe overlay tun 2>/dev/null || true

pkgs=(git curl ca-certificates sudo tar gzip xz cloud-guest-utils)
if [ -r "$STAGE/packages.txt" ]; then
    while IFS= read -r pkg; do
        [ -n "$pkg" ] && pkgs+=("$pkg")
    done < "$STAGE/packages.txt"
fi
pacman -Su --noconfirm --needed "${pkgs[@]}"
# pacman -Scc --noconfirm defaults to [y/N] = No for the package cache; remove
# downloaded package tarballs directly while keeping sync databases usable.
find /var/cache/pacman/pkg -mindepth 1 -delete

say "configure uid 1000 as 'user'"
if id arch >/dev/null 2>&1; then
    usermod --login user --home /home/user --move-home arch
    groupmod --new-name user arch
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
    elif grep -q '^arch:' "$f"; then
        sed -i 's/^arch:/user:/' "$f"
    else
        usermod "--add-sub${kind}s" 100000-165535 user
    fi
done

# Remove any stale cloud-init sudoers entry for the renamed `arch` account,
# and preserve proxy env vars for `user` so `sudo pacman` uses the egress proxy.
rm -f /etc/sudoers.d/90-cloud-init-users
cat > /etc/sudoers.d/90-ownenv <<'EOF'
Defaults:user env_keep += "HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy SSL_CERT_FILE"
user ALL=(ALL) NOPASSWD:ALL
EOF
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
systemctl disable --now \
    NetworkManager-wait-online.service \
    systemd-networkd-wait-online.service \
    systemd-time-wait-sync.service \
    pacman-init.service \
    archlinux-keyring-wkd-sync.timer 2>/dev/null || true
systemctl enable ownenv-egress.service 2>/dev/null || true
