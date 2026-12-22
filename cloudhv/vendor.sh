#!/usr/bin/env bash
# Fetch Debian's pinned cloudhv-efi-x86-64 .deb and extract CLOUDHV.fd.
#   ./vendor.sh [--force]
set -euo pipefail
cd "$(dirname "$0")"

force=
[ "${1:-}" != "--force" ] || force=1
if [ -f CLOUDHV.fd ] && [ -z "$force" ]; then
    echo "CLOUDHV.fd present; --force to re-extract"
    exit 0
fi

VERSION=$(tr -d '[:space:]' < DEBIAN_VERSION)
DEB="cloudhv-efi-x86-64_${VERSION}_all.deb"
URL="https://deb.debian.org/debian/pool/main/e/edk2/${DEB}"
MEMBER="usr/share/cloudhv-efi-x86-64/CLOUDHV.fd"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "fetching $DEB"
curl -fsSL -o "$tmp/pkg.deb" "$URL"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --fsys-tarfile "$tmp/pkg.deb" | tar -xf - -C "$tmp" "./$MEMBER"
else
    ( cd "$tmp" && ar x pkg.deb && tar -xaf data.tar.* -C "$tmp" "./$MEMBER" )
fi
cp "$tmp/$MEMBER" CLOUDHV.fd
echo "wrote $(pwd)/CLOUDHV.fd ($(stat -c %s CLOUDHV.fd) bytes)"
