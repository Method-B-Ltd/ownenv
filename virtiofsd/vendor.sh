#!/usr/bin/env bash
# Reconstruct vendor/virtiofsd from patches/UPSTREAM_COMMIT + patches/0001-*.patch.
#   ./vendor.sh [--force]
set -euo pipefail

cd "$(dirname "$0")"
# Plain single-line assignments parsed by debian/build-deb.
UPSTREAM=https://gitlab.com/virtio-fs/virtiofsd.git
PATCH=patches/0001-ownenv-readonly-and-hidden-paths.patch
DEST=vendor/virtiofsd

force=
[ "${1:-}" != "--force" ] || force=--force
../scripts/vendor-fork $force "$UPSTREAM" "$(tr -d '[:space:]' < patches/UPSTREAM_COMMIT)" "$PATCH" "$DEST"
echo "build it with: (cd $DEST && cargo build --release)"
