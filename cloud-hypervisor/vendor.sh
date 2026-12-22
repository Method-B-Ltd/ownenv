#!/usr/bin/env bash
# Fetch unmodified upstream Cloud Hypervisor at patches/UPSTREAM_COMMIT.
#   ./vendor.sh [--force]
set -euo pipefail

cd "$(dirname "$0")"
# Plain single-line assignments parsed by debian/build-deb.
UPSTREAM=https://github.com/cloud-hypervisor/cloud-hypervisor.git
PATCH=
DEST=vendor/cloud-hypervisor

force=
[ "${1:-}" != "--force" ] || force=--force
../scripts/vendor-fork $force "$UPSTREAM" "$(tr -d '[:space:]' < patches/UPSTREAM_COMMIT)" "$PATCH" "$DEST"
echo "build it with: (cd $DEST && cargo build --release)"
