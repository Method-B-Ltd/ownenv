#!/bin/bash
# Build a NixOS hybrid (UEFI + BIOS) cloud-init source qcow2 via Podman.
# Usage: fetch.sh <dest-qcow2>
# Override the nixpkgs branch with CHANNEL=nixos-25.11 (default: nixos-26.05).
set -euo pipefail

dest="${1:?usage: fetch.sh <dest-qcow2>}"
script_dir="$(cd "$(dirname "$0")" && pwd)"

if ! command -v podman >/dev/null 2>&1; then
    echo "fetch.sh: building the NixOS source image requires podman" >&2
    exit 1
fi

dest_dir="$(dirname "$dest")"
mkdir -p "$dest_dir"
tmp_dir="$(mktemp -d "$dest_dir/.fetch-nixos.XXXXXX")"
trap 'rm -rf "$tmp_dir"' EXIT

args=()
if [ -e /dev/kvm ]; then
    args+=(--device /dev/kvm --group-add keep-groups)
fi
if [ -n "${CHANNEL:-}" ]; then
    args+=(--build-arg "CHANNEL=$CHANNEL")
fi

echo "building NixOS source image with podman (context: $script_dir)"
podman build "${args[@]}" -o "type=local,dest=$tmp_dir" "$script_dir"

if [ ! -f "$tmp_dir/base.qcow2" ]; then
    echo "fetch.sh: podman build did not produce $tmp_dir/base.qcow2" >&2
    exit 1
fi

mv -f "$tmp_dir/base.qcow2" "$dest"
