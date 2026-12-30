#!/bin/bash
# Fetch and SHA256-verify the official Arch Linux x86_64 cloud image.
# Usage: fetch.sh <dest-qcow2>
set -euo pipefail

dest="${1:?usage: fetch.sh <dest-qcow2>}"
base_url="${OWNENV_ARCH_IMAGE_URL:-https://geo.mirror.pkgbuild.com/images/latest}"
image="Arch-Linux-x86_64-cloudimg.qcow2"
checksum_file="${image}.SHA256"

for tool in curl sha256sum awk; do
    command -v "$tool" >/dev/null 2>&1 || { echo "fetch.sh: missing required tool: $tool" >&2; exit 1; }
done

mkdir -p "$(dirname "$dest")"
part="${dest}.part.$$"
trap 'rm -f "$part"' EXIT

echo "fetching checksums from $base_url/$checksum_file"
expected=$(
    curl -fsSL "$base_url/$checksum_file" \
        | awk -v img="$image" '{ name = $2; sub(/^\*/, "", name); if (name == img) { print $1; exit } }'
)
if [ -z "$expected" ]; then
    echo "fetch.sh: could not find $image in $base_url/$checksum_file" >&2
    exit 1
fi

echo "downloading $base_url/$image"
curl -fL --progress-bar -o "$part" "$base_url/$image"

actual=$(sha256sum "$part" | awk '{print $1}')
if [ "$actual" != "$expected" ]; then
    echo "fetch.sh: SHA256 mismatch for $image" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    exit 1
fi

mv -f "$part" "$dest"
trap - EXIT
