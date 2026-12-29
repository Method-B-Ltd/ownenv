#!/bin/bash
# Fetch and SHA256-verify the Fedora 45 generic x86_64 cloud image.
# Usage: fetch.sh <dest-qcow2>
set -euo pipefail

dest="${1:?usage: fetch.sh <dest-qcow2>}"
base_url="${OWNENV_FEDORA_IMAGE_URL:-https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images}"
image="Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
checksum_file="Fedora-Cloud-45-1.4-x86_64-CHECKSUM"

for tool in curl sha256sum awk; do
    command -v "$tool" >/dev/null 2>&1 || { echo "fetch.sh: missing required tool: $tool" >&2; exit 1; }
done

mkdir -p "$(dirname "$dest")"
part="${dest}.part.$$"
trap 'rm -f "$part"' EXIT

echo "fetching checksums from $base_url/$checksum_file"
expected=$(
    curl -fsSL "$base_url/$checksum_file" \
        | awk -v img="($image)" '$1 == "SHA256" && $2 == img && $3 == "=" { print $4; exit }'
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
