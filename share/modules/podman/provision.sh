#!/bin/bash
set -euo pipefail
check=/tmp/ownenv-podman-check
rm -rf "$check" && mkdir -p "$check/rootfs/bin"
cp /bin/sh "$check/rootfs/bin/"
for lib in $(ldd /bin/sh | grep -o '/[^ ]*'); do
    mkdir -p "$check/rootfs$(dirname "$lib")" && cp -L "$lib" "$check/rootfs$lib"
done
chown -R 1000:1000 "$check"
rootless_map=$(cd /home/user && setpriv --reuid 1000 --regid 1000 --init-groups \
    env HOME=/home/user USER=user LOGNAME=user XDG_RUNTIME_DIR="$check/run" sh -c '
        mkdir -p "$XDG_RUNTIME_DIR"
        podman --log-level=error run --rm --init --rootfs "$1/rootfs" /bin/sh -c \
            "read -r map < /proc/self/uid_map; echo \$map" || exit 1
        podman --log-level=error unshare cat /proc/self/uid_map' sh "$check")
rm -rf "$check" /home/user/.local/share/containers /home/user/.config/containers
echo "$rootless_map"
[ "$(echo "$rootless_map" | wc -l)" -ge 3 ] || {
    echo "rootless podman cannot run a container as user" >&2
    exit 1
}
