#!/usr/bin/env bash
# Bind-mount VM-local storage over derived directories (.venv, node_modules, etc.)
# in every mounted workspace root.
set -euo pipefail
[ -n "${OWNENV_LOCAL_PATHS:-}" ] || exit 0
[ -n "${OWNENV_MOUNT_NAMES:-}" ] || { echo "no roots configured; nothing to do"; exit 0; }
workspace="${OWNENV_WORKSPACE:-/workspace}"
uid="${OWNENV_GUEST_UID:-1000}"
stores=/var/lib/ownenv/local

IFS=':' read -ra paths <<< "$OWNENV_LOCAL_PATHS"
IFS=':' read -ra roots <<< "$OWNENV_MOUNT_NAMES"
for root in "${roots[@]}"; do
    [ -n "$root" ] || continue
    if ! mountpoint -q "$workspace/$root"; then
        echo "$workspace/$root not mounted; skipping" >&2
        continue
    fi
    for rel in "${paths[@]}"; do
        [ -n "$rel" ] || continue
        case "$rel" in
            /*|*..*) echo "refusing suspicious local path: $rel" >&2; continue ;;
        esac
        target="$workspace/$root/$rel"
        store="$stores/by-root/$root/$rel"
        mkdir -p "$store"
        chown "$uid:$uid" "$store"
        mkdir -p "$target" 2>/dev/null || true
        if mountpoint -q "$target"; then continue; fi
        mount --bind "$store" "$target"
        echo "local: $target -> $store"
    done
done
