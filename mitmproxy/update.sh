#!/bin/sh
# Regenerate requirements.txt: the packages ownenv-mitmproxy bundles, pinned
# with the hash of every published file for that version.
#
# Only these are bundled. Everything else mitmproxy needs comes from Ubuntu,
# which keeps it patched; debian/deps.py turns mitmproxy's own requirements into
# the package's Depends. They are resolved together, so the bundled versions are
# the ones mitmproxy itself pins.
#
# Needs uv and the network. Commit the result, and run ./test-against-system.sh.
set -eu
cd "$(dirname "$0")"
BUNDLED="mitmproxy mitmproxy-rs mitmproxy-linux h11"

full=$(mktemp)
trap 'rm -f "$full"' EXIT
uv pip compile requirements.in --generate-hashes --universal \
    --python-version 3.12 --no-header --no-annotate --quiet -o "$full"

# Keep each bundled package's block: its pin line and the hash lines under it.
python3 - "$full" $BUNDLED > requirements.txt <<'PY'
import re, sys
path, wanted = sys.argv[1], set(sys.argv[2:])
keep = False
for line in open(path):
    m = re.match(r"([A-Za-z0-9._-]+)==", line)
    if m:
        keep = m.group(1).lower().replace("_", "-") in wanted
    if keep:
        sys.stdout.write(line)
PY
echo "update.sh: bundling $(grep -cE '^[a-z]' requirements.txt) packages:" \
    "$(grep -oE '^[a-z0-9._-]+==[^ ;]+' requirements.txt | tr '\n' ' ')"
