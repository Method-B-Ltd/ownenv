#!/bin/sh
# Run mitmproxy's own test suite twice -- against the exact versions upstream
# pins, and against this Ubuntu release's packages with only the bundled ones
# (requirements.txt) from PyPI -- and fail if any test's result differs.
#
# Run it after ./update.sh and on each Ubuntu release ownenv-mitmproxy is built
# for. Needs the network, git, and the Build-Depends of debian/control
# installed. Tests that fail in both runs are reported but not counted: they
# are about this machine (no DNS resolver, say), not about the versions.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
version=$(grep -oE '^mitmproxy==[^ ;]+' "$here/requirements.txt" | cut -d= -f3)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

git clone -q --depth 1 --branch "v$version" https://github.com/mitmproxy/mitmproxy.git src 2>/dev/null
# The test tools at the versions mitmproxy's own development uses, identical in
# both runs, so only mitmproxy's runtime dependencies differ.
tools=$(python3 - <<'PY'
import tomllib
dev = tomllib.load(open("src/pyproject.toml", "rb"))["dependency-groups"]["dev"]
want = ("pytest", "pytest-asyncio", "pytest-timeout", "pytest-xdist", "hypothesis", "requests")
print(" ".join(d for d in dev if isinstance(d, str) and d.split("==")[0] in want))
PY
)

python3 -m venv pinned
pinned/bin/pip install -q --disable-pip-version-check "mitmproxy==$version" $tools

python3 -m venv --system-site-packages system
system/bin/pip install -q --disable-pip-version-check $tools
system/bin/pip install -q --disable-pip-version-check --no-deps --require-hashes -r "$here/requirements.txt"

for env in pinned system; do
    (cd src && "../$env/bin/python" -m pytest -n auto -q -p no:cacheprovider -o addopts= \
        --timeout 120 --junitxml="../$env.xml" test/mitmproxy >"../$env.log" 2>&1) || true
    echo "test-against-system: $env: $(tail -1 "$env.log")"
done

python3 - <<'PY'
import sys
import xml.etree.ElementTree as ET
def results(path):
    out = {}
    for tc in ET.parse(path).iter("testcase"):
        status = "pass"
        for child in tc:
            status = {"failure": "fail", "error": "fail", "skipped": "skip"}.get(child.tag, status)
        out[f"{tc.get('classname')}::{tc.get('name')}"] = status
    return out
pinned, system = results("pinned.xml"), results("system.xml")
both = sorted(k for k in pinned if pinned[k] == "fail" and system.get(k) == "fail")
for k in both:
    print(f"test-against-system: fails in both (environment): {k}")
differ = sorted(k for k in pinned.keys() | system.keys() if pinned.get(k) != system.get(k))
for k in differ:
    print(f"test-against-system: DIFFERS pinned={pinned.get(k)} system={system.get(k)}  {k}")
print(f"test-against-system: {len(differ)} of {len(pinned)} tests differ")
sys.exit(1 if differ else 0)
PY
