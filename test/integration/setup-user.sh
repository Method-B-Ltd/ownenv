#!/usr/bin/env bash
# One-time, as the test user: the `exposetest` project the integration tests use.
#
#   test/integration/setup-user.sh
#
# After setup-host.sh. Idempotent. Then build its image once:
#   ownenv build exposetest
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$HOME/exposetest-root
config=${XDG_CONFIG_HOME:-$HOME/.config}/ownenv

ownenv setup >/dev/null

mkdir -p "$root/config" "$root/.venv" "$root/node_modules"
echo "root marker" > "$root/README"
echo "SECRET=hunter2" > "$root/config/secrets.env"
cp "$here/app.py" "$root/app.py"
if [ ! -d "$root/.git" ]; then
    git -C "$root" init -q
    git -C "$root" -c user.name=test -c user.email=test@invalid add README app.py
    git -C "$root" -c user.name=test -c user.email=test@invalid commit -qm first
fi

mkdir -p "$config/projects"
cat > "$config/projects/exposetest.toml" <<EOF
paths = ["$root"]
template = "ubuntu"
modules = ["python"]
hidden = ["config/secrets.env"]
expose = [8000, 8001]
hostnames = {"exposetest.test.example.com" = 8000}
memory = "2GiB"
disk = "10GiB"
EOF
echo "intercepted.test.example.com" > "$config/projects/exposetest.allow.list"

echo "project exposetest ready; build its image once with: ownenv build exposetest"
