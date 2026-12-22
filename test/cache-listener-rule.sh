#!/bin/sh
# The cache's listener rule (share/cache/ownenv-cache.nft, rule 3) in the real
# kernel: only a listener in the named unit's cgroup is answered.
#
#   test/cache-listener-rule.sh
#
# Needs passwordless sudo, cgroup v2 and Linux >= 5.13. Runs the shipped
# template's two chains, as ownenv-cache-helper renders them, in a scratch
# table on a scratch port, against a scratch unit -- never the real cache's
# table, port or cgroup -- so it runs beside a live ownenv-cache. Each case
# is a listener somewhere and a connect from this user; only the first may
# connect.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
port=$(python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])")
unit=ownenv-listener-test-$$.service
table=ownenv_listener_test_$$
work=$(mktemp -d)
cleanup() {
    sudo -n systemctl stop "$unit" 2>/dev/null || true
    sudo -n systemctl reset-failed "$unit" 2>/dev/null || true
    sudo -n nft delete table inet "$table" 2>/dev/null || true
    [ -n "${rootpid:-}" ] && sudo -n kill "$rootpid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

# The template's input and cache_listener chains, for MODE, renamed onto the
# scratch table, port and unit.
render() {
    OWNENV_CACHE_SHARE="$here/share/cache" python3 - "$1" "$table" "$port" "$unit" <<'PY'
import importlib.machinery, importlib.util, os, re, sys
mode, table, port, unit = sys.argv[1:]
path = os.path.join(os.environ["OWNENV_CACHE_SHARE"], "ownenv-cache-helper")
l = importlib.machinery.SourceFileLoader("h", path)
s = importlib.util.spec_from_loader("h", l); m = importlib.util.module_from_spec(s); l.exec_module(m)
text = m.render_nft([], getattr(m, mode)).replace(m.LISTENER_CGROUP, f"system.slice/{unit}")
chains = re.findall(r"\n\tchain (?:input|cache_listener) \{.*?\n\t\}", text, re.S)
assert len(chains) == 2, "the template's listener chains are missing"
body = "".join(chains).replace("dport 3129", f"dport {port}")
print(f"table inet {table}\ndelete table inet {table}\ntable inet {table} {{{body}\n}}")
PY
}

listener='
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", PORT)); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b"answered"); c.close()
'
listener=$(printf '%s' "$listener" | sed "s/PORT/$port/")

connect() {
    python3 -c "
import socket
c = socket.socket(); c.settimeout(2)
try:
    c.connect(('127.0.0.1', $port)); print(c.recv(16).decode() or 'connected')
except ConnectionRefusedError:
    print('reset')"
}

failed=0
check() {  # DESC WANT
    # A reset and no listener look the same to a client: make sure there is one.
    i=0
    until [ -n "$(ss -Hltn "sport = :$port")" ]; do
        i=$((i + 1)); [ $i -lt 30 ] || { echo "FAIL  $1: no listener came up"; failed=$((failed + 1)); return; }
        sleep 0.1
    done
    got=$(connect)
    if [ "$got" = "$2" ]; then echo "ok    $1: $got"; else echo "FAIL  $1: $got, wanted $2"; failed=$((failed + 1)); fi
}

sudo -n systemd-run -q --unit="$unit" -p DynamicUser=yes python3 -c "$listener"
sleep 0.5
render ENFORCED | sudo -n nft -f -
check "listener in the unit's cgroup" answered
# A restart makes the cgroup again, with a new id: the table loaded before it
# names one that no longer exists, and must reset rather than let anyone by.
sudo -n systemctl restart "$unit"; sleep 0.5
check "the same unit restarted, table not reloaded (stale cgroup id)" reset
render ENFORCED | sudo -n nft -f -
check "table reloaded for the new cgroup" answered
sudo -n systemctl stop "$unit"
while [ -n "$(ss -Hltn "sport = :$port")" ]; do sleep 0.1; done

# A listener with no level-2 cgroup: the `socket` match breaks instead of
# failing, so a single `!=` rule would let it by. Root, in the root cgroup.
sudo -n sh -c "echo \$\$ > /sys/fs/cgroup/cgroup.procs && exec python3 -c '$listener'" &
rootpid=$!
sleep 0.5
check "listener in the root cgroup (level 0)" reset
sudo -n pkill -f "s.bind\\(\\(\"127.0.0.1\", $port" || true
wait "$rootpid" 2>/dev/null || true; rootpid=
while [ -n "$(ss -Hltn "sport = :$port")" ]; do sleep 0.1; done

# Another user, in its own session's cgroup, as a squatter would be.
sudo -n -u nobody python3 -c "$listener" &
sleep 0.5
check "listener as nobody (user.slice)" reset
# The unit stopped, the table as the guard reloads it then: nobody at all.
render CLOSED | sudo -n nft -f -
check "CLOSED table, listener as nobody" reset
sudo -n pkill -u nobody -f "s.bind\\(\\(\"127.0.0.1\", $port" || true

echo "$failed failed"
[ "$failed" = 0 ]
