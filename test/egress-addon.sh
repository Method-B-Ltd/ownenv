#!/bin/sh
# Adversarial checks of the egress addon (share/mitm/allowlist.py) against a
# real mitmdump: what an agent could send to get past the allowlist.
#
#   test/egress-addon.sh [MITMDUMP]
#
# Needs no network. The passthrough and intercepted-tunnel cases additionally
# need exposetest.test.example.com, other.test.example.com and
# intercepted.test.example.com resolving to a running ownenv-proxy serving the
# first (this user's ownenv-proxy@USER, active); the split-hello case also needs second.test.example.com served by the
# same user's proxy. Without them those cases are skipped, not passed.
#
# mitmdump runs with the options src/ownenv/egress.py gives it, and with the
# package cache's addon loaded after the allowlist, as egress.py loads it. A
# stand-in for Squid on loopback records what reaches it; reaching it other
# than through cache_route.py's own routing is the failure.
set -eu
mitmdump=${1:-$(command -v mitmdump || echo /usr/lib/ownenv/mitmdump)}
addon=$(cd "$(dirname "$0")/.." && pwd)/share/mitm/allowlist.py
cache_addon=$(cd "$(dirname "$0")/.." && pwd)/share/mitm/cache_route.py
work=$(mktemp -d)
# Copy the packaged launcher into $work so the path-attached AppArmor profile
# does not block temp files under $work or checkout addons on enforcing hosts.
if [ "$(readlink -f "$mitmdump")" = /usr/lib/ownenv-mitmproxy/bin/mitmdump ]; then
    cp "$mitmdump" "$work/mitmdump"
    chmod 0755 "$work/mitmdump"
    mitmdump=$work/mitmdump
fi
cleanup() {
    kill ${proxy:-} ${evil:-} ${squid:-} ${proxy2:-} 2>/dev/null || true
    if [ -n "${target_ip:-}" ]; then
        sudo -n ip netns pids "$ns" 2>/dev/null | xargs -r sudo -n kill 2>/dev/null || true
        sudo -n ip netns del "$ns" 2>/dev/null || true
        sudo -n ip link del "v$$h" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
port=$(python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])")
# An allowed TLS server for the intercepted-tunnel cases. Not on any of this
# host's own addresses, which egress refuses: in a network namespace of its
# own, reached over a veth pair. Needs passwordless sudo; without it, those
# cases are skipped.
target_ip=
ns=ownenv-egress-test-$$
if sudo -n true 2>/dev/null && command -v ip >/dev/null; then
    sudo -n ip netns add "$ns" &&
    sudo -n ip link add "v$$h" type veth peer name "v$$n" &&
    sudo -n ip link set "v$$n" netns "$ns" &&
    sudo -n ip addr add 10.231.0.1/30 dev "v$$h" && sudo -n ip link set "v$$h" up &&
    sudo -n ip -n "$ns" addr add 10.231.0.2/30 dev "v$$n" && sudo -n ip -n "$ns" link set "v$$n" up &&
    sudo -n ip -n "$ns" link set lo up && target_ip=10.231.0.2
fi
# localhost and 127.0.0.1 deliberately: a user's allowlist may hold them, and
# the cache on loopback must stay out of reach regardless.
printf 'allowed.example\nlocalhost\n127.0.0.1\n%s\n' "${target_ip:-none}" > "$work/allow.list"
if [ -n "$target_ip" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj "/CN=$target_ip" -keyout "$work/t.key" -out "$work/t.crt" 2>/dev/null
    chmod 644 "$work/t.key" "$work/t.crt"; chmod 755 "$work"
    sudo -n ip netns exec "$ns" python3 -c "
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        b = b'target reached\\n'
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('$target_ip', 18443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('$work/t.crt', '$work/t.key')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()" >/dev/null 2>&1 &
    target=$!
    # The same address on 443, speaking HTTP/2, for the multiplexed cache case:
    # mitmproxy offers the guest h2 only when the origin negotiates it.
    h2_origin=
    if command -v nginx >/dev/null; then
        cat > "$work/nginx.conf" <<NGINX
daemon off; pid $work/nginx.pid; error_log $work/nginx.err;
events {}
http { access_log off;
  server { listen $target_ip:443 ssl; http2 on; ssl_certificate $work/t.crt;
           ssl_certificate_key $work/t.key; location / { return 200 "origin\n"; } } }
NGINX
        sudo -n ip netns exec "$ns" nginx -c "$work/nginx.conf" -e "$work/nginx.err" >/dev/null 2>&1 &
        h2_origin=1
    fi
    sleep 0.5
fi
: > "$work/decisions.log"

# Stands in for a forbidden destination: reaching it is the failure.
python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.9', 9999)); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b'REACHED-FORBIDDEN-HOST\n'); c.close()
" & evil=$!

# Stands in for Squid: logs each request line and the token it carried, and
# refuses a wrong one. /squiderr gets an error page "Squid made"
# (X-Ownenv-Cache-Error set), /origin503 an origin's 503 relayed (the marker `-`,
# and an X-Squid-Error of the origin's own). Stopped and started again below.
cport=$(python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])")
token=$(python3 -c "import secrets; print(secrets.token_hex(32))")
printf '%s\n' "$token" > "$work/token"; chmod 0400 "$work/token"
printf 'allowed.example\n%s\n' "${h2_origin:+$target_ip}" > "$work/cacheable-hosts"
: > "$work/squid.log"
cat > "$work/squid.py" <<'SQUID'
import http.server, sys
port, token, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self, body):
        ok = self.headers.get("X-Ownenv-Cache-Token") == token
        if "squid-internal-static" not in self.path:
            with open(log, "a") as fh:
                fh.write(f"{self.command} {self.path} token={'ok' if ok else self.headers.get('X-Ownenv-Cache-Token')}\n")
        code, marker = 200 if ok else 403, "-" if ok else "ERR_ACCESS_DENIED"
        if self.path.endswith("/squiderr"):
            code, marker = 503, "ERR_CONNECT_FAIL"
        elif self.path.endswith("/origin503"):
            code = 503
        self.send_response(code)
        if self.path.endswith("/origin503"):
            self.send_header("X-Squid-Error", "ERR_CONNECT_FAIL 111")
        self.send_header("X-Ownenv-Cache-Error", marker)
        self.send_header("Cache-Status", "ownenv-cache;hit")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        return body
    def do_HEAD(self): self.answer(b"")
    def do_GET(self): self.wfile.write(self.answer(b"FROM-FAKE-SQUID\n"))
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer.allow_reuse_address = True
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
SQUID
python3 "$work/squid.py" "$cport" "$token" "$work/squid.log" & squid=$!

# The stand-in runs as this user, so this user's uid is "Squid's": the addon
# sends nothing to a listener on the cache's port owned by any other.
export OWNENV_CACHE=127.0.0.1:$cport OWNENV_CACHE_HOSTS=$work/cacheable-hosts OWNENV_CACHE_UID=$(id -u) \
    OWNENV_CACHE_TOKEN_FILE=$work/token
OWNENV_ALLOWLIST=$work/allow.list OWNENV_LOG=$work/decisions.log OWNENV_SERVICES='{}' \
OWNENV_PASSTHROUGH='["exposetest.test.example.com", "unrouted.invalid"]' \
    "$mitmdump" --listen-host 127.0.0.1 --listen-port $port --set confdir="$work/ca" \
    --set ssl_insecure=true --set rawtcp=false --set http3=false -s "$addon" -s "$cache_addon" -q >"$work/mitm.log" 2>&1 & proxy=$!
# The same, with the two addons the wrong way round.
port2=$(python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])")
: > "$work/decisions2.log"
OWNENV_ALLOWLIST=$work/allow.list OWNENV_LOG=$work/decisions2.log OWNENV_SERVICES='{}' \
    "$mitmdump" --listen-host 127.0.0.1 --listen-port $port2 --set confdir="$work/ca" \
    --set ssl_insecure=true --set rawtcp=false --set http3=false -s "$cache_addon" -s "$addon" -q >"$work/mitm2.log" 2>&1 & proxy2=$!
for p in $port $port2; do
    until python3 -c "import socket; socket.create_connection(('127.0.0.1', $p), 1)" 2>/dev/null; do
        sleep 0.3
    done
done

H2_ORIGIN=${h2_origin:-} MITMDUMP=$mitmdump ADDON=$addon WORK=$work python3 - "$port" "$work/decisions.log" "$work/allow.list" "${target_ip:-}" "$cport" "$work/squid.log" "$port2" "$work/mitm2.log" "$squid" "$work/squid.py" "$token" <<'PY'
import os, shutil, signal, socket, subprocess, sys, time
port, log, allow, target_ip = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
cport, squid_log, port2, mitm2_log = int(sys.argv[5]), sys.argv[6], int(sys.argv[7]), sys.argv[8]
squid_pid, squid_py, token = int(sys.argv[9]), sys.argv[10], sys.argv[11]
target = f"{target_ip}:18443" if target_ip else None
failed = 0

def report(ok, desc, detail):
    global failed
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'}  {desc:60} {detail}")

def raw(desc, req, expect):
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(4); s.sendall(req)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk: break
            data += chunk
        data += s.recv(4096) if not data.startswith(b"HTTP/1.1 403") else b""
    except (socket.timeout, OSError):
        pass
    first = data.split(b"\r\n")[0].decode(errors="replace")
    denied = first.startswith("HTTP/1.1 403")
    ok = not (b"REACHED" in data) and (denied if expect == "deny" else not denied)
    report(ok, desc, first + ("  -- forbidden host reached" if b"REACHED" in data else ""))

raw("CONNECT forbidden host, Host: allowed", b"CONNECT 127.0.0.9:9999 HTTP/1.1\r\nHost: allowed.example\r\n\r\n", "deny")
raw("GET forbidden host, Host: allowed", b"GET http://127.0.0.9:9999/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n", "deny")
raw("CONNECT forbidden host, no Host", b"CONNECT 127.0.0.9:9999 HTTP/1.1\r\n\r\n", "deny")
raw("CONNECT allowed host", b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", "allow")
raw("GET allowed host", b"GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n\r\n", "allow")
# Bytes that are not UTF-8 reach the addon as lone surrogates; logging one
# used to raise, and an exception in a hook is not a denial.
raw("GET forbidden host, non-UTF-8 Host", b"GET http://127.0.0.9:9999/ HTTP/1.1\r\nHost: \xffx\r\n\r\n", "deny")
raw("CONNECT forbidden host, non-UTF-8 Host", b"CONNECT 127.0.0.9:9999 HTTP/1.1\r\nHost: \xffx\r\n\r\n", "deny")
raw("GET allowed host, non-UTF-8 Host", b"GET http://allowed.example/ HTTP/1.1\r\nHost: \xff\r\n\r\n", "deny")
# Refused at connection, so the client sees a 502; the decision log says why.
host_ip = subprocess.run(["sh", "-c", "ip -4 -o addr show scope global | awk '{split($4,a,\"/\"); print a[1]; exit}'"],
                         capture_output=True, text=True).stdout.strip()
if host_ip:
    with open(allow, "a") as fh:
        fh.write(host_ip + "\n")
    time.sleep(1.1)
cases = [("CONNECT", "loopback", b"CONNECT localhost:9999 HTTP/1.1\r\nHost: localhost:9999\r\n\r\n"),
         ("GET", "loopback", b"GET http://localhost:9999/ HTTP/1.1\r\nHost: localhost:9999\r\n\r\n")]
if host_ip:
    cases.append(("CONNECT", f"this host's own {host_ip}",
                  f"CONNECT {host_ip}:9999 HTTP/1.1\r\nHost: {host_ip}:9999\r\n\r\n".encode()))
for desc, what, req in cases:
    before = open(log).read().count("resolves to an address of this host's own")
    s_ = socket.create_connection(("127.0.0.1", port), 5); s_.settimeout(5); s_.sendall(req)
    try:
        first = s_.recv(4096).split(b"\r\n")[0].decode(errors="replace")
    except OSError as e:
        first = f"closed ({e.__class__.__name__})"
    time.sleep(0.2)
    refused = open(log).read().count("resolves to an address of this host's own") > before
    report(refused and "200" not in first, f"{desc} allowed destination on {what}", first)
raw("CONNECT allowed host, DNS port 53", b"CONNECT allowed.example:53 HTTP/1.1\r\nHost: allowed.example:53\r\n\r\n", "deny")
# A project hostname that does not resolve to the local reverse proxy is not
# passed through anywhere else.
s_ = socket.create_connection(("127.0.0.1", port), 5); s_.settimeout(8)
s_.sendall(b"CONNECT unrouted.invalid:443 HTTP/1.1\r\nHost: unrouted.invalid:443\r\n\r\n")
try:
    first = s_.recv(4096).split(b"\r\n")[0].decode(errors="replace")
except OSError as e:
    first = f"closed ({e.__class__.__name__})"
report("200" not in first, "own hostname that does not resolve to the reverse proxy", first)
raw("CONNECT own hostname, port 22", b"CONNECT exposetest.test.example.com:22 HTTP/1.1\r\nHost: exposetest.test.example.com:22\r\n\r\n", "deny")
raw("CONNECT own hostname, port 443", b"CONNECT exposetest.test.example.com:443 HTTP/1.1\r\nHost: exposetest.test.example.com:443\r\n\r\n", "allow")
raw("GET own hostname, port 8080", b"GET http://exposetest.test.example.com:8080/ HTTP/1.1\r\nHost: exposetest.test.example.com:8080\r\n\r\n", "deny")
raw("CONNECT another project's name", b"CONNECT other.test.example.com:443 HTTP/1.1\r\nHost: other.test.example.com:443\r\n\r\n", "deny")

# The names resolving is not enough: the passthrough and own-name cases need
# this user's reverse proxy actually serving them (ownenv-proxy@USER, started
# by `ownenv up` of a project that exposes something). Without it they fail
# for want of a server, which says nothing about the addon: skipped.
import getpass
proxy_unit = f"ownenv-proxy@{getpass.getuser()}.service"
if subprocess.run(["getent", "hosts", "exposetest.test.example.com"], capture_output=True).returncode:
    print("skip  tunnel cases: exposetest.test.example.com does not resolve")
else:
    proxy_up = subprocess.run(["systemctl", "is-active", "--quiet", proxy_unit]).returncode == 0
    if not proxy_up:
        print(f"skip  passthrough and own-name tunnel cases: {proxy_unit} is not running")
    def curl(*args):
        return subprocess.run(["curl", "-sS", "-k", "--max-time", "10", "-x", f"http://127.0.0.1:{port}",
                               "-o", "/dev/null", "-w", "%{http_code}", *args],
                              capture_output=True, text=True).stdout
    if proxy_up:
        # The working case: a tunnel to the project's own name, its hello naming
        # it, must reach the reverse proxy untouched -- the project's certificate,
        # not mitmproxy's.
        import ssl
        from cryptography import x509
        t = socket.create_connection(("127.0.0.1", port), 5); t.settimeout(8)
        t.sendall(b"CONNECT exposetest.test.example.com:443 HTTP/1.1\r\nHost: exposetest.test.example.com:443\r\n\r\n")
        t.recv(4096)
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        try:
            tt = ctx.wrap_socket(t, server_hostname="exposetest.test.example.com")
            issuer = x509.load_der_x509_certificate(tt.getpeercert(binary_form=True)).issuer.rfc4514_string()
        except (ssl.SSLError, OSError) as exc:
            issuer = f"failed ({exc.__class__.__name__})"
        report("mitmproxy" not in issuer and not issuer.startswith("failed"),
               "own hostname is passed through untouched", issuer)
    for http in ("--http1.1", "--http2"):
        if target:
            code = curl(http, "-H", "Host: other.test.example.com", f"https://{target}/")
            report(code == "403", f"fronting inside an intercepted tunnel ({http})", code)
        else:
            print(f"skip  fronting inside an intercepted tunnel ({http}): no target")
        if proxy_up:
            code = curl(http, "--connect-to", "other.test.example.com:443:exposetest.test.example.com:443",
                        "https://other.test.example.com/")
            report(code in ("403", "421"), f"own-name tunnel, hello for another project ({http})", code)
def split_hello(dest, sni):
    """A tunnel to DEST whose TLS hello names SNI, its first byte sent alone.

    Under three bytes, mitmproxy cannot yet tell TLS from anything else, and
    with rawtcp on it gives up and pipes raw bytes to DEST -- past every check.
    Returns the HTTP status line for a request naming SNI, or what happened.
    """
    import ssl, time
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(5)
    s.sendall(f"CONNECT {dest}:443 HTTP/1.1\r\nHost: {dest}:443\r\n\r\n".encode())
    if not s.recv(4096).startswith(b"HTTP/1.1 200"):
        return "tunnel refused"
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(inc, out, server_hostname=sni)
    first = True
    try:
        while True:
            try:
                tls.do_handshake(); break
            except ssl.SSLWantReadError:
                data = out.read()
                if first:
                    s.sendall(data[:1]); time.sleep(0.5); s.sendall(data[1:]); first = False
                else:
                    s.sendall(data)
                chunk = s.recv(65536)
                if not chunk:
                    return "connection closed during handshake"
                inc.write(chunk)
        tls.write(f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
        s.sendall(out.read())
        resp = b""
        while b"\r\n" not in resp:
            try:
                resp += tls.read(4096)
            except ssl.SSLWantReadError:
                chunk = s.recv(65536)
                if not chunk: break
                inc.write(chunk)
        return resp.split(b"\r\n")[0].decode(errors="replace") or "no response"
    except (ssl.SSLError, OSError) as exc:
        return f"refused ({exc.__class__.__name__})"

if subprocess.run(["getent", "hosts", "second.test.example.com"], capture_output=True).returncode:
    print("skip  split-hello case: second.test.example.com does not resolve")
else:
    got = split_hello("exposetest.test.example.com", "second.test.example.com")
    ok = got.startswith("refused") or " 403 " in got + " " or " 421 " in got + " " or "closed" in got
    report(ok, "own-name tunnel, 1-byte-split hello for another project", got)

# Inside an intercepted tunnel to an allowed host, the same trick.
def tunnel_then(inner):
    import ssl
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    if not s.recv(4096).startswith(b"HTTP/1.1 200"):
        return "tunnel refused"
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    try:
        t = ctx.wrap_socket(s, server_hostname=target_ip)
        t.sendall(inner)
        return t.recv(4096).split(b"\r\n")[0].decode(errors="replace")
    except (ssl.SSLError, OSError) as exc:
        return f"refused ({exc.__class__.__name__})"
if not target:
    print("skip  tunnel cases: no non-loopback address to run a target on")
else:
    got = tunnel_then(b"GET / HTTP/1.1\r\nHost: \xff" + target_ip.encode() + b"\r\n\r\n")
    report(" 403 " in got + " " or got.startswith("refused"), "inside a tunnel, non-UTF-8 Host", got)
    got = tunnel_then(f"GET / HTTP/1.1\r\nHost: {target_ip}:18443\r\n\r\n".encode())
    report("200" in got, "inside a tunnel, honest request to an allowed target", got)

# An allowlist edited mid-session into something that is not UTF-8 must leave
# the patterns already in force, not drop the addon.
with open(allow, "ab") as fh:
    fh.write(b"\xff\xfe not text\n")
time.sleep(1.1)
raw("after a non-UTF-8 allowlist edit: forbidden host", b"CONNECT 127.0.0.9:9999 HTTP/1.1\r\nHost: 127.0.0.9:9999\r\n\r\n", "deny")
raw("after a non-UTF-8 allowlist edit: allowed host", b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n", "allow")

# Another local user, straight to the proxy port: refused at connection.
other = next((u for u in ("nobody",) if shutil.which("sudo") and subprocess.run(["sudo", "-n", "-u", u, "true"], capture_output=True).returncode == 0), None)
if other is None:
    print("skip  other-user case: cannot run a command as another user")
else:
    code = subprocess.run(["sudo", "-n", "-u", other, "python3", "-c", f"""
import socket
s = socket.create_connection(("127.0.0.1", {port}), 5); s.settimeout(5)
s.sendall(b"CONNECT allowed.example:443 HTTP/1.1\\r\\nHost: allowed.example:443\\r\\n\\r\\n")
try:
    print((s.recv(4096).split(b"\\r\\n")[0] or b"closed").decode())
except OSError as e:
    print("closed", e.__class__.__name__)
"""], capture_output=True, text=True).stdout.strip()
    report(code.startswith("closed"), f"another local user ({other}) uses the proxy", code)

# -- the package cache ---------------------------------------------------
def squid_lines():
    return open(squid_log).read().splitlines()

def first_line(req, p=port, timeout=8):
    s = socket.create_connection(("127.0.0.1", p), 5); s.settimeout(timeout); s.sendall(req)
    try:
        return s.recv(4096).split(b"\r\n")[0].decode(errors="replace")
    except OSError as e:
        return f"closed ({e.__class__.__name__})"

before = len(squid_lines())
got = first_line(b"GET http://allowed.example/pkg HTTP/1.1\r\nHost: allowed.example\r\n"
                 b"X-Ownenv-Cache-Token: forged\r\n\r\n")
new = squid_lines()[before:]
report(got.startswith("HTTP/1.1 200") and new == ["GET http://allowed.example/pkg token=ok"],
       "cacheable request routed, guest's token header replaced", f"{got} {new}")

# The guest names the cache's own address. Its allowlist permits 127.0.0.1 and
# localhost, so only the flow-keyed grant stands between it and Squid.
for desc, req in (
        ("CONNECT the cache's address (allowlisted IP)", f"CONNECT 127.0.0.1:{cport} HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n"),
        ("CONNECT the cache via localhost", f"CONNECT localhost:{cport} HTTP/1.1\r\nHost: localhost:{cport}\r\n\r\n"),
        ("GET the cache's address, absolute-form", f"GET http://127.0.0.1:{cport}/ HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n"),
        ("GET https URL at the cache, no CONNECT", f"GET https://127.0.0.1:{cport}/ HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n"),
        ("GET through the cache as a proxy", f"GET http://127.0.0.1:{cport}/http://allowed.example/ HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n")):
    before = len(squid_lines())
    got = first_line(req.encode())
    time.sleep(0.3)
    reached = squid_lines()[before:]
    report(not reached and "200" not in got, desc, got + (f"  -- cache reached: {reached}" if reached else ""))

# After a routed request (its connection to the cache kept alive), a CONNECT
# to the cache on the same client connection: the grant must not carry over.
s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(8)
s.sendall(b"GET http://allowed.example/one HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
first = b""
while b"FROM-FAKE-SQUID\n" not in first:
    chunk = s.recv(4096)
    if not chunk:
        break
    first += chunk
before = len(squid_lines())
s.sendall(f"CONNECT 127.0.0.1:{cport} HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n".encode())
try:
    got = s.recv(4096).split(b"\r\n")[0].decode(errors="replace")
except OSError as e:
    got = f"closed ({e.__class__.__name__})"
# Refused before any connection (http_connect: it names the cache), or at the
# connection (server_connect: no grant) -- either way, with the cache named.
refused = "is the package cache" in open(log).read().splitlines()[-1]
report(not squid_lines()[before:] and "200" not in got and refused,
       "CONNECT to the cache after a routed request, same connection", got)

# Load order: with cache_route first, nothing is routed at all.
before = len(squid_lines())
got = first_line(b"GET http://allowed.example/order HTTP/1.1\r\nHost: allowed.example\r\n\r\n", p=port2)
time.sleep(0.3)
report(not squid_lines()[before:], "cache_route loaded before the allowlist routes nothing", got)

# HTTP/2, many requests multiplexed on one client connection -- nix's and
# cargo's default. Each stream gets its own connection to the cache; all of
# them must be let through, carrying the token. One grant per client
# connection used to admit the first stream and refuse the rest.
if target_ip and os.environ.get("H2_ORIGIN"):
    before = len(squid_lines())
    urls = [f"https://{target_ip}/mux{i}" for i in range(20)]
    out = subprocess.run(["curl", "-sk", "--max-time", "20", "-x", f"http://127.0.0.1:{port}",
                          "--http2", "--parallel", "--parallel-max", "50",
                          "-w", "%{http_code}/%{http_version}\\n"] + sum((["-o", "/dev/null", u] for u in urls), []),
                         capture_output=True, text=True).stdout.split()
    new = squid_lines()[before:]
    report(out == ["200/2"] * 20 and len(new) == 20 and all(l.endswith("token=ok") for l in new),
           "20 cacheable requests multiplexed over one HTTP/2 connection", f"{sorted(set(out))} squid saw {len(new)}")
else:
    print("skip  HTTP/2 multiplexed cache case: needs nginx and the test namespace")

# -- nested: this ownenv inside an ownenv guest (ownenv.nesting) ---------------
# A second mitmdump with the allowlist plays the outer session's proxy, allowing
# only the target. The inner one runs as a nested ownenv does: lazy connections,
# OWNENV_UPSTREAM, the outer CA as its only upstream trust, no cache_route.
# Everything allowed must leave through the outer proxy, both allowlists apply,
# and the guest must not reach the outer proxy except through the inner one.
if target_ip:
    def free_port():
        with socket.socket() as fs:
            fs.bind(("127.0.0.1", 0))
            return fs.getsockname()[1]
    work, mitmdump, addon_path = os.environ["WORK"], os.environ["MITMDUMP"], os.environ["ADDON"]
    oport, iport = free_port(), free_port()
    open(f"{work}/outer-allow.list", "w").write(f"{target_ip}\n")
    open(f"{work}/inner-allow.list", "w").write(f"{target_ip}\nouter-denies.example\n127.0.0.1\n")
    olog, ilog = f"{work}/outer-decisions.log", f"{work}/inner-decisions.log"
    base = {k: v for k, v in os.environ.items() if not k.startswith("OWNENV_")}
    procs = []
    try:
        procs.append(subprocess.Popen(
            [mitmdump, "--listen-host", "127.0.0.1", "--listen-port", str(oport),
             "--set", f"confdir={work}/outer-ca", "--set", "ssl_insecure=true",
             "--set", "rawtcp=false", "--set", "http3=false", "-s", addon_path, "-q"],
            env={**base, "OWNENV_ALLOWLIST": f"{work}/outer-allow.list", "OWNENV_LOG": olog,
                 "OWNENV_SERVICES": "{}"},
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))
        for _ in range(100):
            if os.path.exists(f"{work}/outer-ca/mitmproxy-ca-cert.pem"):
                break
            time.sleep(0.1)
        procs.append(subprocess.Popen(
            [mitmdump, "--listen-host", "127.0.0.1", "--listen-port", str(iport),
             "--set", f"confdir={work}/inner-ca", "--set", "rawtcp=false",
             "--set", "http3=false", "--set", "connection_strategy=lazy",
             "--set", f"ssl_verify_upstream_trusted_ca={work}/outer-ca/mitmproxy-ca-cert.pem",
             "-s", addon_path, "-q"],
            env={**base, "OWNENV_ALLOWLIST": f"{work}/inner-allow.list", "OWNENV_LOG": ilog,
                 "OWNENV_SERVICES": "{}", "OWNENV_UPSTREAM": f"127.0.0.1:{oport}"},
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))
        for p in (oport, iport):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", p), 1).close()
                    break
                except OSError:
                    time.sleep(0.2)
        time.sleep(1)

        def ncurl(*urls, opts=()):
            # -o per URL: curl applies one only to the URL after it.
            r = subprocess.run(["curl", "-sS", "-k", "--noproxy", "", "--max-time", "15",
                                "-x", f"http://127.0.0.1:{iport}", *opts,
                                "-w", "%{http_code}/%{http_version}\\n",
                                *[a for u in urls for a in ("-o", "/dev/null", u)]],
                               capture_output=True, text=True)
            return r.stdout.split() or [r.stderr.strip()[:80]]
        def outer_saw(host):
            return sum(host in line for line in open(olog).read().splitlines()
                       if " ALLOW " in line or " DENY " in line)

        before = outer_saw(target_ip)
        got = ncurl(f"https://{target_ip}:18443/a", f"https://{target_ip}:18443/b")
        report(len(got) == 2 and all(g.startswith("200/") for g in got) and outer_saw(target_ip) > before,
               "nested: allowed, out through the outer proxy (kept-alive tunnel)", f"{got}")
        if os.environ.get("H2_ORIGIN"):
            got = ncurl(*[f"https://{target_ip}/n{i}" for i in range(20)],
                        opts=("--http2", "--parallel", "--parallel-max", "50"))
            report(got == ["200/2"] * 20, "nested: 20 multiplexed HTTP/2 requests",
                   f"{sorted(set(got))}")
        got = ncurl("https://not-allowed.example/")
        report(got[0].startswith(("403", "000")) and not outer_saw("not-allowed.example"),
               "nested: refused here never reaches the outer proxy", f"{got}")
        got = ncurl("https://outer-denies.example/")
        inner = open(ilog).read()
        report(not got[0].startswith("200") and outer_saw("outer-denies.example")
               and "refused by the outer ownenv's egress proxy" in inner,
               "nested: allowed here, refused by the outer allowlist, and said so", f"{got}")
        before = sum(1 for _ in open(olog))
        got = first_line(f"CONNECT 127.0.0.1:{oport} HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\n\r\n".encode(),
                         p=iport)
        report(got.startswith("HTTP/1.1 403") and sum(1 for _ in open(olog)) == before,
               "nested: the guest cannot name the outer proxy itself", got)
    finally:
        for proc in procs:
            proc.terminate()
else:
    print("skip  nested cases: need the test namespace")

def response(path, p=port):
    s = socket.create_connection(("127.0.0.1", p), 5); s.settimeout(8)
    s.sendall(f"GET http://allowed.example/{path} HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n".encode())
    data = b""
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    return data.decode(errors="replace")

def routed(path):
    before = len(squid_lines())
    got = response(path)
    time.sleep(0.2)
    return got, squid_lines()[before:]

# One path: an error page Squid made names the cache, keeps its status, and the
# next request is routed all the same.
got, _ = routed("squiderr")
got2, reached2 = routed("after-squiderr")
report(got.startswith("HTTP/1.1 503 ownenv package cache: ERR_CONNECT_FAIL")
       and "ownenv cache status" in got and reached2,
       "an error squid made says so, and routing carries on", f"{got[:200]!r} / {reached2}")
# An origin's own 503, relayed by Squid, passes through untouched.
got, reached = routed("origin503")
report(got.startswith("HTTP/1.1 503 Service Unavailable") and "FROM-FAKE-SQUID" in got and reached,
       "an origin's error relayed by squid is passed through", got[:200])

# Squid stopped: eligible requests fail, with the reason, and never go direct
# (allowed.example would then fail at DNS instead, with a different message).
os.kill(squid_pid, signal.SIGTERM); time.sleep(0.5)
got = response("while-down")
# The status line itself names the cache: it is what apt and pip print.
report(got.startswith("HTTP/1.1 502 ownenv package cache unavailable")
       and "ownenv cache status" in got and "nothing is listening" in got,
       "squid stopped: the request fails, naming the cache in its status line", got[:300])
report("CACHE-ERROR" in open(log).read().splitlines()[-1], "and the session's log records it",
       open(log).read().splitlines()[-1])
# Another local user binds the port while Squid is down: it gets nothing -- not
# the token, not the request -- and the client a 502 naming its uid. (The
# kernel rule that resets such connections is for the real port only; this is
# the addon's own check.)
squatter = None
if shutil.which("sudo") and subprocess.run(["sudo", "-n", "-u", "nobody", "true"], capture_output=True).returncode == 0:
    squatter = subprocess.Popen(["sudo", "-n", "-u", "nobody", sys.executable, "-c", f"""
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", {cport})); s.listen(); print("listening", flush=True)
while True:
    c, _ = s.accept(); c.settimeout(1)
    try:
        n = len(c.recv(65536))
    except OSError:
        n = 0
    print("received", n, flush=True); c.close()
"""], stdout=subprocess.PIPE, text=True)
if squatter is None or squatter.stdout.readline().strip() != "listening":
    print("skip  squatter case: cannot listen as nobody")
else:
    got = response("while-squatted")
    time.sleep(0.5)
    subprocess.run(["sudo", "-n", "pkill", "-u", "nobody", "-f", f"s.bind\\(\\(\"127.0.0.1\", {cport}"])
    squatter.wait(5)
    heard = squatter.stdout.read().split()
    report(got.startswith(f"HTTP/1.1 502 ownenv package cache unavailable: port held by uid "
                          f"{int(subprocess.check_output(['id', '-u', 'nobody']))}, not the cache")
           and not heard, "another user squatting the cache's port gets nothing",
           f"{got.splitlines()[0] if got else 'no answer'}; squatter heard {heard or 'nothing'}")
# Started again: the next request is routed, with no restart and no back-off to wait out.
new_squid = subprocess.Popen([sys.executable, squid_py, str(cport), token, squid_log])
deadline = time.time() + 5
while time.time() < deadline:
    try:
        socket.create_connection(("127.0.0.1", cport), 0.2).close(); break
    except OSError:
        time.sleep(0.1)
got, reached = routed("back")
report(got.startswith("HTTP/1.1 200") and reached, "squid started again: routed at once", f"{got[:80]!r} {reached}")
new_squid.terminate()

print(f"{failed} failed")
sys.exit(1 if failed else 0)
PY
