"""mitmproxy addon: per-session egress allowlist, host-service routing, and TLS passthrough.

Configured via environment variables:
  OWNENV_ALLOWLIST    path to merged allowlist (reloaded on mtime/size change)
  OWNENV_SERVICES     JSON map of proxied host service name -> host:port
  OWNENV_LOG          path to append decision log lines
  OWNENV_PASSTHROUGH  JSON list of project hostnames (allowed with TLS passthrough)
  OWNENV_CACHE        host:port of loopback package cache (allowed via per-flow grants)
  OWNENV_UPSTREAM     host:port of outer ownenv egress proxy when nested
"""

from __future__ import annotations

import functools
import ipaddress
import json
import os
import socket
import time
from pathlib import Path

from mitmproxy import ctx, http, tls, version

DNS_PORTS = {53, 853, 5353}
CACHE_TOKEN_HEADER = "x-ownenv-cache-token"


def _load_patterns(path: str | None) -> list[str]:
    if not path:
        return []
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line.lower())
    return out


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


def _hostport(spec: str) -> tuple[str, int] | None:
    host, _, port = spec.strip().rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


def _printable(value: object) -> str:
    """Escape control characters and surrogates before logging or returning text."""
    return "".join(
        c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii")
        for c in str(value)
    )


def _socket_uid(peer: tuple, local: tuple) -> int | None:
    """UID owning the client end of an established loopback TCP connection."""
    def hexaddr(addr: tuple) -> str:
        return f"{socket.inet_aton(addr[0])[::-1].hex().upper()}:{addr[1]:04X}"

    want_local, want_remote = hexaddr(peer), hexaddr(local)
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        f = line.split()
        if f[1] == want_local and f[2] == want_remote and f[3] == "01":
            return int(f[7])
    return None


_local_cache: tuple[float, frozenset] = (0.0, frozenset())


def _local_addresses() -> frozenset:
    """Host interface addresses and local routes from /proc/net, cached for 2s."""
    global _local_cache
    if time.monotonic() - _local_cache[0] < 2:
        return _local_cache[1]
    found = set()
    last = None
    for line in Path("/proc/net/fib_trie").read_text().splitlines():
        line = line.strip()
        if line.startswith("|-- "):
            last = line[4:]
        elif line.endswith(" host LOCAL") and line.startswith("/") and last:
            found.add(ipaddress.ip_network(f"{last}{line.split()[0]}", strict=False))
    for line in Path("/proc/net/if_inet6").read_text().splitlines():
        found.add(ipaddress.ip_network(ipaddress.IPv6Address(int(line.split()[0], 16))))
    _local_cache = (time.monotonic(), frozenset(found))
    return _local_cache[1]


def _loopback(ip: str) -> bool:
    """True if IP is loopback, unspecified, link-local, or local to this host."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return (
        a.is_loopback or a.is_unspecified or a.is_link_local
        or any(a.version == net.version and a in net for net in _local_addresses())
    )


def _fail_closed(hook):
    """Refuse on any uncaught hook exception instead of letting mitmproxy continue."""
    @functools.wraps(hook)
    def wrapper(self, arg):
        try:
            return hook(self, arg)
        except Exception as exc:  # noqa: BLE001
            self._refuse(arg, f"internal error in {hook.__name__}: {exc.__class__.__name__}")
    return wrapper


class Allowlist:
    MAX_LOG_BYTES = 4 * 1024 * 1024
    MAX_LOG_LINE_CHARS = 1024

    def __init__(self) -> None:
        self.patterns: list[str] = []
        self.services: dict[str, str] = {}
        self._service_targets: set[str] = set()
        self._passthrough_conns: set[str] = set()
        self.passthrough: set[str] = set()
        self.log_path: str | None = None
        self._log_bytes = 0
        self._load_line: str | None = None
        self._rotation_denied = False
        self.allow_path: str | None = None
        self.stamp: tuple[int, int] | None = None
        self.cache_addr: tuple[str, int] | None = None
        self.upstream: tuple[str, int] | None = None
        # Per-client-connection grant counters for flows routed to the package cache.
        self._cache_grants: dict[str, int] = {}
        self._cache_flows: set[str] = set()
        self._cache_conns: dict[str, bool] = {}

    def load(self, loader) -> None:  # noqa: ANN001
        self.allow_path = os.environ.get("OWNENV_ALLOWLIST")
        self.services = json.loads(os.environ.get("OWNENV_SERVICES") or "{}")
        self.passthrough = {
            h.lower() for h in json.loads(os.environ.get("OWNENV_PASSTHROUGH") or "[]")
        }
        self._service_targets = set(self.services.values())
        self.cache_addr = _hostport(os.environ.get("OWNENV_CACHE") or "")
        self.upstream = _hostport(os.environ.get("OWNENV_UPSTREAM") or "")
        self.log_path = os.environ.get("OWNENV_LOG")
        if self.log_path:
            try:
                self._log_bytes = os.path.getsize(self.log_path)
            except OSError:
                self._log_bytes = 0
        self.uid = os.getuid()
        self._refresh()
        self._record(
            "LOAD",
            os.environ.get("OWNENV_LAUNCH", "-"),
            f"mitmproxy {version.VERSION}; {len(self.patterns)} allowed patterns, "
            f"{len(self.services)} host services, "
            f"{len(self.passthrough)} passed-through hostnames"
            + (f"; cache {self.cache_addr[0]}:{self.cache_addr[1]}" if self.cache_addr else "")
            + (f"; nested, via the outer proxy {self.upstream[0]}:{self.upstream[1]}"
               if self.upstream else ""),
        )

    def grant_cache_connect(self, flow: http.HTTPFlow) -> bool:
        """Authorise one connection to the package cache for a flow routed by cache_route."""
        r = flow.request
        if self.cache_addr is None or (r.host, r.port) != self.cache_addr or flow.response:
            return False
        client = flow.client_conn.id
        self._cache_grants[client] = self._cache_grants.get(client, 0) + 1
        self._cache_flows.add(flow.id)
        return True

    def _spend_grant(self, data) -> bool:  # noqa: ANN001
        left = self._cache_grants.get(data.client.id, 0)
        if left <= 0:
            return False
        self._cache_grants[data.client.id] = left - 1
        self._cache_conns[data.server.id] = False
        return True

    def _settle_grant(self, flow: http.HTTPFlow) -> None:
        """Claim a cache connection opened for this flow, or return its unused grant."""
        if flow.id not in self._cache_flows:
            return
        self._cache_flows.discard(flow.id)
        server = flow.server_conn.id if flow.server_conn else None
        if server in self._cache_conns and not self._cache_conns[server]:
            self._cache_conns[server] = True
            return
        client = flow.client_conn.id
        if client in self._cache_grants:
            self._cache_grants[client] = max(0, self._cache_grants[client] - 1)

    def _names_cache(self, flow: http.HTTPFlow) -> str:
        """Refuse guest requests that directly target the cache or outer proxy."""
        r = flow.request
        if self.cache_addr and (r.host.lower(), r.port) == self.cache_addr:
            return f"is the package cache ({r.host}:{r.port}); only ownenv routes requests there"
        if self.upstream and (r.host.lower(), r.port) == self.upstream:
            return (
                f"is the outer ownenv's egress proxy ({r.host}:{r.port}); "
                f"only ownenv routes requests there"
            )
        return ""

    def _refresh(self) -> None:
        """Reload the allowlist on mtime/size change; retain prior patterns on error."""
        if not self.allow_path:
            return
        try:
            st = os.stat(self.allow_path)
        except OSError:
            return
        stamp = (st.st_mtime_ns, st.st_size)
        if stamp == self.stamp:
            return
        try:
            patterns = _load_patterns(self.allow_path)
        except Exception as exc:  # noqa: BLE001
            self._record("ERROR", "-", f"cannot re-read {self.allow_path}: {exc}")
            return
        first, self.stamp, self.patterns = self.stamp is None, stamp, patterns
        if not first:
            self._record("RELOAD", "-", f"{len(patterns)} patterns")

    def _record(self, verdict: str, host: str, detail: str = "") -> None:
        try:
            ts = time.strftime("%Y-%m-%dT%H:%M:%S")
            raw = f"{ts} {verdict} {host} {detail}".rstrip()
            line = _printable(raw[:self.MAX_LOG_LINE_CHARS + 1])
            if len(line) > self.MAX_LOG_LINE_CHARS:
                line = line[:self.MAX_LOG_LINE_CHARS - 3] + "..."
            if verdict == "LOAD":
                self._load_line = line
            if self.log_path:
                payload = line + "\n"
                nbytes = len(payload.encode("utf-8"))
                rotated = False
                if (
                    not self._rotation_denied
                    and self._log_bytes > 0
                    and self._log_bytes + nbytes > self.MAX_LOG_BYTES
                ):
                    try:
                        os.replace(self.log_path, f"{self.log_path}.1")
                        self._log_bytes = 0
                        rotated = True
                    except PermissionError:
                        # Older append-only AppArmor profile: stop retrying rotation.
                        self._rotation_denied = True
                    except OSError:
                        pass
                if rotated:
                    header = (self._load_line + "\n") if self._load_line and verdict != "LOAD" else ""
                    fresh = header + payload
                    try:
                        with open(self.log_path, "w", encoding="utf-8") as fh:
                            fh.write(fresh)
                        self._log_bytes = len(fresh.encode("utf-8"))
                    except OSError:
                        pass
                else:
                    try:
                        with open(self.log_path, "a", encoding="utf-8") as fh:
                            fh.write(payload)
                        self._log_bytes += nbytes
                    except OSError:
                        pass
            log_fn = ctx.log.info if verdict in ("ALLOW", "PASS", "INTERCEPT", "LOAD") else ctx.log.warn
            log_fn(f"ownenv: {line}")
        except Exception:  # noqa: BLE001
            pass

    def _refuse(self, arg, why: str) -> None:
        self._record("DENY", "-", why)
        if isinstance(arg, http.HTTPFlow):
            arg.response = http.Response.make(
                403, b"ownenv: refused\n", {"Content-Type": "text/plain"},
            )
        elif hasattr(arg, "server"):
            arg.server.error = f"ownenv: {why}"
        elif hasattr(arg, "error"):
            arg.error = f"ownenv: {why}"

    def _permitted(self, host: str) -> bool:
        return host in self.passthrough or any(_matches(host, p) for p in self.patterns)

    def _deny(self, flow: http.HTTPFlow, host: str, why: str = "") -> None:
        self._record("DENY", host, why)
        reason = why or "is not in this project's egress allowlist"
        flow.response = http.Response.make(
            403,
            _printable(f"ownenv: {host} {reason}\n").encode(),
            {"Content-Type": "text/plain"},
        )

    def _mismatch(self, flow: http.HTTPFlow, dest: str) -> str:
        """Reject requests whose Host header or :authority disagrees with the destination."""
        for field, value in (
            ("Host header", flow.request.headers.get("host", "")),
            ("authority", flow.request.authority),
        ):
            name = value.strip().lower()
            if name.startswith("["):
                name = name[1:name.find("]")]
            elif name.count(":") == 1:
                name = name.split(":")[0]
            if name and name != dest:
                return f"is the destination, but the {field} names {name}"
        return ""

    @_fail_closed
    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Stream every response so event streams deliver immediately and large
        # downloads do not buffer in RAM.
        self._settle_grant(flow)
        if flow.response:
            flow.response.stream = True

    @_fail_closed
    def error(self, flow: http.HTTPFlow) -> None:
        self._settle_grant(flow)
        msg = flow.error.msg if flow.error else ""
        if self.upstream and "Upstream proxy" in msg and "refused" in msg:
            self._record(
                "DENY",
                flow.request.host.lower(),
                "allowed here, refused by the outer ownenv's egress proxy "
                "(its allowlist is the one to change)",
            )

    @_fail_closed
    def client_connected(self, client) -> None:  # noqa: ANN001
        """Accept loopback connections from this user's UID only."""
        uid = _socket_uid(client.peername, client.sockname)
        if uid is None:
            # Closed before /proc/net/tcp could be read (e.g. startup readiness probe).
            self._record("DROP", "-", "unattributable local connection (closed before readable)")
            if hasattr(client, "error"):
                client.error = "ownenv: unattributable connection"
            return
        if uid != self.uid:
            self._refuse(client, f"connection from uid {uid}, not {self.uid}")

    @_fail_closed
    def client_disconnected(self, client) -> None:  # noqa: ANN001
        self._cache_grants.pop(client.id, None)

    @_fail_closed
    def requestheaders(self, flow: http.HTTPFlow) -> None:
        flow.request.headers.pop(CACHE_TOKEN_HEADER, None)
        if why := self._names_cache(flow):
            return self._deny(flow, flow.request.host.lower(), why)

    @_fail_closed
    def http_connect(self, flow: http.HTTPFlow) -> None:
        self._refresh()
        dest = flow.request.host.lower()
        if why := self._names_cache(flow) or self._mismatch(flow, dest):
            return self._deny(flow, dest, why)
        if flow.request.port in DNS_PORTS:
            # mitmproxy handles DNS ports before rawtcp, bypassing HTTP hooks.
            return self._deny(
                flow, dest,
                f"is not reachable on port {flow.request.port}: egress is HTTP and HTTPS only",
            )
        if dest in self.passthrough:
            if flow.request.port != 443:
                return self._deny(
                    flow, dest, f"is reachable on port 443 only, not {flow.request.port}",
                )
            return
        if dest in self.services or self._permitted(dest):
            return
        self._deny(flow, dest)

    @_fail_closed
    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Pass TLS through for project hostnames only when ClientHello SNI matches dest."""
        if data.context.server.id not in self._passthrough_conns:
            return
        dest = (data.context.server.sni or "").lower()
        if dest not in self.passthrough:
            return
        sni = (data.client_hello.sni or "").lower()
        if sni == dest:
            data.ignore_connection = True
            self._record("PASS", dest, "tls passed through")
        else:
            self._record("INTERCEPT", dest, f"hello names {sni or 'nothing'}, so not passed through")

    @_fail_closed
    def server_connect(self, data) -> None:  # noqa: ANN001
        address = data.server.address
        dest = (address[0] if address else "").lower()
        if self.upstream and address and tuple(address) == self.upstream:
            return
        if self.upstream and getattr(data.server, "via", None):
            return
        if self.cache_addr and address and tuple(address) == self.cache_addr:
            if not self._spend_grant(data):
                self._refuse(
                    data,
                    f"{dest}:{address[1]} is the package cache, and this "
                    f"connection was not routed there by ownenv",
                )
            return
        if (address and dest not in self.passthrough
                and f"{address[0]}:{address[1]}" not in self._service_targets):
            infos = socket.getaddrinfo(address[0], address[1], proto=socket.IPPROTO_TCP)
            if any(_loopback(info[4][0]) for info in infos):
                self._refuse(data, f"{dest} resolves to an address of this host's own")
                return
        if dest in self.passthrough:
            # Pin SNI and require resolution to the local reverse proxy front range (127.1.0.0/16).
            data.server.sni = dest
            front = sorted({
                info[4][0]
                for info in socket.getaddrinfo(dest, address[1], socket.AF_INET)
                if info[4][0].startswith("127.1.")
            })
            if not front:
                self._refuse(
                    data, f"{dest} does not resolve to the local reverse proxy (127.1.0.0/16)",
                )
                return
            data.server.address = (front[0], address[1])
            self._passthrough_conns.add(data.server.id)

    @_fail_closed
    def server_disconnected(self, data) -> None:  # noqa: ANN001
        self._passthrough_conns.discard(data.server.id)
        self._cache_conns.pop(data.server.id, None)

    @_fail_closed
    def request(self, flow: http.HTTPFlow) -> None:
        flow.request.headers.pop(CACHE_TOKEN_HEADER, None)
        self._refresh()
        dest = flow.request.host.lower()
        if why := self._names_cache(flow) or self._mismatch(flow, dest):
            return self._deny(flow, dest, why)

        peer = flow.server_conn.peername
        if (peer and _loopback(peer[0]) and dest not in self.passthrough
                and f"{peer[0]}:{peer[1]}" not in self._service_targets
                and not (self.upstream and tuple(peer[:2]) == self.upstream)):
            return self._deny(
                flow, dest, f"is connected to an address of this host's own ({peer[0]})",
            )

        if (peer is None and flow.request.scheme == "http" and dest not in self.services
                and dest not in self.passthrough and not self.upstream):
            # Resolve and pin plain HTTP destinations now to prevent DNS rebinding.
            try:
                infos = socket.getaddrinfo(dest, flow.request.port, proto=socket.IPPROTO_TCP)
            except OSError:
                infos = []
            addrs = [info[4][0] for info in infos]
            if addrs:
                if any(_loopback(a) for a in addrs):
                    return self._deny(flow, dest, "resolves to an address of this host's own")
                host_header, authority = flow.request.headers.get("host"), flow.request.authority
                flow.request.host = addrs[0]
                if host_header is not None:
                    flow.request.headers["host"] = host_header
                flow.request.authority = authority

        if target := self.services.get(dest):
            addr, _, port = target.rpartition(":")
            flow.request.host = addr
            flow.request.port = int(port)
            self._record("ALLOW", dest, f"-> {target}")
            return

        if dest in self.passthrough and flow.request.port != 443:
            return self._deny(
                flow, dest, f"is reachable over HTTPS on port 443 only, not {flow.request.port}",
            )

        if self._permitted(dest):
            self._record("ALLOW", dest, flow.request.path)
            if self.upstream:
                flow.server_conn.via = ("http", self.upstream)
            return

        self._deny(flow, dest)


addons = [Allowlist()]
