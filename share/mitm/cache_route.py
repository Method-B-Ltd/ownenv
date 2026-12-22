"""mitmproxy addon: route anonymous cacheable downloads through loopback Squid.

Loaded after `allowlist.py`. Re-addresses eligible GET/HEAD requests to listed
cacheable hosts as plain-HTTP proxy requests (`GET https://host/path HTTP/1.1`)
carrying the user's client token, with per-flow connection grants from the
allowlist addon. Fails loudly (no fallback to origin) when the cache is down.
"""

from __future__ import annotations

import os
import time
import urllib.parse
from pathlib import Path

from mitmproxy import ctx, http

TOKEN_HEADER = "x-ownenv-cache-token"
HOSTS_FILE = Path("/var/lib/ownenv-cache/cacheable-hosts")
STATUS_HINT = "run `ownenv cache status` on the host"
CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie")
SQUID_HEADERS = (
    "cache-status", "x-cache", "x-cache-lookup", "x-squid-error", "x-ownenv-cache-error",
)
ERROR_HEADER = "x-ownenv-cache-error"
LISTENER_TTL = 1.0


def load_hosts(path: Path) -> list[str]:
    """Load Squid dstdomain patterns (`name` or `.name`)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


def read_token(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        token = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return token if len(token) == 64 and all(c in "0123456789abcdef" for c in token) else ""


def _hex4(ip: str) -> str:
    return "{:08X}".format(int.from_bytes(bytes(map(int, ip.split("."))), "little"))


def listeners(
    addr: tuple[str, int],
    tcp: Path = Path("/proc/net/tcp"),
    tcp6: Path = Path("/proc/net/tcp6"),
) -> list[int] | None:
    """Return UIDs of sockets listening on ADDR (or matching wildcard), or None if unreadable."""
    port = "{:04X}".format(addr[1])
    v4 = {f"{_hex4(addr[0])}:{port}", f"00000000:{port}"}
    v6 = {f"{'0' * 32}:{port}", f"0000000000000000FFFF0000{_hex4(addr[0])}:{port}"}
    uids = []
    for table, want, required in ((tcp, v4, True), (tcp6, v6, False)):
        try:
            lines = table.read_text().splitlines()[1:]
        except (OSError, ValueError):
            if required:
                return None
            continue
        for f in (l.split() for l in lines):
            if len(f) > 7 and f[1] in want and f[3] == "0A" and f[7].isdigit():
                uids.append(int(f[7]))
    return uids


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("."):
        return host == pattern[1:] or host.endswith(pattern)
    return host == pattern


class CacheRoute:
    def __init__(self) -> None:
        self.addr: tuple[str, int] | None = None
        self.hosts: list[str] = []
        self.ordered = False
        self.token_path: Path | None = None
        self.cache_uid: int | None = None
        self._listener_ok_until = 0.0
        self._audit = None

    def load(self, loader) -> None:  # noqa: ANN001
        spec = os.environ.get("OWNENV_CACHE", "").strip()
        if spec:
            host, _, port = spec.rpartition(":")
            self.addr = (host, int(port))
        if tok := os.environ.get("OWNENV_CACHE_TOKEN_FILE"):
            self.token_path = Path(tok)
        uid = os.environ.get("OWNENV_CACHE_UID", "").strip()
        self.cache_uid = int(uid) if uid.isdigit() else None
        path = Path(os.environ.get("OWNENV_CACHE_HOSTS") or HOSTS_FILE)
        try:
            self.hosts = load_hosts(path)
        except OSError as exc:
            ctx.log.warn(f"ownenv-cache: no cacheable-host list ({exc}); routing nothing")
        self._audit = ctx.master.addons.get("allowlist")

    def _record(self, verdict: str, host: str, detail: str) -> None:
        if self._audit is not None:
            self._audit._record(verdict, host, detail)
        else:
            ctx.log.info(f"ownenv-cache: {verdict} {host} {detail}")

    def running(self) -> None:
        from mitmproxy.addonmanager import traverse

        self._audit = ctx.master.addons.get("allowlist")
        order = [a for a in traverse(ctx.master.addons.chain) if a is self or a is self._audit]
        self.ordered = self._audit is not None and order == [self._audit, self]
        if self.addr is not None and not self.ordered:
            ctx.log.warn(
                "ownenv-cache: allowlist addon is missing or loaded after cache_route; "
                "routing nothing"
            )

    def _name(self, flow: http.HTTPFlow) -> str:
        # Prefer Host/:authority over request.host (allowlist pins plain-HTTP host to IP).
        name = flow.request.headers.get("host") or flow.request.authority or flow.request.host
        name = name.strip().lower()
        if name.startswith("["):
            return name[1:name.find("]")]
        return name.rsplit(":", 1)[0] if name.count(":") == 1 else name

    def _eligible(self, flow: http.HTTPFlow, name: str) -> str:
        """Return "" if the request may go through Squid, else a short reason."""
        r = flow.request
        if r.method not in ("GET", "HEAD"):
            return f"method {r.method}"
        for h in CREDENTIAL_HEADERS:
            if h in r.headers:
                return f"carries {h}"
        if "upgrade" in r.headers:
            return "upgrade"
        if r.raw_content:
            return "has a body"
        default_port = {"http": 80, "https": 443}.get(r.scheme)
        if r.port != default_port:
            return f"port {r.port}"
        if not any(_matches(name, p) for p in self.hosts):
            return "host not cacheable"
        # Enforce origin-form path so crafted HTTP/2 :path values (e.g. `@other/x`)
        # cannot change the authority Squid parses out of the constructed URI.
        path = r.path
        if not path.startswith("/") or any(c in path for c in " \t\r\n\x00\\"):
            return "non-origin-form target"
        built = urllib.parse.urlsplit(f"{r.scheme}://{name}{path}")
        if (built.hostname or "") != name.lower() or built.username is not None \
                or built.password is not None or built.port is not None:
            return "target names another host"
        return ""

    def request(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        saved = (
            r.scheme, r.host, r.port, r.authority, r.path,
            r.headers.get_all("host"), r.headers.get_all("proxy-connection"),
        )
        try:
            self._route(flow)
        except Exception as exc:  # noqa: BLE001
            r.scheme, r.host, r.port, r.authority, r.path = saved[:5]
            r.headers.set_all("host", saved[5])
            r.headers.set_all("proxy-connection", saved[6])
            r.headers.pop(TOKEN_HEADER, None)
            why = f"internal error {exc.__class__.__name__}"
            flow.metadata["ownenv_cache"] = f"failed: {why}"
            self._refuse(flow, r.host, 502, why)

    def _refuse(
        self, flow: http.HTTPFlow, name: str, code: int, why: str, short: str = "",
    ) -> None:
        self._record("CACHE-ERROR", name, f"{why}; request failed")
        flow.response = http.Response.make(
            code,
            f"ownenv package cache unavailable: {why}.\n"
            f"This download goes through the host's package cache; {STATUS_HINT}.\n",
            {"Content-Type": "text/plain; charset=utf-8"},
        )
        flow.response.reason = "ownenv package cache unavailable" + (f": {short}" if short else "")

    def _route(self, flow: http.HTTPFlow) -> None:
        if self.addr is None or not self.ordered or flow.response is not None:
            return
        name = self._name(flow)
        if why := self._eligible(flow, name):
            flow.metadata["ownenv_cache"] = f"direct: {why}"
            if why != "host not cacheable":
                self._record("CACHE-SKIP", name, f"{why}; not cacheable, direct")
            return

        r = flow.request
        url = f"{r.scheme}://{name}{r.path}"
        token = read_token(self.token_path)
        if why := self.listener_problem():
            flow.metadata["ownenv_cache"] = f"failed: {why[0]}"
            self._refuse(flow, name, 502, why[1], why[2])
            return
        if not token:
            flow.metadata["ownenv_cache"] = "failed: no token"
            self._refuse(
                flow, name, 503,
                f"no client token in {self.token_path} (is this user still in the ownenv group?)",
            )
            return

        flow.metadata["ownenv_cache"] = "via"
        flow.metadata["ownenv_cache_url"] = url
        flow.metadata["ownenv_cache_name"] = name
        # Set host/port before Host header: mitmproxy's host setter rewrites Host.
        r.scheme = "http"
        r.host, r.port = self.addr
        r.authority = ""
        r.path = url
        r.headers["host"] = name
        r.headers.pop("proxy-connection", None)
        r.headers[TOKEN_HEADER] = token
        if self._audit is None or not self._audit.grant_cache_connect(flow):
            raise RuntimeError("allowlist did not grant the cache connection")

    def server_connect(self, data) -> None:  # noqa: ANN001
        address = data.server.address
        if self.addr is None or data.server.error or not address or tuple(address) != self.addr:
            return
        if why := self.listener_problem():
            data.server.error = f"ownenv package cache unavailable: {why[1]}; {STATUS_HINT}"

    def server_connect_error(self, data) -> None:  # noqa: ANN001
        address = data.server.address
        if self.addr is not None and address and tuple(address) == self.addr:
            self._listener_ok_until = 0.0

    def listener_problem(self) -> tuple[str, str, str] | None:
        assert self.addr is not None
        if time.monotonic() < self._listener_ok_until:
            return None
        uids = listeners(self.addr)
        if uids is None:
            return None
        where = f"{self.addr[0]}:{self.addr[1]}"
        if not uids:
            return (
                "not listening",
                f"nothing is listening on {where} (ownenv-cache.service stopped or restarting)",
                "",
            )
        foreign = sorted({u for u in uids if u != self.cache_uid})
        if foreign:
            whose = (
                f"ownenv-cache, uid {self.cache_uid}"
                if self.cache_uid is not None else "OWNENV_CACHE_UID unset, so no uid is"
            )
            return (
                "port held by another uid",
                f"port {where} is held by uid {foreign[0]}, not the cache ({whose}): another "
                f"local program is listening where Squid should be, so nothing was sent to "
                f"it; an admin finds it with: sudo ss -ltnpe 'sport = :{self.addr[1]}'",
                f"port held by uid {foreign[0]}, not the cache",
            )
        self._listener_ok_until = time.monotonic() + LISTENER_TTL
        return None

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("ownenv_cache") != "via" or flow.response is None:
            return
        h = flow.response.headers
        name, url = flow.metadata["ownenv_cache_name"], flow.metadata["ownenv_cache_url"]
        code = flow.response.status_code
        made_by_squid = h.get(ERROR_HEADER, "-") not in ("-", "") and code >= 400
        if made_by_squid:
            err = h.get(ERROR_HEADER)
            flow.metadata["ownenv_cache_error"] = err
            flow.response.stream = False  # buffer so `response` can rewrite Squid's error page
            self._record("CACHE-ERROR", name, f"squid error {err} {code} {url.split('?', 1)[0]}")
        else:
            status = h.get("cache-status", "-").split(";", 1)[-1]
            err = h.get("x-squid-error")
            self._record(
                "CACHE",
                name,
                f"{status} age={h.get('age', '-')} size={h.get('content-length', '-')} {code}"
                + (f" squid-error={err}" if err else "")
                + f" {url.split('?', 1)[0]}",
            )
        for hdr in SQUID_HEADERS:
            h.pop(hdr, None)

    def response(self, flow: http.HTTPFlow) -> None:
        err = flow.metadata.get("ownenv_cache_error")
        if not err or flow.response is None:
            return
        url = flow.metadata["ownenv_cache_url"].split("?", 1)[0]
        flow.response.reason = f"ownenv package cache: {err}"
        flow.response.headers["content-type"] = "text/plain; charset=utf-8"
        if flow.request.method != "HEAD":
            flow.response.text = (
                f"The ownenv package cache (Squid on the host) could not fetch {url}.\n"
                f"Squid reported {err}: an origin it could not reach, or the cache itself; "
                f"if it persists, {STATUS_HINT}.\n"
            )

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("ownenv_cache") == "via":
            self._listener_ok_until = 0.0
            self._record(
                "CACHE-ERROR",
                flow.metadata["ownenv_cache_name"],
                f"{flow.error}; request failed",
            )


addons = [CacheRoute()]
