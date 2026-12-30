"""cache_route.py: the host list, the routing decision, the flow rewrite, the
token, the order check, and how a failure of the cache is reported -- against a
stub of mitmproxy (test/unit/mitmstub.py). test/egress-addon.sh runs it in a real
mitmdump.
"""

import types

import pytest

import mitmstub
from mitmstub import SHARE, Flow

TOKEN = "ab" * 32
SQUID_UID = 982     # ownenv-cache's, as OWNENV_CACHE_UID hands it to the addon
TOKEN_FILE = None   # this user's token file, per test (_token)


@pytest.fixture
def cache_route():
    return mitmstub.load("cache_route")


class Audit:
    """Stands in for the allowlist addon: records grants and log lines."""

    def __init__(self, grant=True):
        self.grant, self.granted, self.lines = grant, [], []

    def grant_cache_connect(self, flow):
        self.granted.append(flow.id)
        return self.grant

    def _record(self, verdict, host, detail=""):
        self.lines.append(f"{verdict} {host} {detail}")


@pytest.fixture(autouse=True)
def _squid_listening(cache_route, monkeypatch):
    """Squid is up unless a test says otherwise: the real kernel table says
    whatever this machine happens to run."""
    _listeners(cache_route, monkeypatch, [SQUID_UID])


def _listeners(mod, monkeypatch, uids):
    """What the kernel's tables say listens on the cache's port: these uids (None: unreadable)."""
    monkeypatch.setattr(mod, "listeners", lambda addr, tcp=None, tcp6=None: uids)


@pytest.fixture(autouse=True)
def _token(tmp_path_factory):
    global TOKEN_FILE
    TOKEN_FILE = tmp_path_factory.mktemp("clients") / "1000"
    TOKEN_FILE.write_text(TOKEN + "\n")


def routing(mod, audit=None, hosts=("registry.npmjs.org", ".archive.ubuntu.com")):
    addon = mod.CacheRoute()
    addon.addr = ("127.0.0.1", 3129)
    addon.hosts = list(hosts)
    addon.ordered, addon.token_path, addon.cache_uid = True, TOKEN_FILE, SQUID_UID
    addon._audit = audit if audit is not None else Audit()
    return addon


def test_default_list_and_shipped_module_hosts(cache_route, monkeypatch, tmp_path):
    import importlib.machinery
    import importlib.util
    from pathlib import Path

    assert cache_route.HOSTS_FILE == Path("/var/lib/ownenv-cache/cacheable-hosts")
    monkeypatch.setenv("OWNENV_MODULES_SHARE", str(SHARE / "modules"))
    monkeypatch.setenv("OWNENV_MODULES_ETC", str(tmp_path / "empty-etc"))
    loader = importlib.machinery.SourceFileLoader(
        "ownenv_cache_helper_test", str(SHARE / "cache" / "ownenv-cache-helper"),
    )
    spec = importlib.util.spec_from_loader("ownenv_cache_helper_test", loader)
    helper = importlib.util.module_from_spec(spec)
    loader.exec_module(helper)
    out = tmp_path / "cacheable-hosts"
    helper.CACHEABLE_HOSTS = out
    monkeypatch.setattr(helper, "_write_atomic", lambda p, text, uid, gid, mode: p.write_text(text))
    helper.write_cacheable_hosts()

    hosts = cache_route.load_hosts(out)
    assert {
        "registry.npmjs.org", "registry.yarnpkg.com",
        ".archive.ubuntu.com", ".deb.debian.org", "dl.fedoraproject.org",
        "geo.mirror.pkgbuild.com", "fastly.mirror.pkgbuild.com",
    } <= set(hosts)
    assert all(h and " " not in h and "*" not in h for h in hosts)


def test_load_hosts_comments_and_case(cache_route, tmp_path):
    f = tmp_path / "hosts"
    f.write_text("# header\n\n  Registry.NPMJS.org  # trailing\n\t# indented\n.Example.COM\n")
    assert cache_route.load_hosts(f) == ["registry.npmjs.org", ".example.com"]


def test_matches_is_squid_dstdomain(cache_route):
    m = cache_route._matches
    # Bare name: exactly that name.
    assert m("pypi.org", "pypi.org")
    assert not m("www.pypi.org", "pypi.org") and not m("evilpypi.org", "pypi.org")
    # Leading dot: the domain itself and its subdomains, nothing that merely ends alike.
    assert m("archive.ubuntu.com", ".archive.ubuntu.com")
    assert m("gb.archive.ubuntu.com", ".archive.ubuntu.com")
    assert not m("evilarchive.ubuntu.com", ".archive.ubuntu.com")
    assert not m("archive.ubuntu.com.evil.test", ".archive.ubuntu.com")
    # The old allowlist syntax is not a wildcard here (Squid would not treat it as one).
    assert not m("gb.archive.ubuntu.com", "*.archive.ubuntu.com")


def test_missing_list_routes_nothing(cache_route, tmp_path, monkeypatch):
    monkeypatch.setenv("OWNENV_CACHE", "127.0.0.1:3129")
    monkeypatch.setenv("OWNENV_CACHE_HOSTS", str(tmp_path / "absent"))
    addon = cache_route.CacheRoute()
    addon.load(None)
    assert addon.hosts == [] and addon.addr == ("127.0.0.1", 3129)
    assert any("routing nothing" in w for w in cache_route.ctx.messages)


def test_env(cache_route, tmp_path, monkeypatch):
    f = tmp_path / "hosts"
    f.write_text("only.example\n")
    monkeypatch.setenv("OWNENV_CACHE_HOSTS", str(f))
    monkeypatch.setenv("OWNENV_CACHE_TOKEN_FILE", str(tmp_path / "tok"))
    addon = cache_route.CacheRoute()
    addon.load(None)
    assert addon.hosts == ["only.example"]
    assert addon.token_path == tmp_path / "tok"


def test_read_token(cache_route, tmp_path):
    f = tmp_path / "tok"
    assert cache_route.read_token(f) == "" and cache_route.read_token(None) == ""
    f.write_text(TOKEN + "\n")
    assert cache_route.read_token(f) == TOKEN
    # Anything that is not exactly what the helper writes is no token at all:
    # it would otherwise go into a header line verbatim.
    for bad in ("ab" * 31, "AB" * 32, TOKEN + "\r\nX-Evil: 1", "zz" * 32):
        f.write_text(bad)
        assert cache_route.read_token(f) == ""


@pytest.mark.parametrize("url, headers, why", [
    ("https://registry.npmjs.org/x", {"authorization": "Bearer t"}, "carries authorization"),
    ("https://registry.npmjs.org/x", {"cookie": "a=b"}, "carries cookie"),
    ("https://registry.npmjs.org:8443/x", {}, "port 8443"),
    ("https://github.com/x", {}, "host not cacheable"),
    ("https://registry.npmjs.org/x", {"upgrade": "websocket"}, "upgrade"),
])
def test_ineligible_goes_direct(cache_route, url, headers, why):
    addon = routing(cache_route)
    flow = Flow(url, **headers)
    addon.request(flow)
    assert flow.metadata["ownenv_cache"] == f"direct: {why}"
    assert flow.request.host != "127.0.0.1" and "x-ownenv-cache-token" not in flow.request.headers
    assert addon._audit.granted == []


@pytest.mark.parametrize("target", [
    "@registry.npmjs.org/x",          # becomes userinfo: https://allowed@registry.npmjs.org/x
    "?x", "*", "\\registry.npmjs.org/x", "/x y", "/x\r\nX-Evil: 1", "",
])
def test_non_origin_form_targets_go_direct(cache_route, target):
    # Over HTTP/2 the client chooses :path; only origin-form naming exactly the checked host
    # may be rebuilt into an absolute URL for Squid.
    addon = routing(cache_route, hosts=("deb.debian.org", "registry.npmjs.org"))
    flow = Flow("https://deb.debian.org/x")
    flow.request.path = target
    addon.request(flow)
    assert flow.metadata["ownenv_cache"].startswith("direct: "), flow.metadata["ownenv_cache"]
    assert flow.request.host != "127.0.0.1" and "x-ownenv-cache-token" not in flow.request.headers
    assert addon._audit.granted == []


def test_post_goes_direct(cache_route):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/-/npm/v1/security/advisories/bulk", method="POST")
    addon.request(flow)
    assert flow.metadata["ownenv_cache"] == "direct: method POST"


@pytest.mark.parametrize("url, name", [
    ("https://registry.npmjs.org/is-number", "registry.npmjs.org"),
    ("http://gb.archive.ubuntu.com/ubuntu/pool/h/hello.deb", "gb.archive.ubuntu.com"),
])
def test_routed_flow_is_rewritten_for_squid(cache_route, url, name):
    audit = Audit()
    addon = routing(cache_route, audit)
    flow = Flow(url, proxy_connection="keep-alive")
    # The allowlist pinned a plain-HTTP flow to the address it checked.
    if url.startswith("http:"):
        flow.request.host = "198.51.100.7"
    addon.request(flow)
    r = flow.request
    assert flow.metadata["ownenv_cache"] == "via"
    assert (r.scheme, r.host, r.port, r.authority) == ("http", "127.0.0.1", 3129, "")
    # Absolute form, by the name the client used: Squid resolves it itself.
    assert r.path == url
    assert r.headers.get("host") == name
    assert r.headers.get("x-ownenv-cache-token") == TOKEN
    assert "proxy-connection" not in r.headers
    assert audit.granted == [flow.id]


def _assert_restored(flow):
    r = flow.request
    assert (r.scheme, r.host, r.port, r.path) == ("https", "registry.npmjs.org", 443, "/is-number")
    assert r.headers.get("host") == "registry.npmjs.org"
    assert r.headers.get("proxy-connection") == "keep-alive"
    assert "x-ownenv-cache-token" not in r.headers


def test_refused_grant_restores_and_fails_the_flow(cache_route):
    """The allowlist said no: the flow is put back exactly as it came -- never
    half re-addressed, and the token must not travel on -- and is answered
    with an error rather than sent anywhere: no fallback to the origin."""
    addon = routing(cache_route, Audit(grant=False))
    flow = Flow("https://registry.npmjs.org/is-number", proxy_connection="keep-alive")
    addon.request(flow)
    _assert_restored(flow)
    assert flow.metadata["ownenv_cache"].startswith("failed: internal error")
    assert flow.response.status_code == 502
    assert flow.response.reason == "ownenv package cache unavailable"
    assert "ownenv cache status" in flow.response.text
    assert addon._audit.lines[-1].startswith("CACHE-ERROR registry.npmjs.org internal error RuntimeError")


def test_an_exception_mid_rewrite_restores_the_flow(cache_route, monkeypatch):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/is-number", proxy_connection="keep-alive")

    def boom(*_):
        flow.request.scheme = "http"     # half-way through the rewrite
        raise ValueError("boom")
    monkeypatch.setattr(addon._audit, "grant_cache_connect", boom)
    addon.request(flow)
    _assert_restored(flow)
    assert flow.response.status_code == 502


def test_no_token_fails_the_request_and_does_not_go_direct(cache_route):
    addon = routing(cache_route)
    TOKEN_FILE.unlink()
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    assert flow.metadata["ownenv_cache"] == "failed: no token"
    assert flow.response.status_code == 503 and "no client token" in flow.response.text
    assert flow.request.host == "registry.npmjs.org" and addon._audit.granted == []
    # The helper writes it again (the user is added back): the next request is routed.
    TOKEN_FILE.write_text(TOKEN + "\n")
    nxt = Flow("https://registry.npmjs.org/is-number")
    addon.request(nxt)
    assert nxt.metadata["ownenv_cache"] == "via" and nxt.response is None


def test_out_of_order_routes_nothing(cache_route):
    addon = routing(cache_route)
    addon.ordered = False
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    assert "ownenv_cache" not in flow.metadata and flow.request.host == "registry.npmjs.org"


def test_denied_flow_is_left_alone(cache_route):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/is-number")
    flow.response = object()
    addon.request(flow)
    assert flow.request.host == "registry.npmjs.org"


def test_running_checks_the_load_order(cache_route):
    """The allowlist's request hook must run first: cache_route routes by the
    Host header the allowlist has just checked against the destination."""
    for order, expect in ((["allow", "cache"], True), (["cache", "allow"], False), (["cache"], False)):
        audit, addon = Audit(), cache_route.CacheRoute()
        objs = {"allow": audit, "cache": addon}
        # Scripts sit in the chain as Script addons holding the real ones.
        cache_route.ctx.master.addons.chain = [types.SimpleNamespace(addons=[objs[n]]) for n in order]
        cache_route.ctx.master.addons.get = lambda name, a=audit, o=order: a if "allow" in o else None
        addon.running()
        assert addon.ordered is expect, order


def test_response_headers_logged_and_stripped(cache_route):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    flow.response = mitmstub.Response(200, headers={
        "cache-status": "ownenv-cache;hit", "age": "12", "content-length": "4490"})
    addon.responseheaders(flow)
    assert "cache-status" not in flow.response.headers
    assert addon._audit.lines[-1] == (
        "CACHE registry.npmjs.org hit age=12 size=4490 200 https://registry.npmjs.org/is-number")


def test_error_on_routed_flow_is_logged(cache_route):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    flow.error = "Connection reset by peer"
    addon.error(flow)
    assert addon._audit.lines[-1] == ("CACHE-ERROR registry.npmjs.org Connection reset by peer; "
                                      "request failed")
    # And the next one is routed all the same: there is no state to recover from.
    assert _routed(addon).metadata["ownenv_cache"] == "via"


# -- failures, reported ---------------------------------------------------------

def _routed(addon):
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    assert flow.metadata["ownenv_cache"] == "via"
    return flow


def _answer(addon, flow, code, marker="-", body=b"<html>squid</html>", **headers):
    flow.response = mitmstub.Response(code, body, headers={"x-ownenv-cache-error": marker, **headers})
    flow.response.stream = True   # as allowlist.py leaves every response
    addon.responseheaders(flow)
    addon.response(flow)
    return flow


def test_a_squid_made_error_names_the_cache(cache_route):
    addon = routing(cache_route)
    flow = _answer(addon, _routed(addon), 503, "ERR_CONNECT_FAIL", x_squid_error="ERR_CONNECT_FAIL 111")
    assert addon._audit.lines[-1].startswith("CACHE-ERROR registry.npmjs.org squid error ERR_CONNECT_FAIL 503")
    assert "x-ownenv-cache-error" not in flow.response.headers and "x-squid-error" not in flow.response.headers
    # The status is the client's to act on, and stays; the words say which hop failed.
    assert flow.response.status_code == 503 and flow.response.stream is False
    assert flow.response.reason == "ownenv package cache: ERR_CONNECT_FAIL"
    assert "ownenv package cache" in flow.response.text and "ownenv cache status" in flow.response.text
    # The code named, the cause not guessed: it may be the origin or the cache.
    assert ("Squid reported ERR_CONNECT_FAIL: an origin it could not reach, or the cache itself"
            in flow.response.text)
    assert "Usually" not in flow.response.text
    # The next eligible request is routed regardless: no breaker, no going direct.
    assert _routed(addon).request.host == "127.0.0.1"


@pytest.mark.parametrize("code, marker, headers", [
    (503, "-", {}),                                         # the origin's own 503, relayed
    (503, "-", {"x_squid_error": "ERR_CONNECT_FAIL 111"}),  # ... from a mirror behind its own Squid
    (404, "-", {}),
    (200, "ERR_CONNECT_FAIL", {}),                          # stale served despite the origin: a good answer
    (502, None, {}),                                        # no marker at all: not Squid's
])
def test_origin_errors_pass_through_untouched(cache_route, code, marker, headers):
    addon = routing(cache_route)
    flow = _routed(addon)
    flow.response = mitmstub.Response(code, b"origin says", headers=(
        {"x-ownenv-cache-error": marker} if marker else {}) | headers)
    addon.responseheaders(flow)
    addon.response(flow)
    assert addon._audit.lines[-1].startswith("CACHE registry.npmjs.org")
    assert flow.response.content == b"origin says" and flow.response.reason == ""


def test_a_squid_error_to_head_has_no_body(cache_route):
    addon = routing(cache_route)
    flow = Flow("https://registry.npmjs.org/is-number", method="HEAD")
    addon.request(flow)
    _answer(addon, flow, 504, "ERR_READ_TIMEOUT", body=b"")
    assert flow.response.content == b"" and flow.response.reason.endswith("ERR_READ_TIMEOUT")


def _connect(addon, address, error=None):
    data = types.SimpleNamespace(server=mitmstub.Conn(address=address))
    data.server.error = error
    addon.server_connect(data)
    return data.server.error


def test_nothing_listening_refuses_the_connection_with_the_reason(cache_route, monkeypatch):
    addon = routing(cache_route)
    _listeners(cache_route, monkeypatch, [])
    err = _connect(addon, ("127.0.0.1", 3129))
    assert err.startswith("ownenv package cache unavailable: nothing is listening on 127.0.0.1:3129")
    assert "ownenv cache status" in err
    # Not for any other destination, nor over the allowlist's own refusal.
    assert _connect(addon, ("198.51.100.7", 443)) is None
    assert _connect(addon, ("127.0.0.1", 3129), error="not granted") == "not granted"
    # Listening, or the table unreadable: mitmproxy connects as it would anyway.
    for state in ([SQUID_UID], None):
        _listeners(cache_route, monkeypatch, state)
        assert _connect(addon, ("127.0.0.1", 3129)) is None


def test_listeners_reads_the_kernel_tables(tmp_path):
    cache_route = mitmstub.load("cache_route")   # unpatched (see _squid_listening)
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
    tcp, tcp6 = tmp_path / "tcp", tmp_path / "tcp6"
    tcp.write_text(head +
        "   0: 0100007F:0C39 00000000:0000 0A 00000000:00000000 00:00000000 00000000   981\n"
        "   1: 0100007F:1F90 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000\n"
        "   2: 0200007F:0C39 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002\n")
    tcp6.write_text(head)
    ask = lambda port, t=tcp: cache_route.listeners(("127.0.0.1", port), t, tcp6)  # noqa: E731
    assert ask(3129) == [981]
    assert ask(8080) == []                       # established, not listening
    assert cache_route.listeners(("127.0.0.1", 3129), tmp_path / "absent", tcp6) is None
    # No IPv6 in the kernel: its table is not needed.
    assert cache_route.listeners(("127.0.0.1", 3129), tcp, tmp_path / "absent") == [981]
    # Wildcards, and IPv6 ones (dual-stack or not), would get the connection too;
    # [::1] and 127.0.0.2 would not.
    tcp.write_text(head +
        "   0: 00000000:0C39 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534\n")
    tcp6.write_text(head +
        "   0: 00000000000000000000000000000000:0C39 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000  1001\n"
        "   1: 0000000000000000FFFF00000100007F:0C39 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000  1003\n"
        "   2: 00000000000000000000000001000000:0C39 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000  1004\n")
    assert sorted(ask(3129)) == [1001, 1003, 65534]


def test_a_squatter_on_the_port_gets_nothing(cache_route, monkeypatch):
    """Another uid holds the cache's port (bound while Squid was down): the
    request is answered here, naming that uid, and nothing goes to it -- no
    grant, no token, no re-addressing. The connect hook refuses it too."""
    addon = routing(cache_route)
    _listeners(cache_route, monkeypatch, [65534])
    flow = Flow("https://registry.npmjs.org/is-number", proxy_connection="keep-alive")
    addon.request(flow)
    _assert_restored(flow)
    assert addon._audit.granted == [] and "x-ownenv-cache-token" not in flow.request.headers
    assert flow.response.status_code == 502
    assert flow.response.reason == ("ownenv package cache unavailable: "
                                    "port held by uid 65534, not the cache")
    assert "not the cache (ownenv-cache, uid 982)" in flow.response.text
    assert "sudo ss -ltnpe" in flow.response.text
    assert flow.metadata["ownenv_cache"] == "failed: port held by another uid"
    err = _connect(addon, ("127.0.0.1", 3129))
    assert err.startswith("ownenv package cache unavailable: port 127.0.0.1:3129 is held by uid 65534")
    # Squid's own beside another (both would get connections): still refused.
    _listeners(cache_route, monkeypatch, [SQUID_UID, 1001])
    nxt = Flow("https://registry.npmjs.org/is-number")
    addon.request(nxt)
    assert nxt.response.status_code == 502 and "uid 1001" in nxt.response.reason
    # Without OWNENV_CACHE_UID no listener is Squid's.
    addon.cache_uid = None
    _listeners(cache_route, monkeypatch, [SQUID_UID])
    last = Flow("https://registry.npmjs.org/is-number")
    addon.request(last)
    assert last.response.status_code == 502 and "OWNENV_CACHE_UID unset" in last.response.text


def test_the_listener_check_is_kept_for_a_second(cache_route, monkeypatch):
    """Read once a second while good, not per request; never kept when bad;
    dropped when a connection to the cache fails."""
    addon = routing(cache_route)
    reads = []
    monkeypatch.setattr(cache_route, "listeners",
                        lambda addr, tcp=None, tcp6=None: reads.append(1) or state["uids"])
    now = [1000.0]
    monkeypatch.setattr(cache_route.time, "monotonic", lambda: now[0])
    state = {"uids": [SQUID_UID]}
    for _ in range(5):
        addon.request(Flow("https://registry.npmjs.org/is-number"))
    assert len(reads) == 1
    now[0] += 1.01
    addon.request(Flow("https://registry.npmjs.org/is-number"))
    assert len(reads) == 2
    # A failed connect to the cache: the next request reads again.
    addon.server_connect_error(types.SimpleNamespace(server=mitmstub.Conn(address=("198.51.100.7", 443))))
    addon.request(Flow("https://registry.npmjs.org/is-number"))
    assert len(reads) == 2                                    # not for another destination
    addon.server_connect_error(types.SimpleNamespace(server=mitmstub.Conn(address=("127.0.0.1", 3129))))
    state["uids"] = []
    down = Flow("https://registry.npmjs.org/is-number")
    addon.request(down)
    assert len(reads) == 3 and down.response.status_code == 502
    # Bad results are not kept: Squid back, the next request is routed.
    state["uids"] = [SQUID_UID]
    back = Flow("https://registry.npmjs.org/is-number")
    addon.request(back)
    assert len(reads) == 4 and back.metadata["ownenv_cache"] == "via"
    # A routed flow that failed (reset mid-body, say) drops the good answer too.
    back.error = "connection reset"
    addon.error(back)
    addon.request(Flow("https://registry.npmjs.org/is-number"))
    assert len(reads) == 5


def test_nothing_listening_answers_the_request_and_never_goes_direct(cache_route, monkeypatch):
    """Squid down: the request is answered here, with the cause in the reason
    phrase (what apt and pip print) and the body -- and it goes nowhere: not to
    the origin, not re-addressed, no grant. Only the report differs."""
    addon = routing(cache_route)
    _listeners(cache_route, monkeypatch, [])
    flow = Flow("https://registry.npmjs.org/is-number", proxy_connection="keep-alive")
    addon.request(flow)
    _assert_restored(flow)
    assert addon._audit.granted == []
    assert flow.metadata["ownenv_cache"] == "failed: not listening"
    assert flow.response.status_code == 502
    assert flow.response.reason == "ownenv package cache unavailable"
    assert "nothing is listening on 127.0.0.1:3129" in flow.response.text
    assert "ownenv cache status" in flow.response.text
    assert addon._audit.lines[-1].startswith("CACHE-ERROR registry.npmjs.org nothing is listening")
    # Squid back: the very next request is routed, no state kept.
    _listeners(cache_route, monkeypatch, [SQUID_UID])
    nxt = Flow("https://registry.npmjs.org/is-number")
    addon.request(nxt)
    assert nxt.metadata["ownenv_cache"] == "via" and nxt.response is None


def test_unreadable_kernel_table_still_routes(cache_route, monkeypatch):
    """Not knowing is not "down": the connect decides, as it would anyway."""
    addon = routing(cache_route)
    _listeners(cache_route, monkeypatch, None)
    flow = Flow("https://registry.npmjs.org/is-number")
    addon.request(flow)
    assert flow.metadata["ownenv_cache"] == "via" and flow.response is None
