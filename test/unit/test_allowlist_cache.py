"""allowlist.py's side of the package cache: the one connection it lets reach
the cache, and the token header it strips from everything a guest sends.

Against a stub of mitmproxy (test/unit/mitmstub.py); test/egress-addon.sh repeats
the important cases in a real mitmdump.
"""

import types

import pytest

import mitmstub
from mitmstub import Conn, Flow

CACHE = ("127.0.0.1", 3129)


@pytest.fixture
def allowlist(tmp_path, monkeypatch):
    mod = mitmstub.load("allowlist")
    allow = tmp_path / "allow.list"
    # The case open item 0 is about: a user allowlist holding localhost and
    # an IP literal, so the guest can name the cache's address.
    allow.write_text("registry.npmjs.org\nlocalhost\n127.0.0.1\n")
    monkeypatch.setenv("OWNENV_ALLOWLIST", str(allow))
    monkeypatch.setenv("OWNENV_LOG", str(tmp_path / "decisions.log"))
    monkeypatch.setenv("OWNENV_CACHE", "127.0.0.1:3129")
    addon = mod.Allowlist()
    addon.load(None)
    addon._log = tmp_path / "decisions.log"
    return addon


def connect(addon, client, address, flow=None):
    """server_connect for a new connection; FLOW, if given, then runs on it."""
    data = types.SimpleNamespace(server=Conn(address=address), client=client)
    addon.server_connect(data)
    if flow is not None and not data.server.error:
        flow.server_conn = data.server
    return data.server.error


def finish(addon, flow):
    """The flow's response arrives (on whatever flow.server_conn is)."""
    flow.response = mitmstub.Response(200)
    addon.responseheaders(flow)


def routed(addon, client=None):
    """A flow as cache_route leaves it, granted."""
    flow = Flow("https://registry.npmjs.org/is-number", client=client)
    addon.request(flow)
    assert flow.response is None
    flow.request.scheme, (flow.request.host, flow.request.port) = "http", CACHE
    assert addon.grant_cache_connect(flow)
    return flow


def test_load_line_names_the_cache(allowlist):
    assert "cache 127.0.0.1:3129" in allowlist._log.read_text()


def test_routed_flow_reaches_the_cache_once(allowlist):
    flow = routed(allowlist)
    assert connect(allowlist, flow.client_conn, CACHE) is None
    # Used up: a second connection on the same client is the guest's.
    assert "package cache" in connect(allowlist, flow.client_conn, CACHE)


def test_guest_naming_the_cache_is_refused(allowlist):
    """Allowlisted as `127.0.0.1`, but not routed by ownenv: refused before any
    connection opens -- and, should one open anyway, refused there too."""
    client = Conn()
    flow = Flow("https://127.0.0.1:3129/", client=client)
    allowlist.http_connect(flow)
    assert flow.response.status_code == 403 and b"package cache" in flow.response.content
    assert "package cache" in connect(allowlist, client, CACHE)


def test_guest_naming_the_cache_cannot_spend_a_routed_flows_grant(allowlist):
    """The guarantee the grants rest on. A routed flow is waiting for its
    connection on this client; a guest request naming the cache, on the same
    client, is refused in every hook that precedes a connection, and the routed
    flow's grant is still there for it."""
    for hook in ("requestheaders", "request", "http_connect"):
        flow = routed(allowlist)
        guest = Flow("https://127.0.0.1:3129/", client=flow.client_conn)
        getattr(allowlist, hook)(guest)
        assert guest.response.status_code == 403, hook
        assert connect(allowlist, flow.client_conn, CACHE, flow) is None, hook


def test_multiplexed_flows_each_get_their_connection(allowlist):
    """HTTP/2: every stream's `request` before any `server_connect`, and one
    connection to the cache per stream. Used to admit only the first."""
    client = Conn()
    flows = [routed(allowlist, client) for _ in range(5)]
    assert [connect(allowlist, client, CACHE, f) for f in flows] == [None] * 5
    assert "package cache" in connect(allowlist, client, CACHE)  # and no more
    for f in flows:
        finish(allowlist, f)
    assert "package cache" in connect(allowlist, client, CACHE)


def test_a_flow_that_reused_a_connection_gives_its_grant_back(allowlist):
    first = routed(allowlist)
    assert connect(allowlist, first.client_conn, CACHE, first) is None
    finish(allowlist, first)
    again = routed(allowlist, first.client_conn)
    again.server_conn = first.server_conn  # keep-alive: no server_connect
    finish(allowlist, again)
    assert "package cache" in connect(allowlist, first.client_conn, CACHE)


def test_a_flow_that_failed_before_connecting_gives_its_grant_back(allowlist):
    flow = routed(allowlist)
    allowlist.error(flow)
    assert "package cache" in connect(allowlist, flow.client_conn, CACHE)


def test_grant_is_per_client_connection(allowlist):
    routed(allowlist)
    assert "package cache" in connect(allowlist, Conn(), CACHE)


def test_grant_only_for_the_configured_address(allowlist):
    flow = Flow("https://registry.npmjs.org/is-number")
    flow.request.scheme, flow.request.host, flow.request.port = "http", "127.0.0.1", 3128
    assert not allowlist.grant_cache_connect(flow)
    flow.request.host, flow.request.port = "localhost", 3129
    assert not allowlist.grant_cache_connect(flow)


def test_other_loopback_ports_still_refused_with_a_grant(allowlist):
    flow = routed(allowlist)
    assert "own" in connect(allowlist, flow.client_conn, ("127.0.0.1", 9999))


def test_no_cache_configured_means_no_exemption(allowlist):
    allowlist.cache_addr = None
    flow = Flow("https://registry.npmjs.org/is-number")
    flow.request.host, flow.request.port = CACHE
    assert not allowlist.grant_cache_connect(flow)
    assert "own" in connect(allowlist, flow.client_conn, CACHE)


def test_guest_token_header_is_stripped(allowlist):
    for hook in ("requestheaders", "request"):
        flow = Flow("https://registry.npmjs.org/is-number", x_ownenv_cache_token="ab" * 32)
        getattr(allowlist, hook)(flow)
        assert "x-ownenv-cache-token" not in flow.request.headers, hook
