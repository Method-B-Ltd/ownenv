"""allowlist.py nested inside an ownenv guest: allowed flows leave through the
outer session's proxy, local ones do not, and the guest cannot reach that proxy
itself (ownenv.nesting).

Against a stub of mitmproxy (test/unit/mitmstub.py); test/egress-addon.sh repeats
the important cases with a real mitmdump standing in for the outer layer.
"""

import types

import pytest

import mitmstub
from mitmstub import Conn, Flow

UP = ("127.0.0.1", 8080)


@pytest.fixture
def allowlist(tmp_path, monkeypatch):
    mod = mitmstub.load("allowlist")
    allow = tmp_path / "allow.list"
    allow.write_text("registry.npmjs.org\nlocalhost\n127.0.0.1\n")
    monkeypatch.setenv("OWNENV_ALLOWLIST", str(allow))
    monkeypatch.setenv("OWNENV_LOG", str(tmp_path / "decisions.log"))
    monkeypatch.setenv("OWNENV_SERVICES", '{"llama.host": "127.0.0.1:8081"}')
    monkeypatch.setenv("OWNENV_UPSTREAM", "127.0.0.1:8080")
    monkeypatch.delenv("OWNENV_CACHE", raising=False)
    # No DNS, as in a guest: looking a name up is a bug in the nested path.
    # IP literals resolve without any, so they still work.
    real = mod.socket.getaddrinfo
    def no_dns(host, *a, **k):
        import ipaddress
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise AssertionError(f"resolved {host!r} while nested") from None
        return real(host, *a, **k)
    monkeypatch.setattr(mod.socket, "getaddrinfo", no_dns)
    addon = mod.Allowlist()
    addon.load(None)
    addon._log = tmp_path / "decisions.log"
    return addon


def connect(addon, address, via=None):
    server = Conn(address=address)
    server.via = via
    data = types.SimpleNamespace(server=server, client=Conn())
    addon.server_connect(data)
    return data.server.error


def test_load_line_says_nested(allowlist):
    assert "nested, via the outer proxy 127.0.0.1:8080" in allowlist._log.read_text()


@pytest.mark.parametrize("url", ["https://registry.npmjs.org/is-number",
                                 "http://registry.npmjs.org/is-number"])
def test_an_allowed_flow_goes_through_the_outer_proxy(allowlist, url):
    flow = Flow(url)
    allowlist.request(flow)
    assert flow.response is None
    assert flow.server_conn.via == ("http", UP)
    # Plain HTTP is not pinned to a resolved address here: the outer proxy
    # resolves it, and an IP literal would be refused by the outer allowlist.
    assert flow.request.host == "registry.npmjs.org"


def test_a_denied_flow_goes_nowhere(allowlist):
    flow = Flow("https://example.org/")
    allowlist.request(flow)
    assert flow.response.status_code == 403 and getattr(flow.server_conn, "via", None) is None


def test_a_host_service_stays_local(allowlist):
    flow = Flow("http://llama.host/v1/models")
    allowlist.request(flow)
    assert flow.response is None and (flow.request.host, flow.request.port) == ("127.0.0.1", 8081)
    assert getattr(flow.server_conn, "via", None) is None


def test_the_guest_cannot_name_the_outer_proxy(allowlist):
    """Allowlisted as 127.0.0.1 here, and still refused: it would carry the guest
    past this allowlist to the outer one alone."""
    for hook, url in (("http_connect", "https://127.0.0.1:8080/"),
                      ("requestheaders", "http://127.0.0.1:8080/http://example.org/"),
                      ("request", "http://127.0.0.1:8080/http://example.org/")):
        flow = Flow(url)
        getattr(allowlist, hook)(flow)
        assert flow.response.status_code == 403, hook
        assert b"outer ownenv" in flow.response.content, hook


def test_the_connection_to_the_outer_proxy_is_admitted(allowlist):
    assert connect(allowlist, UP) is None


def test_other_loopback_destinations_still_refused(allowlist):
    assert "resolves to an address of this host's own" in connect(allowlist, ("127.0.0.1", 9999))


def test_a_target_behind_the_outer_proxy_is_not_resolved_here(allowlist):
    assert connect(allowlist, ("registry.npmjs.org", 443), via=("http", UP)) is None


def test_a_kept_alive_tunnel_through_the_outer_proxy_is_not_this_hosts_own(allowlist):
    flow = Flow("https://registry.npmjs.org/is-number")
    flow.server_conn.peername = UP  # the second request on the tunnel
    allowlist.request(flow)
    assert flow.response is None


def test_an_outer_refusal_is_recorded_as_the_outer_layers(allowlist):
    flow = Flow("https://registry.npmjs.org/is-number")
    flow.error = types.SimpleNamespace(
        msg="Upstream proxy 127.0.0.1:8080 refused HTTP CONNECT request: 403 Forbidden")
    allowlist.error(flow)
    assert "refused by the outer ownenv's egress proxy" in allowlist._log.read_text()
