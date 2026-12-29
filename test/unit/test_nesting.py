"""Whether this ownenv runs inside an ownenv guest (ownenv.nesting)."""

import pytest

from ownenv import config, nesting


def _env(tmp_path, text):
    p = tmp_path / "session.env"
    p.write_text(text)
    return p


def test_not_a_guest(tmp_path):
    assert nesting.read(tmp_path / "absent") is None


def test_a_guest_names_its_outer_proxy_and_ca(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_text("x")
    outer = nesting.read(_env(tmp_path, f"OWNENV_LISTEN_HOST=0.0.0.0\nOWNENV_LISTEN_PORT=8080\n"
                                        f"OWNENV_EGRESS_PROXY=127.0.0.1:8080\nOWNENV_EGRESS_CA={ca}\n"))
    assert outer == nesting.Outer(proxy=("127.0.0.1", 8080), ca=ca)
    assert outer.proxy_spec == "127.0.0.1:8080"


def test_an_outer_ownenv_too_old_to_say_is_an_error(tmp_path):
    # What every session.env said before these keys: the bind address is not
    # somewhere to connect to, and the CA's place depends on the template.
    with pytest.raises(config.ConfigError, match="too old"):
        nesting.read(_env(tmp_path, "OWNENV_LISTEN_HOST=0.0.0.0\nOWNENV_LISTEN_PORT=8080\n"))


def test_a_missing_ca_is_an_error(tmp_path):
    with pytest.raises(config.ConfigError, match="CA"):
        nesting.read(_env(tmp_path, f"OWNENV_EGRESS_PROXY=127.0.0.1:8080\n"
                                    f"OWNENV_EGRESS_CA={tmp_path / 'nope'}\n"))


def test_a_malformed_proxy_is_an_error(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_text("x")
    with pytest.raises(config.ConfigError, match="host:port"):
        nesting.read(_env(tmp_path, f"OWNENV_EGRESS_PROXY=8080\nOWNENV_EGRESS_CA={ca}\n"))
