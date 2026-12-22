"""Detect running inside an ownenv guest and locate the outer session's egress proxy."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from pathlib import Path

from .config import ConfigError

SESSION_ENV = Path("/etc/ownenv/session.env")


@dataclass(frozen=True)
class Outer:
    """Outer ownenv session's egress proxy and CA."""

    proxy: tuple[str, int]
    ca: Path

    @property
    def proxy_spec(self) -> str:
        return f"{self.proxy[0]}:{self.proxy[1]}"


def _parse(text: str) -> dict[str, str]:
    env = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.startswith("OWNENV_"):
            env[key] = value.strip()
    return env


def read(path: Path = SESSION_ENV) -> Outer | None:
    """Return the outer proxy if PATH indicates an ownenv guest, else None."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f"{path} exists but cannot be read ({exc})") from None

    env = _parse(text)
    proxy, ca = env.get("OWNENV_EGRESS_PROXY"), env.get("OWNENV_EGRESS_CA")
    if not proxy or not ca:
        raise ConfigError(
            f"{path} indicates an ownenv guest, but lacks OWNENV_EGRESS_PROXY / "
            f"OWNENV_EGRESS_CA (outer ownenv is too old); upgrade and restart the outer session"
        )
    host, _, port = proxy.rpartition(":")
    if not host or not port.isdigit():
        raise ConfigError(f"OWNENV_EGRESS_PROXY in {path} is {proxy!r}, expected host:port")
    ca_path = Path(ca)
    if not ca_path.is_file():
        raise ConfigError(f"outer ownenv CA {ca_path} (OWNENV_EGRESS_CA in {path}) is missing")
    return Outer(proxy=(host, int(port)), ca=ca_path)


@cache
def outer() -> Outer | None:
    """Outer proxy for this process, cached after first read."""
    return read()
