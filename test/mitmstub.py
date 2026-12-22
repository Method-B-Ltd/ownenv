"""Just enough of mitmproxy to import and drive the addons, which run inside it.

mitmproxy is not installed in the test environment. The addons only need its
module names at import time, plus flows with headers; test/egress-addon.sh runs
them against a real mitmdump.
"""

from __future__ import annotations

import importlib.util
import itertools
import sys
import types
from pathlib import Path

SHARE = Path(__file__).resolve().parent.parent / "share"
_ids = itertools.count(1)


class Headers:
    """Case-insensitive, multi-valued, like mitmproxy's."""

    def __init__(self, **kv: str) -> None:
        self._items: list[tuple[str, str]] = [(k.replace("_", "-"), v) for k, v in kv.items()]

    def get(self, name: str, default=None):
        for k, v in self._items:
            if k.lower() == name.lower():
                return v
        return default

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self._items if k.lower() == name.lower()]

    def set_all(self, name: str, values: list[str]) -> None:
        self._items = [(k, v) for k, v in self._items if k.lower() != name.lower()]
        self._items += [(name, v) for v in values]

    def pop(self, name: str, default=None):
        value = self.get(name, default)
        self._items = [(k, v) for k, v in self._items if k.lower() != name.lower()]
        return value

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None

    def __setitem__(self, name: str, value: str) -> None:
        self.set_all(name, [value])

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value


class Response:
    def __init__(self, status_code: int, content: bytes | str = b"", headers=None) -> None:
        self.status_code = status_code
        self.content = content.encode() if isinstance(content, str) else content
        self.headers = Headers(**{k.replace("-", "_"): v for k, v in (headers or {}).items()})
        self.reason = ""
        self.stream = False

    @property
    def text(self) -> str:
        return self.content.decode()

    @text.setter
    def text(self, value: str) -> None:
        self.content = value.encode()

    @classmethod
    def make(cls, status_code: int, content: bytes = b"", headers=None):
        return cls(status_code, content, headers)


class Request:
    def __init__(self, url: str, method: str = "GET", **headers: str) -> None:
        self.scheme, rest = url.split("://", 1)
        hostport, _, path = rest.partition("/")
        self.host, _, port = hostport.partition(":")
        self.port = int(port) if port else {"http": 80, "https": 443}[self.scheme]
        self.path = "/" + path
        self.authority = ""
        self.method = method
        self.raw_content = b""
        self.headers = Headers(host=hostport, **headers)


class Conn:
    def __init__(self, address=None, peername=None) -> None:
        self.id = f"conn-{next(_ids)}"
        self.address, self.peername = address, peername
        self.error = None
        self.sni = None


class Flow:
    def __init__(self, url: str, method: str = "GET", client=None, **headers: str) -> None:
        self.id = f"flow-{next(_ids)}"
        self.request = Request(url, method, **headers)
        self.response = None
        self.error = None
        self.metadata: dict = {}
        self.client_conn = client or Conn()
        self.server_conn = Conn()


def make_ctx(addons: dict | None = None, chain: list | None = None):
    log: list[str] = []
    registry = addons if addons is not None else {}
    ctx = types.SimpleNamespace(
        log=types.SimpleNamespace(warn=log.append, info=lambda *_: None),
        master=types.SimpleNamespace(addons=types.SimpleNamespace(
            get=registry.get, chain=chain if chain is not None else [])))
    ctx.messages = log
    return ctx


def load(name: str, ctx=None):
    """Import share/mitm/NAME.py against the stub; returns the module."""
    stub = types.ModuleType("mitmproxy")
    stub.ctx = ctx or make_ctx()
    stub.http = types.SimpleNamespace(HTTPFlow=Flow, Response=Response)
    stub.tls = types.SimpleNamespace(ClientHelloData=object)
    stub.version = types.SimpleNamespace(VERSION="12.3.1")
    am = types.ModuleType("mitmproxy.addonmanager")

    def traverse(chain):
        for a in chain:
            yield a
            if hasattr(a, "addons"):
                yield from traverse(a.addons)
    am.traverse = traverse
    stub.addonmanager = am
    # Left installed: the addons also import from it inside hooks. Nothing
    # else in the test suite imports mitmproxy.
    sys.modules["mitmproxy"], sys.modules["mitmproxy.addonmanager"] = stub, am
    spec = importlib.util.spec_from_file_location(name, SHARE / "mitm" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ctx = stub.ctx  # the addon reads ctx at call time, from its own globals
    mod._stub = stub
    return mod
