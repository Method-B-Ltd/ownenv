"""Live kernel verification of the package cache's nftables listener rule.

Tests `share/cache/ownenv-cache.nft` (rule 3: `socket cgroupv2 level 2`) as
rendered by `ownenv-cache-helper` inside a disposable Ubuntu 26.04 guest VM,
requiring no host `sudo` and never touching host nftables:
  - Listener in the target unit's cgroup is answered.
  - After restarting the unit (new cgroup id), the stale table resets connections
    until reloaded for the new cgroup.
  - A listener in the root cgroup (level 0, where `socket cgroupv2 level 2`
    breaks instead of failing) is reset.
  - A listener in another cgroup (`user.slice`) is reset.
  - A `CLOSED` table resets all connections.
"""

from __future__ import annotations

import functools
import importlib.machinery
import importlib.util
import os
import re
import shlex
import time
from dataclasses import dataclass

import pytest

from ownenv import config, modules
from ownenv.vmm import VmSpec
from vm_helpers import find_built_image, guest_egress, running_vm, setpriv_prefix, sh

VM_NAME = "live-cache-rule"
TEST_PORT = 31290
TEST_TABLE = "ownenv_listener_test"
TEST_UNIT = "ownenv-listener-test.service"
SQUATTER_UNIT = "ownenv-listener-squatter.service"
ROOT_PIDFILE = "/tmp/ownenv-listener-root.pid"

_LISTENER_PY = (
    f"import socket; s = socket.socket(); "
    f"s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
    f"s.bind(('127.0.0.1', {TEST_PORT})); s.listen()\n"
    f"while True:\n"
    f"    c, _ = s.accept(); c.sendall(b'answered'); c.close()\n"
)

_CONNECT_PY = f"""\
import socket
c = socket.socket()
c.settimeout(2)
try:
    c.connect(("127.0.0.1", {TEST_PORT}))
    print(c.recv(16).decode() or "connected")
except ConnectionRefusedError:
    print("reset")
"""


@functools.lru_cache(maxsize=1)
def _load_cache_helper():
    cache_share = config.SHARE / "cache"
    prev = os.environ.get("OWNENV_CACHE_SHARE")
    os.environ["OWNENV_CACHE_SHARE"] = str(cache_share)
    try:
        helper_path = str(cache_share / "ownenv-cache-helper")
        loader = importlib.machinery.SourceFileLoader("ownenv_cache_helper_live", helper_path)
        spec = importlib.util.spec_from_loader("ownenv_cache_helper_live", loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod
    finally:
        if prev is None:
            os.environ.pop("OWNENV_CACHE_SHARE", None)
        else:
            os.environ["OWNENV_CACHE_SHARE"] = prev


def _render_table(mode: str) -> str:
    """Render `ownenv-cache.nft`'s input + cache_listener chains for MODE onto our scratch table/port/unit."""
    mod = _load_cache_helper()
    text = mod.render_nft([], getattr(mod, mode)).replace(
        mod.LISTENER_CGROUP, f"system.slice/{TEST_UNIT}",
    )
    chains = re.findall(r"\n\tchain (?:input|cache_listener) \{.*?\n\t\}", text, re.S)
    assert len(chains) == 2, "the template's listener chains are missing"
    body = "".join(chains).replace("dport 3129", f"dport {TEST_PORT}")
    return f"table inet {TEST_TABLE}\ndelete table inet {TEST_TABLE}\ntable inet {TEST_TABLE} {{{body}\n}}\n"


def _ensure_nft(vm, vm_name: str, tmpl: config.Template) -> None:
    """Install `nftables` inside the disposable Ubuntu VM if the base image lacks `nft`."""
    if sh(vm, vm_name, "command -v nft >/dev/null", check=False).returncode == 0:
        return

    resolved = modules.resolve(list(tmpl.requires))
    with guest_egress(vm, vm_name, tmpl, resolved):
        sh(
            vm, vm_name,
            "DEBIAN_FRONTEND=noninteractive apt-get update -q && "
            "apt-get install -y -q --no-install-recommends nftables",
        )


@dataclass
class _NftGuest:
    vm: object
    vm_name: str

    def load_table(self, mode: str) -> None:
        nft_path = "/tmp/ownenv-listener-test.nft"
        self.vm.push(self.vm_name, _render_table(mode), nft_path, mode="0644")
        sh(self.vm, self.vm_name, f"nft -f {nft_path}")

    def delete_table(self) -> None:
        sh(self.vm, self.vm_name, f"nft delete table inet {TEST_TABLE} 2>/dev/null || true", check=False)

    def wait_listening(self) -> None:
        # A reset and no listener look identical to a client: confirm one is bound.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if sh(self.vm, self.vm_name, f"ss -Hltn 'sport = :{TEST_PORT}'").stdout.strip():
                return
            time.sleep(0.1)
        raise AssertionError(f"no listener came up on 127.0.0.1:{TEST_PORT}")

    def wait_closed(self) -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not sh(self.vm, self.vm_name, f"ss -Hltn 'sport = :{TEST_PORT}'").stdout.strip():
                return
            time.sleep(0.1)
        raise AssertionError(f"listener on 127.0.0.1:{TEST_PORT} did not close")

    def connect(self) -> str:
        self.wait_listening()
        return sh(
            self.vm, self.vm_name,
            f"{setpriv_prefix()} python3 -c {shlex.quote(_CONNECT_PY)}",
        ).stdout.strip()

    def stop_all_listeners(self) -> None:
        sh(
            self.vm, self.vm_name,
            f"systemctl stop {TEST_UNIT} {SQUATTER_UNIT} 2>/dev/null || true\n"
            f"systemctl reset-failed {TEST_UNIT} {SQUATTER_UNIT} 2>/dev/null || true\n"
            f"if [ -f {ROOT_PIDFILE} ]; then kill $(cat {ROOT_PIDFILE}) 2>/dev/null || true; rm -f {ROOT_PIDFILE}; fi",
            check=False,
        )
        self.wait_closed()


@pytest.fixture(scope="module")
def nft_guest():
    # ownenv-cache only runs on the supported host OS (Ubuntu 26.04).
    try:
        base_qcow2, _ = find_built_image("ubuntu")
    except FileNotFoundError as exc:
        pytest.skip(str(exc))
    tmpl = config.Template.load("ubuntu")
    spec = VmSpec(
        name=VM_NAME,
        base_image=base_qcow2,
        vcpus=2,
        memory="2G",
        nested=False,
        cid=3,
    )
    with running_vm(spec) as vm:
        _ensure_nft(vm, VM_NAME, tmpl)
        for tool in ("nft", "ss", "python3", "systemd-run"):
            if sh(vm, VM_NAME, f"command -v {tool} >/dev/null", check=False).returncode != 0:
                pytest.skip(f"ubuntu base image is missing required tool {tool!r}")
        yield _NftGuest(vm=vm, vm_name=VM_NAME)


@pytest.fixture(autouse=True)
def _clean_guest_state(nft_guest: _NftGuest):
    yield
    nft_guest.stop_all_listeners()
    nft_guest.delete_table()


def _start_unit(nft_guest: _NftGuest, unit: str, *, slice_name: str | None = None) -> None:
    extra = f" -p Slice={slice_name}" if slice_name else ""
    sh(
        nft_guest.vm, nft_guest.vm_name,
        f"systemd-run -q --unit={unit}{extra} -p DynamicUser=yes python3 -c {shlex.quote(_LISTENER_PY)}",
    )
    nft_guest.wait_listening()


def test_listener_in_unit_cgroup_is_answered(nft_guest: _NftGuest) -> None:
    _start_unit(nft_guest, TEST_UNIT)
    nft_guest.load_table("ENFORCED")
    assert nft_guest.connect() == "answered"


def test_restarted_unit_with_stale_cgroup_is_reset_until_reloaded(nft_guest: _NftGuest) -> None:
    _start_unit(nft_guest, TEST_UNIT)
    nft_guest.load_table("ENFORCED")
    assert nft_guest.connect() == "answered"

    # A restart creates a new cgroup id: the previously loaded table names one
    # that no longer exists and must reset rather than let traffic through.
    sh(nft_guest.vm, nft_guest.vm_name, f"systemctl restart {TEST_UNIT}")
    assert nft_guest.connect() == "reset"

    nft_guest.load_table("ENFORCED")
    assert nft_guest.connect() == "answered"


def test_listener_in_root_cgroup_is_reset(nft_guest: _NftGuest) -> None:
    # Start the target unit once so ENFORCED has a valid cgroup id to load against, then stop it.
    _start_unit(nft_guest, TEST_UNIT)
    nft_guest.load_table("ENFORCED")
    sh(nft_guest.vm, nft_guest.vm_name, f"systemctl stop {TEST_UNIT}")
    nft_guest.wait_closed()

    # A listener with no level-2 cgroup: `socket cgroupv2 level 2` breaks rather
    # than failing, so a single `!=` rule would have let it through.
    inner = (
        f"echo $$ > /sys/fs/cgroup/cgroup.procs && echo $$ > {ROOT_PIDFILE} && "
        f"exec python3 -c {shlex.quote(_LISTENER_PY)}"
    )
    sh(nft_guest.vm, nft_guest.vm_name, f"nohup sh -c {shlex.quote(inner)} >/dev/null 2>&1 </dev/null &")
    assert nft_guest.connect() == "reset"


def test_listener_in_user_slice_is_reset(nft_guest: _NftGuest) -> None:
    _start_unit(nft_guest, TEST_UNIT)
    nft_guest.load_table("ENFORCED")
    sh(nft_guest.vm, nft_guest.vm_name, f"systemctl stop {TEST_UNIT}")
    nft_guest.wait_closed()

    # A squatter in another level-2 cgroup (user.slice) must be reset.
    _start_unit(nft_guest, SQUATTER_UNIT, slice_name="user.slice")
    assert nft_guest.connect() == "reset"


def test_closed_table_resets_listener(nft_guest: _NftGuest) -> None:
    _start_unit(nft_guest, SQUATTER_UNIT, slice_name="user.slice")
    nft_guest.load_table("CLOSED")
    assert nft_guest.connect() == "reset"
