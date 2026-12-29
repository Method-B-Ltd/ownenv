"""Live virtio-balloon checks against a disposable Cloud Hypervisor VM.

Verifies that touching and freeing guest memory returns host RAM via
`free_page_reporting` (FALLOC_FL_PUNCH_HOLE on the shared memfd) and exercises
active `set_balloon` / `balloon_stats`.
"""

from __future__ import annotations

import time

import pytest

from ownenv import systemd
from ownenv.vmm import VmSpec, WorkspaceMount
from vm_helpers import MIB, pick_built_image, running_vm, sh

TOUCH_MIB = 1100
SETTLE_S = 30
BALLOON_VM = "live-balloon"


def _ch_rss_kb(ch, vm_name: str) -> int:
    pid = systemd.systemctl(
        "show", f"{ch._vm_unit(vm_name)}.service", "-p", "MainPID", "--value", check=False,
    ).stdout.strip()
    if not pid or pid == "0":
        raise AssertionError(f"no running cloud-hypervisor unit for {vm_name}")
    with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise AssertionError(f"no VmRSS in /proc/{pid}/status")


@pytest.fixture(scope="module")
def balloon_vm(tmp_path_factory: pytest.TempPathFactory):
    try:
        _, base_qcow2 = pick_built_image(prefer_modules=("python",))
    except FileNotFoundError as exc:
        pytest.skip(str(exc))
    ws = tmp_path_factory.mktemp("balloon-ws")
    # Attach a workspace mount so CH configures shared=on file-backed memory, matching sessions.
    spec = VmSpec(
        name=BALLOON_VM,
        base_image=base_qcow2,
        vcpus=2,
        memory="4G",
        balloon="0",
        cid=3,
        workspace=[
            WorkspaceMount(
                name=ws.name,
                host_path=ws,
                guest_path=f"/workspace/{ws.name}",
                tag=f"ws-{ws.name}",
            )
        ],
    )
    with running_vm(spec) as ch:
        if sh(ch, BALLOON_VM, "command -v python3 >/dev/null", check=False).returncode != 0:
            pytest.skip(f"base image {base_qcow2.parent.name} does not have python3")
        yield ch, BALLOON_VM


def test_host_reclaims_freed_guest_memory(balloon_vm) -> None:
    ch, vm_name = balloon_vm
    before = _ch_rss_kb(ch, vm_name)
    # Anonymous, not a file: freed anonymous pages return to the buddy
    # allocator and become reportable, where a written file would linger as
    # guest page cache and never be offered back.
    sh(
        ch, vm_name,
        f"python3 -c 'b = bytearray({TOUCH_MIB} * 1024 * 1024)\n"
        f"for i in range(0, len(b), 4096): b[i] = 1\n'",
    )
    peak = _ch_rss_kb(ch, vm_name)
    assert peak - before > TOUCH_MIB * 1024 * 0.7, (
        f"host RSS only moved {peak - before} kB for a {TOUCH_MIB} MiB "
        f"allocation; the guest did not really touch it"
    )

    deadline = time.monotonic() + SETTLE_S
    while time.monotonic() < deadline:
        now = _ch_rss_kb(ch, vm_name)
        if now - before < TOUCH_MIB * 1024 * 0.25:
            return
        time.sleep(2)
    raise AssertionError(
        f"host still holds {_ch_rss_kb(ch, vm_name) - before} kB of the "
        f"{TOUCH_MIB} MiB the guest freed, {SETTLE_S}s on -- free page "
        f"reporting is not reaching the host (check --balloon in the CH argv, "
        f"and that guest memory is shared=on file-backed so CH punches holes)"
    )


def test_active_balloon_round_trip(balloon_vm) -> None:
    """Inflate, confirm the guest really gave it up, deflate, leave it as found."""
    ch, vm_name = balloon_vm
    original = ch._spec(vm_name).balloon
    try:
        ch.set_balloon(vm_name, "800M")
        want = 800 * MIB
        deadline = time.monotonic() + 30
        actual = 0
        while time.monotonic() < deadline:
            actual = ch.balloon_stats(vm_name).get("balloon_actual", 0)
            if actual >= want * 0.95:
                break
            time.sleep(2)
        # balloon_actual, not the target: inflation is a request the guest may
        # only partly honour, so this is the only honest check.
        assert actual >= want * 0.95, f"balloon only reached {actual / MIB:.0f} MiB of 800"
    finally:
        ch.set_balloon(vm_name, original)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if ch.balloon_stats(vm_name).get("balloon_actual", 0) <= 16 * MIB:
            return
        time.sleep(2)
    raise AssertionError("balloon did not deflate back to the full limit")
