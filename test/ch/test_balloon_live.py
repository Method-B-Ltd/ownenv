"""Live virtio-balloon check against a running VM (`ownenv up chtest --keep`).

Verifies that touching and freeing guest memory returns host RAM via
`free_page_reporting` (FALLOC_FL_PUNCH_HOLE on the shared memfd) and exercises
active `set_balloon` / `balloon_stats`.

Run manually:
    PYTHONPATH=src python3 test/ch/test_balloon_live.py [project]
"""

import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from ownenv.vmm import RUNNING, VmmError, backend  # noqa: E402

# Always skipped under pytest, and not for tidiness: test/conftest.py points
# every XDG directory at a throwaway tree before ownenv is imported, so a
# collected run looks for the session's run directory in a temp dir and cannot
# find it. There is no env var that would fix that -- run this file directly
# (the __main__ block below), which is what its docstring says.
try:
    import pytest
except ImportError:  # running standalone, which is the supported way
    pass
else:
    pytestmark = pytest.mark.skip(
        reason="needs a real running session, which conftest's XDG redirection "
               "hides; run: PYTHONPATH=src python3 test/ch/test_balloon_live.py"
    )

TOUCH_MIB = 1100
SETTLE_S = 30


def _ch_rss_kb(project: str) -> int:
    pid = subprocess.run(["pgrep", "-f", f"cloud-hypervisor.*{project}"],
                         capture_output=True, text=True).stdout.split()
    if not pid:
        raise SystemExit(f"no cloud-hypervisor process for {project}")
    for line in open(f"/proc/{pid[0]}/status"):
        if line.startswith("VmRSS"):
            return int(line.split()[1])
    raise SystemExit("no VmRSS")


def test_host_reclaims_freed_guest_memory(project: str = "chtest") -> None:
    ch = backend()
    if ch.state(project) != RUNNING:
        raise SystemExit(f"start the session first: ownenv up {project} --keep")

    before = _ch_rss_kb(project)
    # Anonymous, not a file: freed anonymous pages return to the buddy
    # allocator and become reportable, where a written file would linger as
    # guest page cache and never be offered back.
    ch.exec(project, "python3", "-c",
            f"b = bytearray({TOUCH_MIB}*1024*1024)\n"
            f"for i in range(0, len(b), 4096): b[i] = 1\n",
            timeout=300)
    peak = _ch_rss_kb(project)
    assert peak - before > TOUCH_MIB * 1024 * 0.7, (
        f"host RSS only moved {peak - before} kB for a {TOUCH_MIB} MiB "
        f"allocation; the guest did not really touch it"
    )

    deadline = time.monotonic() + SETTLE_S
    while time.monotonic() < deadline:
        now = _ch_rss_kb(project)
        if now - before < TOUCH_MIB * 1024 * 0.25:
            print(f"PASS reclaimed: {before} -> {peak} -> {now} kB")
            return
        time.sleep(2)
    raise AssertionError(
        f"host still holds {_ch_rss_kb(project) - before} kB of the "
        f"{TOUCH_MIB} MiB the guest freed, {SETTLE_S}s on -- free page "
        f"reporting is not reaching the host (check --balloon in the CH argv, "
        f"and that guest memory is shared=on file-backed so CH punches holes)"
    )


def test_active_balloon_round_trip(project: str = "chtest") -> None:
    """Inflate, confirm the guest really gave it up, deflate, leave it as found."""
    ch = backend()
    if ch.state(project) != RUNNING:
        raise SystemExit(f"start the session first: ownenv up {project} --keep")
    original = ch._spec(project).balloon
    try:
        ch.set_balloon(project, "800M")
        want = 800 * 2**20
        deadline = time.monotonic() + 30
        actual = 0
        while time.monotonic() < deadline:
            actual = ch.balloon_stats(project).get("balloon_actual", 0)
            if actual >= want * 0.95:
                break
            time.sleep(2)
        # balloon_actual, not the target: inflation is a request the guest may
        # only partly honour, so this is the only honest check.
        assert actual >= want * 0.95, f"balloon only reached {actual/2**20:.0f} MiB of 800"
        print(f"PASS inflated to {actual/2**20:.0f} MiB")
    finally:
        ch.set_balloon(project, original)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if ch.balloon_stats(project).get("balloon_actual", 0) <= 16 * 2**20:
            print("PASS deflated back")
            return
        time.sleep(2)
    raise AssertionError("balloon did not deflate back to the full limit")


if __name__ == "__main__":
    proj = sys.argv[1] if len(sys.argv) > 1 else "chtest"
    try:
        test_host_reclaims_freed_guest_memory(proj)
        test_active_balloon_round_trip(proj)
    except (AssertionError, VmmError) as exc:
        print(f"FAIL {exc}")
        raise SystemExit(1)
    print("\nboth live balloon checks passed")
