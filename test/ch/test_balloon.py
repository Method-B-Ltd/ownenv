"""The balloon half of the CH backend -- no VM required.

A project's memory limit is a maximum, and the balloon is what keeps it one.
These pin the parts that do not need a running hypervisor: the size grammar
shared by the boot argument and the REST API, the boot argument itself (always
present, reporting on), that the target round-trips through spec.json so a
later process reads the current one, and that the guards fail loudly.

The live half -- that a guest actually hands memory back -- cannot be asserted
here; see test_balloon_live.py.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from ownenv.vmm import VmSpec, backend  # noqa: E402
from ownenv.vmm.ch import size_bytes  # noqa: E402


def _tiny_qcow2(path: Path) -> None:
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(path), "16M"], check=True)


def _isolate(tmp: Path):
    os.environ["XDG_RUNTIME_DIR"] = str(tmp / "run")
    os.environ["XDG_DATA_HOME"] = str(tmp / "data")
    # _ch_argv resolves the CH binary and the CLOUDHV firmware, and both are
    # vendored artefacts that a fresh checkout does not have (cloudhv/*.fd is
    # gitignored; the binary is installed or symlinked). Point the documented
    # overrides at stand-ins so these checks test the ARGUMENT, not the box they
    # run on -- otherwise they pass here and fail for anyone who just cloned.
    # Only existence is checked, so an empty file is enough.
    for var, name in (("OWNENV_CLOUD_HYPERVISOR", "ch-stub"),
                      ("OWNENV_CLOUDHV", "fw-stub")):
        stub = tmp / name
        stub.touch()
        os.environ[var] = str(stub)
    return backend()


def test_size_bytes_grammar():
    assert size_bytes("0") == 0
    assert size_bytes("4096") == 4096
    assert size_bytes("1024K") == 1 << 20
    assert size_bytes("512M") == 512 * (1 << 20)
    assert size_bytes("2G") == 2 * (1 << 30)
    # Binary units and GiB/MiB spellings are both accepted.
    assert size_bytes("8GiB") == size_bytes("8G")
    for bad in ("lots", "", "8GB of RAM", "-1"):
        try:
            size_bytes(bad)
        except Exception:
            continue
        raise AssertionError(f"{bad!r} should not parse as a size")


def test_boot_argument_always_present():
    """Ballooning is not a toggle: every VM boots with one, reporting on."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        base = tmp / "base.qcow2"; _tiny_qcow2(base)
        argv = ch._ch_argv(VmSpec(name="chtest", base_image=base, memory="4G"))
        assert "--balloon" in argv
        balloon = argv[argv.index("--balloon") + 1]
        assert "free_page_reporting=on" in balloon
        assert "deflate_on_oom=on" in balloon
        # Boots at zero: the guest sees its whole limit, and reclaim is passive.
        assert "size=0" in balloon
        # The limit itself is untouched -- the balloon holds part of it back, it
        # does not replace it.
        assert "size=4G" in argv[argv.index("--memory") + 1]


def test_target_round_trips_through_spec_file():
    """A later process must read the CURRENT target, not the boot one.

    set_balloon on a stopped VM persists without touching the VMM, and the next
    boot passes what was persisted -- which is how an active controller's
    decision survives a restart.
    """
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        base = tmp / "base.qcow2"; _tiny_qcow2(base)
        ch.create(VmSpec(name="chtest", base_image=base, memory="4G"))
        ch.set_balloon("chtest", "1G")

        spec_file = ch._statedir("chtest") / "spec.json"
        assert json.loads(spec_file.read_text())["balloon"] == "1G"
        # A fresh backend instance, standing in for the next process: no
        # in-memory spec, so this reads the file.
        assert "size=1G" in " ".join(_isolate(tmp)._ch_argv(ch._load_spec("chtest")))


def test_spec_written_before_the_balloon_still_loads():
    """An upgrade mid-session must not break teardown."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        base = tmp / "base.qcow2"; _tiny_qcow2(base)
        ch.create(VmSpec(name="chtest", base_image=base))
        spec_file = ch._statedir("chtest") / "spec.json"
        old = json.loads(spec_file.read_text())
        del old["balloon"]
        spec_file.write_text(json.dumps(old))
        assert ch._load_spec("chtest").balloon == "0"


def test_balloon_cannot_swallow_the_whole_limit():
    """CH refuses balloon >= RAM; fail with a message naming the ceiling."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        base = tmp / "base.qcow2"; _tiny_qcow2(base)
        ch.create(VmSpec(name="chtest", base_image=base, memory="4G"))
        for bad in ("4G", "8G"):
            try:
                ch.set_balloon("chtest", bad)
            except Exception as exc:
                assert "4G" in str(exc), exc
                continue
            raise AssertionError(f"balloon {bad} of a 4G VM should be refused")
        # Refused means unchanged, not half-applied.
        assert ch._load_spec("chtest").balloon == "0"


def test_live_only_operations_fail_loudly_when_down():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        base = tmp / "base.qcow2"; _tiny_qcow2(base)
        ch.create(VmSpec(name="chtest", base_image=base, memory="4G"))
        try:
            ch.balloon_stats("chtest")
        except Exception as exc:
            assert "running" in str(exc)
        else:
            raise AssertionError("balloon_stats on a stopped VM should raise")


def test_transient_units_get_a_short_stop_budget():
    """Transient VM and virtiofsd units get a bounded TimeoutStopSec below 90s."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ch = _isolate(tmp)
        argv_seen = []

        import subprocess as sp
        real = sp.run

        def fake_run(cmd, *a, **kw):
            argv_seen.append(cmd)
            return sp.CompletedProcess(cmd, 0, "", "")

        sp.run = fake_run
        try:
            ch._launch("probe-unit", ["/bin/true"], description="probe")
        finally:
            sp.run = real

        launch = next(c for c in argv_seen if c and c[0] == "systemd-run")
        assert f"TimeoutStopSec={ch.UNIT_STOP_TIMEOUT_S}" in launch, launch
        assert ch.UNIT_STOP_TIMEOUT_S < 90, "the point is to beat systemd's default"


def test_systemctl_calls_cannot_block_forever():
    """ownenv waiting on systemd with no ceiling is indistinguishable from a hang."""
    import subprocess as sp

    with tempfile.TemporaryDirectory() as d:
        ch = _isolate(Path(d))
        real = sp.run
        seen = {}

        def fake_run(cmd, *a, **kw):
            seen["timeout"] = kw.get("timeout")
            return sp.CompletedProcess(cmd, 0, "", "")

        sp.run = fake_run
        try:
            ch._systemctl("is-active", "whatever")
        finally:
            sp.run = real
        assert seen["timeout"], "every systemctl call must carry a timeout"

        # And a timed-out stop escalates rather than reporting success.
        def timing_out(cmd, *a, **kw):
            if "stop" in cmd:
                raise sp.TimeoutExpired(cmd, 1)
            return sp.CompletedProcess(cmd, 0, "", "")

        calls = []

        def record(cmd, *a, **kw):
            calls.append(cmd)
            return timing_out(cmd, *a, **kw)

        sp.run = record
        try:
            ch._stop_unit("wedged-unit")
        finally:
            sp.run = real
        assert any("kill" in c for c in calls), (
            "a stop that times out must escalate to SIGKILL, not return quietly"
        )
