"""Lifecycle/overlay/reset tests for the Cloud Hypervisor backend (no VM required)."""

import os
import subprocess
import tempfile
from pathlib import Path

from ownenv.vmm import ABSENT, STOPPED, VmSpec, WorkspaceMount, backend


def _tiny_qcow2(path: Path) -> None:
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(path), "16M"], check=True)


def _spec(tmp: Path) -> VmSpec:
    base = tmp / "base.qcow2"; _tiny_qcow2(base)
    return VmSpec(name="chtest", base_image=base)


def test_create_reset_destroy():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        os.environ["XDG_RUNTIME_DIR"] = str(tmp / "run")
        # Isolate the overlay too: it lives under XDG_DATA_HOME now (persistent
        # disk), not the runtime dir, so without this the test would write to the
        # user's real data dir and collide with a real VM of the same name.
        os.environ["XDG_DATA_HOME"] = str(tmp / "data")
        ch = backend()
        name = "chtest"

        assert ch.state(name) == ABSENT
        assert not ch.exists(name)

        ch.create(_spec(tmp))
        rundir = ch._rundir(name)
        overlay = ch._overlay(name)
        assert overlay.exists(), "create() must make the overlay"
        assert oct(rundir.stat().st_mode & 0o777) == oct(0o700), "run dir must be 0700 (DAC)"
        assert ch.exists(name) and ch.state(name) == STOPPED
        assert ch.vsock_cid(name) == 3  # the spec default, chosen not discovered

        # Overlay backs onto the base, not a full copy.
        info = subprocess.run(["qemu-img", "info", str(overlay)], capture_output=True, text=True)
        assert "backing file" in info.stdout

        # reset() still works after XDG_RUNTIME_DIR (tmpfs) is wiped by a host reboot.
        import shutil
        shutil.rmtree(rundir)
        overlay.write_bytes(b"corrupt")  # not a valid qcow2 any more
        backend().reset(name)
        info2 = subprocess.run(["qemu-img", "info", str(overlay)], capture_output=True, text=True)
        assert info2.returncode == 0 and "backing file" in info2.stdout, "reset() must restore a clean overlay"

        ch.destroy(name)
        assert not rundir.exists(), "destroy() must remove the run directory"
        assert not ch._statedir(name).exists(), "destroy() must remove the state directory"
        assert ch.state(name) == ABSENT


def test_boot_input_validation():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        os.environ["XDG_RUNTIME_DIR"] = str(tmp / "run")
        os.environ["XDG_DATA_HOME"] = str(tmp / "data")
        ch = backend()
        spec = _spec(tmp)
        spec.base_image = tmp / "missing-base.qcow2"
        try:
            ch.create(spec)
        except Exception as exc:
            assert "does not exist" in str(exc)
        else:
            raise AssertionError("create() must reject a missing boot input")

        # A seed disk that does not exist is rejected too (build path).
        spec = _spec(tmp)
        spec.seed_disk = tmp / "missing-seed.img"
        try:
            ch.create(spec)
        except Exception as exc:
            assert "does not exist" in str(exc)
        else:
            raise AssertionError("create() must reject a missing seed disk")


def test_spec_round_trips_every_mount():
    """Reloaded spec.json must preserve workspace, extra_disks, and references."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        os.environ["XDG_RUNTIME_DIR"] = str(tmp / "run")
        os.environ["XDG_DATA_HOME"] = str(tmp / "data")
        ch = backend()
        base = tmp / "base.qcow2"; _tiny_qcow2(base)

        spec = VmSpec(
            name="chtest", base_image=base,
            workspace=[WorkspaceMount(name="proj", host_path=tmp / "proj",
                                      guest_path="/workspace/proj", tag="proj",
                                      readonly=[".git/hooks"], hidden=["secret"],
                                      readonly_names=[".git"])],
            extra_disks=[("claude", tmp / "state-claude", "/home/user/.claude")],
            references=[("ref-api", tmp / "api", "/reference/api")],
        )
        ch.create(spec)

        # A fresh backend instance stands in for the teardown process: empty
        # in-memory dict, so this is the file talking.
        reloaded = backend()._load_spec("chtest")
        assert reloaded is not None

        saved_units = {f.unit for f in ch._fs_mounts(spec)}
        loaded_units = {f.unit for f in ch._fs_mounts(reloaded)}
        assert loaded_units == saved_units, (
            f"teardown would leak {saved_units - loaded_units}: units the boot "
            f"started that the reloaded spec does not mention"
        )
        assert len(saved_units) == 3, "workspace + extra disk + reference"

        # The reference's defining property is that it is served read-only
        # host-side; losing that on reload would be worse than leaking a unit.
        refs = [f for f in ch._fs_mounts(reloaded) if f.tag == "ref-api"]
        assert len(refs) == 1 and refs[0].readonly_all
        assert refs[0].host_dir == (tmp / "api").resolve()

        # And the workspace's rules survive the trip, for the same reason.
        ws = [f for f in ch._fs_mounts(reloaded) if f.tag == "proj"][0]
        assert ws.readonly == [".git/hooks"] and ws.hidden == ["secret"]
        assert ws.readonly_names == [".git"]


def _virtual_size(path: Path) -> int:
    import json
    out = subprocess.run(["qemu-img", "info", "--output=json", str(path)],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)["virtual-size"]


def test_disk_size_is_applied_and_only_grows():
    """`disk` enlarges the overlay (grow-only) and persists across reset."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        os.environ["XDG_RUNTIME_DIR"] = str(tmp / "run")
        os.environ["XDG_DATA_HOME"] = str(tmp / "data")
        ch = backend()
        spec = _spec(tmp)  # a 16M base

        ch.create(spec)
        assert _virtual_size(ch._overlay("chtest")) == 16 << 20, "no disk: the base's size"

        spec.disk = "64MiB"
        ch.create(spec)
        assert _virtual_size(ch._overlay("chtest")) == 64 << 20, "an existing overlay grows"

        ch.reset("chtest")
        assert _virtual_size(ch._overlay("chtest")) == 64 << 20, "reset keeps the size"

        spec.disk = "8M"
        ch.create(spec)
        assert _virtual_size(ch._overlay("chtest")) == 64 << 20, "never shrinks"
        assert ch._load_spec("chtest").disk == "8M", "the configured size round-trips"
        ch.destroy("chtest")


def test_nested_virtualisation_is_opt_in_and_round_trips(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp / "run"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp / "data"))
        ch = backend()
        monkeypatch.setattr(ch, "ch_binary", lambda: "/bin/ch")
        monkeypatch.setattr(ch, "firmware", lambda: "/bin/CLOUDHV.fd")

        spec = _spec(tmp)
        ch.create(spec)
        argv = ch._ch_argv(spec)
        assert argv[argv.index("--cpus") + 1] == "boot=2"
        assert ch._load_spec("chtest").nested is False

        spec.nested = True
        ch.create(spec)
        argv = ch._ch_argv(spec)
        assert argv[argv.index("--cpus") + 1] == "boot=2,nested=on"
        assert ch._load_spec("chtest").nested is True

        # boot() fails fast when host KVM does not allow nesting.
        from ownenv import access
        from ownenv.vmm import VmmError
        param = tmp / "kvm_intel" / "parameters" / "nested"
        param.parent.mkdir(parents=True)
        param.write_text("N\n")
        monkeypatch.setattr(access, "KVM_NESTED_PARAMS", (param,))
        monkeypatch.setattr(ch, "_unit_active", lambda unit: False)
        try:
            ch.boot("chtest")
        except VmmError as exc:
            assert "nested virtualisation is disabled" in str(exc)
        else:
            raise AssertionError("boot() must refuse nested=True when host KVM disables nesting")
        ch.destroy("chtest")


def test_boot_launches_ch_with_hardening_and_clean_env(monkeypatch):
    from ownenv.vmm import ch as ch_mod

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp / "run"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp / "data"))
        ws = tmp / "proj"
        ws.mkdir()
        base = tmp / "base.qcow2"
        _tiny_qcow2(base)

        ch = backend()
        spec = VmSpec(
            name="chtest",
            base_image=base,
            workspace=[WorkspaceMount(name="proj", host_path=ws, guest_path="/workspace/proj", tag="proj")],
        )
        ch.create(spec)

        monkeypatch.setattr(ch, "ch_binary", lambda: "/usr/lib/ownenv/cloud-hypervisor")
        monkeypatch.setattr(ch, "firmware", lambda: "/usr/lib/ownenv/CLOUDHV.fd")
        monkeypatch.setattr(ch_mod, "virtiofsd_binary", lambda: "/usr/lib/ownenv/virtiofsd")
        monkeypatch.setattr(ch, "_systemctl", lambda *a, **kw: subprocess.CompletedProcess(a, 0, "", ""))
        monkeypatch.setattr(ch, "_unit_active", lambda unit: False)
        monkeypatch.setattr(ch, "_wait_api", lambda name: None)

        launched: list[list[str]] = []

        def fake_run(cmd, **kw):
            launched.append(list(cmd))
            # Create the virtiofsd socket so _start_virtiofsd's wait loop completes.
            if "--socket-path" in cmd:
                Path(cmd[cmd.index("--socket-path") + 1]).touch()
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(ch_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(ch_mod, "_virtiofsd_sandbox_mode", lambda vfsd: "namespace")
        ch.boot("chtest")

        assert len(launched) == 2
        vfsd_cmd, ch_cmd = launched

        assert "--expand-environment=no" in vfsd_cmd
        vfsd_props = [vfsd_cmd[i + 1] for i, tok in enumerate(vfsd_cmd) if tok == "-p"]
        for expected in ch_mod._VIRTIOFSD_HARDENING:
            assert expected in vfsd_props
        assert "RestrictNamespaces=user mnt pid net" in vfsd_props
        assert "UMask=0077" not in vfsd_props
        vfsd_tail = vfsd_cmd[vfsd_cmd.index("--") + 1:]
        assert Path(vfsd_tail[0]).name == "env" and vfsd_tail[1:3] == ["-i", "--"]
        assert vfsd_tail[3] == "/usr/lib/ownenv/virtiofsd"
        assert vfsd_tail[vfsd_tail.index("--sandbox") + 1] == "namespace"

        assert "--expand-environment=no" in ch_cmd
        props = [ch_cmd[i + 1] for i, tok in enumerate(ch_cmd) if tok == "-p"]
        for expected in ch_mod._CH_HARDENING:
            assert expected in props
        assert "StandardOutput=journal" in props and "StandardError=journal" in props
        sep = ch_cmd.index("--")
        tail = ch_cmd[sep + 1:]
        assert Path(tail[0]).name == "env" and tail[1:3] == ["-i", "--"]
        assert tail[3] == "/usr/lib/ownenv/cloud-hypervisor"

        # Fallback `--sandbox none` switches RestrictNamespaces to `yes`.
        launched.clear()
        monkeypatch.setattr(ch_mod, "_virtiofsd_sandbox_mode", lambda vfsd: "none")
        ch.boot("chtest")
        vfsd_cmd = launched[0]
        vfsd_props = [vfsd_cmd[i + 1] for i, tok in enumerate(vfsd_cmd) if tok == "-p"]
        assert "RestrictNamespaces=yes" in vfsd_props
        vfsd_tail = vfsd_cmd[vfsd_cmd.index("--") + 1:]
        assert vfsd_tail[vfsd_tail.index("--sandbox") + 1] == "none"

        # Early virtiofsd exit fails fast (no 30s wait) and stops started units.
        stopped: list[str] = []
        monkeypatch.setattr(ch, "_stop_unit", lambda unit: stopped.append(unit))
        monkeypatch.setattr(
            ch, "_systemctl",
            lambda *a, **kw: subprocess.CompletedProcess(a, 0, "failed\n" if a[:1] == ("is-active",) else "", ""),
        )
        monkeypatch.setattr(
            ch_mod.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
        )
        from ownenv.vmm import VmmError
        try:
            ch.boot("chtest")
        except VmmError as exc:
            assert "exited during startup" in str(exc)
        else:
            raise AssertionError("boot() must fail fast when virtiofsd exits early")
        assert len(stopped) == 1


def test_virtiofsd_sandbox_mode_selection(monkeypatch, tmp_path):
    from ownenv.vmm import ch as ch_mod

    sysctl = tmp_path / "apparmor_restrict_unprivileged_userns"
    clone_sysctl = tmp_path / "unprivileged_userns_clone"
    max_sysctl = tmp_path / "max_user_namespaces"
    container_flag = tmp_path / "container"
    aa_link = tmp_path / "ownenv-virtiofsd"
    aa_disable = tmp_path / "disable-ownenv-virtiofsd"
    libdir = tmp_path / "libdir"
    libdir.mkdir()
    packaged = libdir / "virtiofsd"
    packaged.write_bytes(b"")
    symlink_to_pkg = tmp_path / "vfsd-link"
    symlink_to_pkg.symlink_to(packaged)
    checkout = tmp_path / "checkout" / "virtiofsd"
    checkout.parent.mkdir()
    checkout.write_bytes(b"")

    monkeypatch.setattr(ch_mod, "_USERNS_RESTRICT_SYSCTL", sysctl)
    monkeypatch.setattr(ch_mod, "_USERNS_CLONE_SYSCTL", clone_sysctl)
    monkeypatch.setattr(ch_mod, "_MAX_USERNS_SYSCTL", max_sysctl)
    monkeypatch.setattr(ch_mod, "_SYSTEMD_CONTAINER", container_flag)
    monkeypatch.setattr(ch_mod, "_VIRTIOFSD_APPARMOR_LINK", aa_link)
    monkeypatch.setattr(ch_mod, "_VIRTIOFSD_APPARMOR_DISABLE", aa_disable)
    monkeypatch.setattr(ch_mod, "LIBDIR", libdir)
    monkeypatch.setattr(ch_mod.shutil, "which", lambda name, **kw: "/usr/sbin/apparmor_parser")

    # Kernel userns disabled -> always none.
    clone_sysctl.write_text("0\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "none"
    clone_sysctl.unlink()
    max_sysctl.write_text("0\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "none"
    max_sysctl.unlink()

    # Sysctl absent or 0 -> namespace always allowed.
    assert ch_mod._virtiofsd_sandbox_mode(str(checkout)) == "namespace"
    sysctl.write_text("0\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(checkout)) == "namespace"

    # Sysctl == 1 -> namespace only when packaged binary has an enabled AppArmor link.
    sysctl.write_text("1\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "none"
    aa_link.write_text("profile\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "namespace"
    assert ch_mod._virtiofsd_sandbox_mode(str(symlink_to_pkg)) == "namespace"
    assert ch_mod._virtiofsd_sandbox_mode(str(checkout)) == "none"

    # Container marker or dangling disable symlink -> none.
    container_flag.write_text("lxc\n")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "none"
    container_flag.unlink()
    aa_disable.symlink_to(tmp_path / "nonexistent-target")
    assert ch_mod._virtiofsd_sandbox_mode(str(packaged)) == "none"


def test_cloudhv_firmware_pairs_with_packaged_ch(monkeypatch, tmp_path):
    from ownenv import config
    from ownenv.vmm import ch as ch_mod

    libdir = tmp_path / "libdir"
    libdir.mkdir()
    pkg_ch = libdir / "cloud-hypervisor"
    pkg_fw = libdir / "CLOUDHV.fd"
    pkg_ch.write_bytes(b"")
    pkg_fw.write_bytes(b"")

    src = tmp_path / "checkout"
    (src / "cloudhv").mkdir(parents=True)
    checkout_fw = src / "cloudhv" / "CLOUDHV.fd"
    checkout_fw.write_bytes(b"")

    monkeypatch.delenv("OWNENV_CLOUD_HYPERVISOR", raising=False)
    monkeypatch.delenv("OWNENV_CLOUDHV", raising=False)
    monkeypatch.setattr(config, "FROM_CHECKOUT", True)
    monkeypatch.setattr(config, "_SOURCE", src)
    monkeypatch.setattr(config, "LIBDIR", libdir)
    monkeypatch.setattr(ch_mod, "LIBDIR", libdir)

    # Fallback to packaged cloud-hypervisor pairs with packaged CLOUDHV.fd.
    assert ch_mod.cloudhv_firmware() == str(pkg_fw)

    # Explicit OWNENV_CLOUDHV override still wins.
    monkeypatch.setenv("OWNENV_CLOUDHV", str(checkout_fw))
    assert ch_mod.cloudhv_firmware() == str(checkout_fw)
    monkeypatch.delenv("OWNENV_CLOUDHV")

    # An in-tree cloud-hypervisor binary uses the in-tree CLOUDHV.fd.
    local_ch = src / "cloud-hypervisor/vendor/cloud-hypervisor/target/release/cloud-hypervisor"
    local_ch.parent.mkdir(parents=True)
    local_ch.write_bytes(b"")
    assert ch_mod.cloudhv_firmware() == str(checkout_fw)


def test_ch_argv_enables_landlock_with_resolved_backing_file_rule(monkeypatch, tmp_path):
    from ownenv import landlock
    from ownenv.vmm import ch as ch_mod

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    real_base = tmp_path / "real-base.qcow2"
    _tiny_qcow2(real_base)
    link_base = tmp_path / "link-base.qcow2"
    link_base.symlink_to(real_base)

    ch = ch_mod.CloudHypervisor()
    monkeypatch.setattr(ch, "ch_binary", lambda: "/usr/lib/ownenv/cloud-hypervisor")
    monkeypatch.setattr(ch, "firmware", lambda: "/usr/lib/ownenv/CLOUDHV.fd")

    spec = VmSpec(name="chtest", base_image=link_base)
    ch.create(spec)

    monkeypatch.setattr(landlock, "abi_version", lambda: 6)
    argv = ch._ch_argv(spec)
    assert "--landlock" in argv
    assert argv[argv.index("--landlock-rules") + 1] == f"path={real_base.resolve()},access=r"

    # Kernels without Landlock omit both flags cleanly.
    monkeypatch.setattr(landlock, "abi_version", lambda: None)
    argv_no_ll = ch._ch_argv(spec)
    assert "--landlock" not in argv_no_ll
    assert "--landlock-rules" not in argv_no_ll

    # Serial output goes to stdout/journald (`--serial tty`), never a tmpfs file.
    assert argv[argv.index("--serial") + 1] == "tty"


def test_serial_tail_reads_sanitises_and_scopes_vm_unit_journal(monkeypatch):
    from ownenv.vmm import ch as ch_mod

    ch = ch_mod.CloudHypervisor()
    seen: list[tuple[list[str], dict]] = []
    sc_calls: list[tuple[tuple, dict]] = []

    def fake_sc(*a, **kw):
        sc_calls.append((a, kw))
        return subprocess.CompletedProcess(a, 0, stdout="deadbeef" * 4 + "\n", stderr="")

    monkeypatch.setattr(ch, "_systemctl", fake_sc)

    def fake_run(cmd, **kw):
        seen.append((list(cmd), dict(kw)))
        return subprocess.CompletedProcess(
            cmd, 0,
            stdout="old\nok\n\x1b]52;c;evil\x07\n" + "\x1b" * 200 + "\n",
            stderr="",
        )

    monkeypatch.setattr(ch_mod.subprocess, "run", fake_run)
    tail = ch._serial_tail("demo", lines=3)
    assert sc_calls[0][1].get("timeout") == 5
    inv = "deadbeef" * 4
    assert seen[0][0] == [
        "journalctl", "--user", "-u", "ownenv-chvm-demo",
        "--no-pager", "-n", "3", "-o", "cat",
        f"_SYSTEMD_INVOCATION_ID={inv}", "+", f"USER_INVOCATION_ID={inv}",
    ]
    assert seen[0][1].get("errors") == "replace"
    tail_lines = tail.splitlines()
    # Slicing keeps only the last `lines` lines (`old` dropped).
    assert len(tail_lines) == 3
    assert tail_lines[0] == "  vm log: ok"
    assert "\\x1b]52;c;evil\\x07" in tail_lines[1] and "\x1b" not in tail_lines[1]
    assert tail_lines[2].endswith("...") and len(tail_lines[2]) == len("  vm log: ") + 512
    assert ch._serial_tail("demo", lines=0) == "(no VM journal output)"

    # Missing, all-zero, malformed, failed, or OSError _systemctl omits InvocationID cleanly.
    for bad_sc in (
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout="\n", stderr=""),
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout="0" * 32 + "\n", stderr=""),
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout="not-hex\n", stderr=""),
        lambda *a, **kw: subprocess.CompletedProcess(a, 124, stdout=inv + "\n", stderr=""),
        lambda *a, **kw: (_ for _ in ()).throw(OSError("no systemctl")),
    ):
        seen.clear()
        monkeypatch.setattr(ch, "_systemctl", bad_sc)
        ch._serial_tail("demo", lines=5)
        assert "_SYSTEMD_INVOCATION_ID=" not in " ".join(seen[0][0])

    # Non-zero exit, empty output, TimeoutExpired, and OSError all degrade cleanly.
    for fake in (
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="err\n", stderr=""),
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
        lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 5)),
        lambda cmd, **kw: (_ for _ in ()).throw(OSError("no journalctl")),
    ):
        monkeypatch.setattr(ch_mod.subprocess, "run", fake)
        assert ch._serial_tail("demo") == "(no VM journal output)"
