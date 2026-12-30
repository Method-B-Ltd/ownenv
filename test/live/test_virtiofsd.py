"""Live Ubuntu 26.04 verification of `/usr/lib/ownenv/virtiofsd` confinement.

Installs `apparmor-ownenv-virtiofsd` alongside `/usr/lib/ownenv/virtiofsd`
inside a disposable Ubuntu 26.04 VM (with Ubuntu's default
`kernel.apparmor_restrict_unprivileged_userns=1`) and verifies:
  - `virtiofsd --sandbox namespace` launched via `systemd-run --user` with
    `_VIRTIOFSD_HARDENING`, `RestrictNamespaces=user mnt pid net`,
    `--expand-environment=no`, and `env -i --` starts cleanly under
    `ownenv-virtiofsd (enforce)` with an empty environment and zero denials.
  - The serving child process runs inside private `user`, `mnt`, `pid`, and
    `net` namespaces with only the single shared directory mounted as `/`
    (host root detached).
  - Negative confinement checks confirm that binding Cloud Hypervisor's
    `api.sock` or sharing explicitly denied host paths (`~/.ssh`,
    `~/.local/share/ownenv/ca`) is blocked by AppArmor.
"""

from __future__ import annotations

import shlex
import time
from pathlib import Path

import pytest

from ownenv import config, modules
from ownenv.vmm import VmmError, VmSpec
from ownenv.vmm.ch import _VIRTIOFSD_HARDENING, virtiofsd_binary
from vm_helpers import find_built_image, guest_egress, running_vm, setpriv_prefix, sh

VM_NAME = "live-vfsd-confinement"
INNER_NAME = "inner"


def _vfsd_apparmor_denials(vm, vm_name: str) -> str:
    return sh(
        vm, vm_name,
        "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-virtiofsd' || true",
        check=False,
    ).stdout.strip()


def _ensure_apparmor(vm, vm_name: str, tmpl: config.Template) -> None:
    if sh(vm, vm_name, "command -v apparmor_parser >/dev/null", check=False).returncode == 0:
        return
    resolved = modules.resolve(list(tmpl.requires))
    with guest_egress(vm, vm_name, tmpl, resolved):
        sh(
            vm, vm_name,
            "DEBIAN_FRONTEND=noninteractive apt-get update -q && "
            "apt-get install -y -q --no-install-recommends apparmor",
        )


def test_virtiofsd_runs_confined_with_namespace_sandbox() -> None:
    try:
        base_qcow2, _ = find_built_image("ubuntu")
        vfsd_bin = Path(virtiofsd_binary())
    except (FileNotFoundError, VmmError) as exc:
        pytest.skip(str(exc))

    profile_src = (
        config.SHARE.parent / "virtiofsd" / "apparmor-ownenv-virtiofsd"
        if config.FROM_CHECKOUT
        else config.SHARE / "virtiofsd" / "apparmor-ownenv-virtiofsd"
    )
    if not profile_src.is_file():
        pytest.skip(f"profile not found at {profile_src}")

    tmpl = config.Template.load("ubuntu")
    spec = VmSpec(
        name=VM_NAME,
        base_image=base_qcow2,
        vcpus=2,
        memory="2G",
        nested=False,
        cid=3,
    )
    home = config.GUEST_HOME
    uid = config.GUEST_UID
    guest_rundir = f"/run/user/{uid}/ownenv-ch/{INNER_NAME}"
    shared_dir = f"{home}/demo-ws"
    fs_sock = f"{guest_rundir}/fs-ws.sock"

    with running_vm(spec) as vm:
        if sh(vm, VM_NAME, "cat /sys/module/apparmor/parameters/enabled 2>/dev/null", check=False).stdout.strip() != "Y":
            pytest.skip("AppArmor is not enabled in the guest kernel")
        _ensure_apparmor(vm, VM_NAME, tmpl)

        # Confirm Ubuntu's unprivileged userns restriction is active so this test
        # genuinely proves the AppArmor profile's `userns,` rule unlocks `--sandbox namespace`.
        sh(vm, VM_NAME, "sysctl -w kernel.apparmor_restrict_unprivileged_userns=1 >/dev/null")

        vm.push(VM_NAME, vfsd_bin.read_bytes(), "/usr/lib/ownenv/virtiofsd", mode="0755")
        vm.push(VM_NAME, profile_src.read_bytes(), "/etc/apparmor.d/ownenv-virtiofsd", mode="0644")
        sh(vm, VM_NAME, "apparmor_parser -r -W /etc/apparmor.d/ownenv-virtiofsd")

        sh(
            vm, VM_NAME,
            f"loginctl enable-linger {config.GUEST_USER}\n"
            f"systemctl start user@{uid}.service\n"
            f"install -d -o {uid} -g {uid} -m 0700 "
            f"{guest_rundir} {shared_dir} {shared_dir}/locked "
            f"{home}/.ssh {home}/.local/share/ownenv/ca {home}/.local/share/ownenv/ch/base\n"
            f"printf 'hello\\n' > {shared_dir}/hello.txt\n"
            f"printf 'secret\\n' > {shared_dir}/secrets.env\n"
            f"printf 'private-key\\n' > {home}/.ssh/id_test\n"
            f"printf 'ca-key\\n' > {home}/.local/share/ownenv/ca/key.pem\n"
            f"chown -R {uid}:{uid} {shared_dir} {home}/.ssh {home}/.local/share/ownenv",
        )

        user_env = f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
        props = (*_VIRTIOFSD_HARDENING, "RestrictNamespaces=user mnt pid net")
        prop_flags = " ".join(f"-p {shlex.quote(p)}" for p in props)

        sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=inner-vfsd "
            f"--service-type=simple --expand-environment=no {prop_flags} -- "
            f"/usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
            f"--socket-path {fs_sock} --shared-dir {shared_dir} "
            f"--cache auto --sandbox namespace "
            f"--readonly-path locked --hidden-path secrets.env --readonly-name .git",
        )

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if sh(vm, VM_NAME, f"[ -S {fs_sock} ]", check=False).returncode == 0:
                break
            if sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user is-active inner-vfsd", check=False).returncode != 0:
                jlog = sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vfsd --no-pager -n 40", check=False).stdout
                denials = _vfsd_apparmor_denials(vm, VM_NAME)
                raise AssertionError(
                    f"virtiofsd exited early\n--- denials ---\n{denials}\n--- journal ---\n{jlog}"
                )
            time.sleep(0.1)
        else:
            denials = _vfsd_apparmor_denials(vm, VM_NAME)
            raise AssertionError(f"virtiofsd socket {fs_sock} did not appear\n--- denials ---\n{denials}")

        # Wait for the sandboxed child to appear and finish pivot_root + old-root detach.
        parent_pid = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemctl --user show -p MainPID --value inner-vfsd",
        ).stdout.strip()
        assert parent_pid and parent_pid != "0"

        child_pid = ""
        mountinfo: list[str] = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            child_pid = sh(vm, VM_NAME, f"pgrep -P {parent_pid} | head -n 1 || true", check=False).stdout.strip()
            if child_pid:
                mountinfo = sh(vm, VM_NAME, f"cat /proc/{child_pid}/mountinfo 2>/dev/null || true", check=False).stdout.strip().splitlines()
                if len(mountinfo) == 1:
                    break
            time.sleep(0.1)
        assert child_pid, f"expected sandboxed child process under parent {parent_pid}"

        # Verify AppArmor confinement and empty environment on both parent and sandboxed child.
        for pid in (parent_pid, child_pid):
            label = sh(vm, VM_NAME, f"cat /proc/{pid}/attr/current").stdout.strip()
            assert label in (
                "ownenv-virtiofsd (enforce)",
                "ownenv-virtiofsd//&unconfined (enforce)",
            ), f"pid {pid} not confined: {label!r}"
            env_bytes = sh(vm, VM_NAME, f"wc -c < /proc/{pid}/environ").stdout.strip()
            assert env_bytes == "0", f"pid {pid} inherited host environment ({env_bytes} bytes)"

        # Verify private user, mnt, pid, and net namespaces on the serving child.
        for ns in ("user", "mnt", "pid", "net"):
            host_ns = sh(vm, VM_NAME, f"readlink /proc/1/ns/{ns}").stdout.strip()
            child_ns = sh(vm, VM_NAME, f"readlink /proc/{child_pid}/ns/{ns}").stdout.strip()
            assert host_ns != child_ns, f"child pid {child_pid} shares host {ns} namespace ({host_ns})"

        # Verify the old host root has been detached: only `/` (the shared dir) remains.
        assert len(mountinfo) == 1, "expected single pivot_root mount, got:\n" + "\n".join(mountinfo)

        # Positive startup must produce zero AppArmor denials.
        denials = _vfsd_apparmor_denials(vm, VM_NAME)
        assert not denials, f"unexpected AppArmor denials during normal operation:\n{denials}"

        # Clean shutdown via systemd --user.
        sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user stop inner-vfsd")
        assert sh(vm, VM_NAME, f"kill -0 {child_pid} 2>/dev/null", check=False).returncode != 0

        # Negative confinement checks (each wrapped in `timeout 3` so an
        # unexpected allow fails fast instead of waiting for a vhost client).
        # AppArmor `deny` rules are quiet by design (no dmesg line), so assert
        # both immediate non-timeout failure and `Permission denied` (`EACCES`).
        # 1. Binding Cloud Hypervisor's api.sock must be denied.
        forbidden_sock = f"{guest_rundir}/api.sock"
        r = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
            f"--socket-path {forbidden_sock} --shared-dir {shared_dir} --sandbox namespace",
            check=False,
        )
        out = r.stdout + r.stderr
        assert r.returncode not in (0, 124) and "Permission denied" in out, (
            f"expected EACCES on api.sock bind, got rc={r.returncode}: {out}"
        )

        # 2. Sharing an explicitly denied sensitive host path (~/.ssh) must be denied.
        ssh_sock = f"{guest_rundir}/fs-ssh.sock"
        r = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
            f"--socket-path {ssh_sock} --shared-dir {home}/.ssh --sandbox namespace",
            check=False,
        )
        out = r.stdout + r.stderr
        assert r.returncode not in (0, 124) and "Permission denied" in out, (
            f"expected EACCES on ~/.ssh share, got rc={r.returncode}: {out}"
        )

        # 3. Sharing ownenv's egress CA directory must be denied.
        ca_sock = f"{guest_rundir}/fs-ca.sock"
        r = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
            f"--socket-path {ca_sock} --shared-dir {home}/.local/share/ownenv/ca --sandbox namespace",
            check=False,
        )
        out = r.stdout + r.stderr
        assert r.returncode not in (0, 124) and "Permission denied" in out, (
            f"expected EACCES on CA dir share, got rc={r.returncode}: {out}"
        )

        # 4. Sharing ownenv's CH disk-image directory must be denied.
        ch_sock = f"{guest_rundir}/fs-ch.sock"
        r = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
            f"--socket-path {ch_sock} --shared-dir {home}/.local/share/ownenv/ch --sandbox namespace",
            check=False,
        )
        out = r.stdout + r.stderr
        assert r.returncode not in (0, 124) and "Permission denied" in out, (
            f"expected EACCES on CH dir share, got rc={r.returncode}: {out}"
        )

        # 5. Ancestor pivot_root bypasses ($HOME and ownenv-ch runtime dir) must be denied.
        for tag, bad_dir in (("home", home), ("rundir", guest_rundir)):
            sock = f"{guest_rundir}/fs-bad-{tag}.sock"
            r = sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- /usr/lib/ownenv/virtiofsd "
                f"--socket-path {sock} --shared-dir {bad_dir} --sandbox namespace",
                check=False,
            )
            out = r.stdout + r.stderr
            assert r.returncode not in (0, 124) and "Permission denied" in out, (
                f"expected EACCES sharing ancestor dir {bad_dir}, got rc={r.returncode}: {out}"
            )
