"""Live Ubuntu 26.04 verification of `/usr/lib/ownenv/cloud-hypervisor` confinement.

Installs `apparmor-ownenv-cloud-hypervisor` alongside the real
`cloud-hypervisor`, `CLOUDHV.fd`, and `virtiofsd` binaries inside a disposable
nested-KVM Ubuntu 26.04 VM and verifies:
  - `cloud-hypervisor` launched via `systemd-run --user` with `_CH_HARDENING`,
    `--expand-environment=no`, `env -i --`, and `--landlock` (with read-only
    `--landlock-rules` for the qcow2 backing file) runs under
    `ownenv-cloud-hypervisor (enforce)` with an empty environment.
  - KVM boot of `CLOUDHV.fd` with backing qcow2 base + writable overlay + RO
    seed disk + `virtiofsd` (`shared=on`) + hybrid `vsock` + `api.sock` +
    `--serial tty` (journald) succeeds with zero AppArmor denials.
  - REST API (`vmm.ping`, `vm.info`, balloon `vm.resize`, `vm.balloon-stats`,
    `vm.power-button`) and `vsock` connect work cleanly.
  - Negative confinement checks confirm that Landlock isolates sibling VMs'
    `overlay.qcow2` (permitted by AppArmor's wildcard rule) and blocks
    forbidden host files / writable base-image attaches, while AppArmor blocks
    and audits outside Unix sockets and IPv4 TCP is refused.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from ownenv import access, config, modules
from ownenv.vmm import VmmError, VmSpec
from ownenv.vmm.ch import (
    _CH_HARDENING,
    _VIRTIOFSD_HARDENING,
    cloud_hypervisor_binary,
    cloudhv_firmware,
    virtiofsd_binary,
)
from vm_helpers import find_built_image, guest_egress, running_vm, setpriv_prefix, sh

VM_NAME = "live-ch-confinement"
INNER_NAME = "inner"


def _ch_apparmor_denials(vm, vm_name: str) -> str:
    return sh(
        vm, vm_name,
        "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-cloud-hypervisor' || true",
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


def _api_call(vm, vm_name: str, api_sock: str, method: str, endpoint: str, body: dict | None = None):
    cmd = f"curl -sS --noproxy '*' -w '\\n%{{http_code}}' --unix-socket {shlex.quote(api_sock)} -X {method}"
    if body is not None:
        cmd += f" -H Content-Type:application/json -d {shlex.quote(json.dumps(body))}"
    cmd += f" http://localhost/api/v1/{endpoint}"
    r = sh(vm, vm_name, f"{setpriv_prefix()} {cmd}", check=False)
    text, _, code = r.stdout.rpartition("\n")
    return int(code) if code.isdigit() else 0, text


def test_cloud_hypervisor_runs_confined_under_apparmor_and_landlock() -> None:
    if why := access.nested_kvm_problem():
        pytest.skip(f"nested KVM unavailable: {why}")
    try:
        base_qcow2, _ = find_built_image("ubuntu")
        ch_bin = Path(cloud_hypervisor_binary())
        fw_bin = Path(cloudhv_firmware())
        vfsd_bin = Path(virtiofsd_binary())
    except (FileNotFoundError, VmmError) as exc:
        pytest.skip(str(exc))

    profile_src = (
        config.SHARE.parent / "cloud-hypervisor" / "apparmor-ownenv-cloud-hypervisor"
        if config.FROM_CHECKOUT
        else config.SHARE / "cloud-hypervisor" / "apparmor-ownenv-cloud-hypervisor"
    )
    vfsd_profile_src = (
        config.SHARE.parent / "virtiofsd" / "apparmor-ownenv-virtiofsd"
        if config.FROM_CHECKOUT
        else config.SHARE / "virtiofsd" / "apparmor-ownenv-virtiofsd"
    )
    if not profile_src.is_file() or not vfsd_profile_src.is_file():
        pytest.skip(f"profile not found at {profile_src} or {vfsd_profile_src}")

    tmpl = config.Template.load("ubuntu")
    spec = VmSpec(
        name=VM_NAME,
        base_image=base_qcow2,
        vcpus=2,
        memory="2G",
        nested=True,
        cid=3,
    )
    with tempfile.TemporaryDirectory(prefix="ownenv-live-ch-aa-") as td:
        tmp = Path(td)
        home = config.GUEST_HOME
        uid = config.GUEST_UID
        guest_base = f"{home}/.local/share/ownenv/ch/base/demo/base.qcow2"
        guest_overlay = f"{home}/.local/share/ownenv/ch/state/{INNER_NAME}/overlay.qcow2"
        guest_sibling_overlay = f"{home}/.local/share/ownenv/ch/state/sibling/overlay.qcow2"
        guest_seed = f"/run/user/{uid}/ownenv/build-seed.img"
        guest_rundir = f"/run/user/{uid}/ownenv-ch/{INNER_NAME}"
        guest_secret = f"{home}/forbidden-secret.img"

        # Build a tiny qcow2 base + backing overlay (recording the guest path).
        host_base = tmp / "base.qcow2"
        host_overlay = tmp / "overlay.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(host_base), "16M"], check=True)
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", guest_base, "-u", str(host_overlay), "16M"],
            check=True,
        )

        with running_vm(spec) as vm:
            if sh(vm, VM_NAME, "cat /sys/module/apparmor/parameters/enabled 2>/dev/null", check=False).stdout.strip() != "Y":
                pytest.skip("AppArmor is not enabled in the guest kernel")
            _ensure_apparmor(vm, VM_NAME, tmpl)

            # Ensure uid 1000 can open /dev/kvm inside the nested guest.
            sh(vm, VM_NAME, f"[ -c /dev/kvm ] && chown {uid} /dev/kvm")

            # Install binaries + AppArmor profile at their packaged paths.
            vm.push(VM_NAME, ch_bin.read_bytes(), "/usr/lib/ownenv/cloud-hypervisor", mode="0755")
            vm.push(VM_NAME, fw_bin.read_bytes(), "/usr/lib/ownenv/CLOUDHV.fd", mode="0644")
            vm.push(VM_NAME, vfsd_bin.read_bytes(), "/usr/lib/ownenv/virtiofsd", mode="0755")
            vm.push(VM_NAME, profile_src.read_bytes(), "/etc/apparmor.d/ownenv-cloud-hypervisor", mode="0644")
            vm.push(VM_NAME, vfsd_profile_src.read_bytes(), "/etc/apparmor.d/ownenv-virtiofsd", mode="0644")
            sh(
                vm, VM_NAME,
                "apparmor_parser -r -W /etc/apparmor.d/ownenv-cloud-hypervisor "
                "/etc/apparmor.d/ownenv-virtiofsd",
            )

            # Start user's systemd manager and stage disk images + runtime dirs.
            sh(
                vm, VM_NAME,
                f"loginctl enable-linger {config.GUEST_USER}\n"
                f"systemctl start user@{uid}.service\n"
                f"install -d -o {uid} -g {uid} -m 0700 "
                f"{home}/.local/share/ownenv/ch/base/demo "
                f"{home}/.local/share/ownenv/ch/state/{INNER_NAME} "
                f"{home}/.local/share/ownenv/ch/state/sibling "
                f"/run/user/{uid}/ownenv {guest_rundir} /tmp/inner-ws",
            )
            vm.push(VM_NAME, host_base.read_bytes(), guest_base, mode="0644")
            vm.push(VM_NAME, host_overlay.read_bytes(), guest_overlay, mode="0644")
            vm.push(VM_NAME, host_base.read_bytes(), guest_sibling_overlay, mode="0644")
            vm.push(VM_NAME, b"\0" * (1 << 20), guest_seed, mode="0644")
            vm.push(VM_NAME, b"\0" * (1 << 20), guest_secret, mode="0600")
            sh(
                vm, VM_NAME,
                f"chown {uid}:{uid} {guest_base} {guest_overlay} {guest_sibling_overlay} {guest_seed} {guest_secret}",
            )

            # Start confined virtiofsd (`--sandbox namespace`) for the inner VM as `user`.
            user_env = f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
            fs_sock = f"{guest_rundir}/fs-ws.sock"
            vfsd_prop_flags = " ".join(
                f"-p {shlex.quote(p)}"
                for p in (*_VIRTIOFSD_HARDENING, "RestrictNamespaces=user mnt pid net")
            )
            sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=inner-vfsd "
                f"--service-type=simple --expand-environment=no {vfsd_prop_flags} -- "
                f"/usr/bin/env -i -- /usr/lib/ownenv/virtiofsd --socket-path {fs_sock} "
                f"--shared-dir /tmp/inner-ws --cache auto --sandbox namespace",
            )
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if sh(vm, VM_NAME, f"[ -S {fs_sock} ]", check=False).returncode == 0:
                    break
                if sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user is-active inner-vfsd", check=False).returncode != 0:
                    jlog = sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vfsd --no-pager -n 30", check=False).stdout
                    vdenials = sh(
                        vm, VM_NAME,
                        "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-virtiofsd' || true",
                        check=False,
                    ).stdout.strip()
                    raise AssertionError(
                        f"inner virtiofsd exited early\n--- denials ---\n{vdenials}\n--- journal ---\n{jlog}"
                    )
                time.sleep(0.1)
            else:
                raise AssertionError(f"virtiofsd socket {fs_sock} did not appear")

            # Launch /usr/lib/ownenv/cloud-hypervisor via systemd-run --user with
            # _CH_HARDENING, --expand-environment=no, and env -i --.
            prop_flags = " ".join(f"-p {shlex.quote(p)}" for p in _CH_HARDENING)
            api_sock = f"{guest_rundir}/api.sock"
            vsock_sock = f"{guest_rundir}/vsock"
            sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=inner-ch "
                f"--service-type=simple --expand-environment=no {prop_flags} "
                f"-p StandardOutput=journal -p StandardError=journal -- "
                f"/usr/bin/env -i -- /usr/lib/ownenv/cloud-hypervisor "
                f"--kernel /usr/lib/ownenv/CLOUDHV.fd "
                f"--disk path={guest_overlay},backing_files=on,image_type=qcow2 "
                f"--disk path={guest_seed},readonly=on,image_type=raw "
                f"--cpus boot=1 --memory size=256M,shared=on "
                f"--balloon size=0,free_page_reporting=on,deflate_on_oom=on "
                f"--vsock cid=3,socket={vsock_sock} "
                f"--serial tty --console off "
                f"--api-socket path={api_sock} "
                f"--fs tag=ws-test,socket={fs_sock} "
                f"--landlock --landlock-rules path={guest_base},access=r",
            )

            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if sh(vm, VM_NAME, f"[ -S {api_sock} ]", check=False).returncode == 0:
                    break
                if sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user is-active inner-ch", check=False).returncode != 0:
                    jlog = sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-ch --no-pager -n 30", check=False).stdout
                    denials = _ch_apparmor_denials(vm, VM_NAME)
                    raise AssertionError(f"inner cloud-hypervisor exited during boot\n--- denials ---\n{denials}\n--- journal ---\n{jlog}")
                time.sleep(0.1)
            else:
                denials = _ch_apparmor_denials(vm, VM_NAME)
                raise AssertionError(f"inner api.sock did not appear\n--- denials ---\n{denials}")

            # Verify AppArmor enforcement and empty environment on the running hypervisor.
            ch_pid = sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} env {user_env} systemctl --user show -p MainPID --value inner-ch",
            ).stdout.strip()
            assert ch_pid and ch_pid != "0"
            label = sh(vm, VM_NAME, f"cat /proc/{ch_pid}/attr/current").stdout.strip()
            assert label in (
                "ownenv-cloud-hypervisor (enforce)",
                "ownenv-cloud-hypervisor//&unconfined (enforce)",
            ), f"cloud-hypervisor not confined: {label!r}"
            env_bytes = sh(vm, VM_NAME, f"wc -c < /proc/{ch_pid}/environ").stdout.strip()
            assert env_bytes == "0", f"cloud-hypervisor inherited host environment ({env_bytes} bytes)"

            # Exercise REST API (vmm.ping, vm.info, balloon vm.resize, vm.balloon-stats)
            # and verify hybrid vsock accept + UEFI serial output.
            code, _ = _api_call(vm, VM_NAME, api_sock, "GET", "vmm.ping")
            assert code == 200
            code, info_body = _api_call(vm, VM_NAME, api_sock, "GET", "vm.info")
            assert code == 200 and '"state":"Running"' in info_body.replace(" ", ""), info_body
            code, _ = _api_call(vm, VM_NAME, api_sock, "PUT", "vm.resize", {"desired_balloon": 67108864})
            assert code == 204
            code, _ = _api_call(vm, VM_NAME, api_sock, "PUT", "vm.resize", {"desired_balloon": 0})
            assert code == 204
            code, _ = _api_call(vm, VM_NAME, api_sock, "GET", "vm.balloon-stats")
            assert code in (200, 500)  # 500 when UEFI has no guest balloon driver yet

            # Connect to the hybrid vsock Unix socket (exercises accept/receive/send).
            sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} python3 -c "
                f"\"import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                f"s.settimeout(2); s.connect({vsock_sock!r}); s.sendall(b'CONNECT 1234\\n'); s.close()\"",
            )

            # Verify UEFI serial output reaches the VM unit's journal (scoped by
            # InvocationID, matching _serial_tail(), with no tmpfs serial.log).
            inv_id = sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} env {user_env} systemctl --user show -p InvocationID --value inner-ch",
            ).stdout.strip()
            assert len(inv_id) == 32 and inv_id.strip("0"), f"unexpected InvocationID: {inv_id!r}"
            deadline = time.monotonic() + 15.0
            ch_jlog = ""
            while time.monotonic() < deadline:
                ch_jlog = sh(
                    vm, VM_NAME,
                    f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-ch --no-pager -o cat "
                    f"_SYSTEMD_INVOCATION_ID={inv_id} + USER_INVOCATION_ID={inv_id}",
                    check=False,
                ).stdout
                if "BdsDxe" in ch_jlog or "UEFI" in ch_jlog:
                    break
                time.sleep(0.2)
            assert "BdsDxe" in ch_jlog or "UEFI" in ch_jlog, f"no UEFI serial output in journal:\n{ch_jlog}"
            assert sh(vm, VM_NAME, f"[ ! -e {guest_rundir}/serial.log ]", check=False).returncode == 0

            # Positive workload must produce zero AppArmor denials before negative probes run.
            denials = _ch_apparmor_denials(vm, VM_NAME)
            assert not denials, f"unexpected AppArmor denials during normal operation:\n{denials}"
            vfsd_denials = sh(
                vm, VM_NAME,
                "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-virtiofsd' || true",
                check=False,
            ).stdout.strip()
            assert not vfsd_denials, f"unexpected virtiofsd AppArmor denials:\n{vfsd_denials}"

            # Negative confinement checks:
            # 0. Per-VM Landlock isolation: attaching a sibling VM's overlay.qcow2
            #    (allowed by AppArmor's wildcard `state/*/overlay.qcow2 rwk`) must
            #    still be denied by Landlock with EACCES.
            code, body = _api_call(
                vm, VM_NAME, api_sock, "PUT", "vm.add-disk",
                {"path": guest_sibling_overlay, "readonly": True, "image_type": "Qcow2"},
            )
            assert code == 500 and "Permission denied" in body, (
                f"expected Landlock to block sibling VM overlay attach, got {code}: {body}"
            )

            # 1. Opening a forbidden file owned by the same user in $HOME must be denied.
            code, body = _api_call(
                vm, VM_NAME, api_sock, "PUT", "vm.add-disk",
                {"path": guest_secret, "readonly": True, "image_type": "Raw"},
            )
            assert code == 500 and "Permission denied" in body, (
                f"expected forbidden host file attach to fail with 500, got {code}: {body}"
            )

            # 2. Opening the read-only base image writable must be denied.
            code, body = _api_call(
                vm, VM_NAME, api_sock, "PUT", "vm.add-disk",
                {"path": guest_base, "readonly": False, "image_type": "Qcow2"},
            )
            assert code == 500 and "Permission denied" in body, (
                f"expected writable attach of base.qcow2 to fail with 500, got {code}: {body}"
            )

            # 3. Connecting to an outside Unix socket (/tmp) via vm.add-fs must be denied.
            outside_sock = "/tmp/forbidden-vfsd.sock"
            sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=outside-listener --service-type=simple -- "
                f"python3 -c \"import os, socket, time; "
                f"os.path.exists({outside_sock!r}) and os.unlink({outside_sock!r}); "
                f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                f"s.bind({outside_sock!r}); s.listen(1); time.sleep(30)\"",
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and sh(vm, VM_NAME, f"[ -S {outside_sock} ]", check=False).returncode != 0:
                time.sleep(0.1)
            assert sh(vm, VM_NAME, f"[ -S {outside_sock} ]", check=False).returncode == 0, (
                f"outside listener socket {outside_sock} did not appear"
            )
            code, body = _api_call(
                vm, VM_NAME, api_sock, "PUT", "vm.add-fs",
                {"tag": "forbidden", "socket": outside_sock},
            )
            assert code == 500, f"expected outside Unix socket vm.add-fs to fail with 500, got {code}: {body}"

            # 4. Outbound IPv4 TCP must be blocked (RestrictAddressFamilies=AF_UNIX / AppArmor).
            # vm.send-migration runs asynchronously on a worker thread, so record the
            # journal line count before the call and inspect only newly emitted lines.
            before_lines = int(
                sh(
                    vm, VM_NAME,
                    f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-ch --no-pager -o cat | wc -l",
                ).stdout.strip()
            )
            code, body = _api_call(
                vm, VM_NAME, api_sock, "PUT", "vm.send-migration",
                {"destination_url": "tcp:127.0.0.1:1"},
            )
            assert code in (204, 500), f"unexpected status from vm.send-migration: {code}: {body}"
            deadline = time.monotonic() + 5.0
            new_jlog = ""
            while time.monotonic() < deadline:
                new_jlog = sh(
                    vm, VM_NAME,
                    f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-ch --no-pager -o cat "
                    f"| tail -n +{before_lines + 1}",
                    check=False,
                ).stdout
                if "Address family not supported" in new_jlog or "Permission denied" in new_jlog:
                    break
                time.sleep(0.1)
            assert "Address family not supported" in new_jlog or "Permission denied" in new_jlog, (
                f"expected TCP socket creation to be blocked in new journal lines:\n{new_jlog}"
            )

            # Confirm AppArmor actively logged the denial for outside_sock
            # (pathname Unix connect is outside Landlock ABI <= 8, so AppArmor
            # catches it), while sibling/overlay.qcow2 produced no AppArmor
            # denial because Landlock blocked it before AppArmor's file_open hook.
            neg_denials = _ch_apparmor_denials(vm, VM_NAME)
            assert outside_sock in neg_denials, f"expected AppArmor denial for {outside_sock}:\n{neg_denials}"
            assert guest_sibling_overlay not in neg_denials, (
                f"expected Landlock (not AppArmor) to deny {guest_sibling_overlay}:\n{neg_denials}"
            )

            # Exercise ACPI power-button endpoint and clean shutdown.
            code, _ = _api_call(vm, VM_NAME, api_sock, "PUT", "vm.power-button")
            assert code == 204
            sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user stop inner-ch inner-vfsd outside-listener")
