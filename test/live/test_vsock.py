"""Live Ubuntu 26.04 verification of `/usr/bin/ownenv-vsock` confinement.

Installs `apparmor-ownenv-vsock` and the checkout's `ownenv.vsock` +
`ownenv.landlock` modules at `/usr/bin/ownenv-vsock` inside a disposable
Ubuntu 26.04 VM and verifies:
  - `ownenv-vsock` launched via `systemd-run --user` with `_VSOCK_HARDENING`,
    `--expand-environment=no`, `env -i -- PYTHONDONTWRITEBYTECODE=1`, and
    `--expose-secret-file` runs under `ownenv-vsock (enforce)` with Landlock
    active, zero host environment leakage, and zero secret in
    `/proc/<pid>/cmdline` or `environ`.
  - Forward splicing to loopback TCP, to a user-configured custom Unix socket
    under `/tmp` (requiring no AppArmor drop-in), and expose splicing
    (`expose/8000.sock` -> CH `vsock` with 16-byte secret + port header) all
    succeed with zero AppArmor denials.
  - Negative AppArmor checks confirm explicit denies block Cloud Hypervisor's
    `api.sock`, the user's D-Bus session bus, `~/.ssh/*`, and `session.json`,
    and an implicit deny blocks and audits `/var/tmp/*`.
  - Negative Landlock checks confirm exact TCP connect-port pinning, TCP bind
    denial, post-startup file read/unlink denial, and cross-domain signal
    isolation on the Ubuntu 26.04 kernel.
"""

from __future__ import annotations

import secrets
import shlex
import time
from pathlib import Path

import pytest

from ownenv import config, landlock, modules, vsock
from ownenv.egress import _VSOCK_HARDENING
from ownenv.vmm import VmSpec
from vm_helpers import find_built_image, guest_egress, running_vm, setpriv_prefix, sh

VM_NAME = "live-vsock-confinement"
INNER_NAME = "inner"

_ENTRY_SCRIPT = """\
#!/usr/bin/python3
import sys
from ownenv.vsock import main
if __name__ == "__main__":
    sys.exit(main())
"""

_BACKENDS_PY = """\
import os, socket, struct, threading

tcp_port = int(os.environ["TCP_PORT"])
tcp_deny_port = int(os.environ["TCP_DENY_PORT"])
ch_vsock = os.environ["CH_VSOCK"]
api_sock = os.environ["API_SOCK"]
custom_sock = os.environ["CUSTOM_SOCK"]
want_secret = bytes.fromhex(os.environ["WANT_SECRET"])

def serve_tcp(port, payload):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    while True:
        c, _ = s.accept()
        c.sendall(payload)
        c.close()

def serve_ch_vsock():
    if os.path.exists(ch_vsock):
        os.unlink(ch_vsock)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(ch_vsock)
    s.listen(8)
    while True:
        c, _ = s.accept()
        buf = b""
        while b"\\n" not in buf:
            chunk = c.recv(256)
            if not chunk:
                break
            buf += chunk
        if buf.startswith(b"CONNECT 7000\\n"):
            c.sendall(b"OK 7000\\n")
            hdr = b""
            while len(hdr) < 18:
                chunk = c.recv(18 - len(hdr))
                if not chunk:
                    break
                hdr += chunk
            if hdr[:16] == want_secret:
                (gport,) = struct.unpack(">H", hdr[16:18])
                c.sendall(f"expose-ok:{gport}\\n".encode())
            else:
                c.sendall(b"bad-secret\\n")
        c.close()

def serve_unix(path, payload):
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(8)
    while True:
        c, _ = s.accept()
        c.sendall(payload)
        c.close()

for fn in (
    lambda: serve_tcp(tcp_port, b"tcp-forward-ok\\n"),
    lambda: serve_tcp(tcp_deny_port, b"SHOULD-NOT-REACH-TCP\\n"),
    serve_ch_vsock,
    lambda: serve_unix(api_sock, b"SHOULD-NOT-REACH\\n"),
    lambda: serve_unix(custom_sock, b"custom-unix-ok\\n"),
):
    threading.Thread(target=fn, daemon=True).start()

import time
while True:
    time.sleep(60)
"""


def _vsock_apparmor_denials(vm, vm_name: str) -> str:
    return sh(
        vm, vm_name,
        "{ dmesg 2>/dev/null; journalctl _TRANSPORT=audit --no-pager 2>/dev/null; "
        "cat /var/log/audit/audit.log 2>/dev/null; } "
        "| grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-vsock' || true",
        check=False,
    ).stdout.strip()


def _wait_kauditd_window(vm, vm_name: str) -> None:
    """Wait past Linux kauditd_printk_skb's 5s rate-limit after boot profile loads."""
    sh(
        vm, vm_name,
        "python3 -c \""
        "import re, subprocess, time; "
        "out = subprocess.check_output(['dmesg'], text=True); "
        "ts = [float(m.group(1)) for m in re.finditer(r'^\\[\\s*([0-9.]+)\\]\\s+audit:', out, re.M)]; "
        "last = ts[-1] if ts else 0.0; "
        "up = float(open('/proc/uptime').read().split()[0]); "
        "wait = (last + 5.5) - up; "
        "time.sleep(wait) if wait > 0 else None\"",
    )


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


def test_ownenv_vsock_runs_confined_under_apparmor_and_landlock() -> None:
    try:
        base_qcow2, _ = find_built_image("ubuntu")
    except FileNotFoundError as exc:
        pytest.skip(str(exc))

    profile_src = config.SHARE / "vsock" / "apparmor-ownenv-vsock"
    if not profile_src.is_file():
        pytest.skip(f"profile not found at {profile_src}")
    vsock_py = Path(vsock.__file__)
    landlock_py = Path(landlock.__file__)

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
    ch_rundir = f"/run/user/{uid}/ownenv-ch/{INNER_NAME}"
    sess_rundir = f"/run/user/{uid}/ownenv/{INNER_NAME}"
    ch_vsock = f"{ch_rundir}/vsock"
    api_sock = f"{ch_rundir}/api.sock"
    dbus_sock = f"/run/user/{uid}/bus"
    custom_sock = "/tmp/custom-user-service.sock"
    secret_file = f"{sess_rundir}/expose.secret"
    session_json = f"{sess_rundir}/session.json"
    ssh_secret = f"{home}/.ssh/forbidden-key"
    outside_secret = "/var/tmp/forbidden-secret.txt"
    expose_sock = f"{sess_rundir}/expose/8000.sock"
    secret_hex = secrets.token_hex(16)
    tcp_port = 18080
    tcp_deny_port = 18081

    with running_vm(spec) as vm:
        if sh(vm, VM_NAME, "cat /sys/module/apparmor/parameters/enabled 2>/dev/null", check=False).stdout.strip() != "Y":
            pytest.skip("AppArmor is not enabled in the guest kernel")
        _ensure_apparmor(vm, VM_NAME, tmpl)

        # Install ownenv-vsock, ownenv.landlock, and the AppArmor profile at their packaged paths.
        vm.push(VM_NAME, b"", "/usr/lib/python3/dist-packages/ownenv/__init__.py", mode="0644")
        vm.push(VM_NAME, landlock_py.read_bytes(), "/usr/lib/python3/dist-packages/ownenv/landlock.py", mode="0644")
        vm.push(VM_NAME, vsock_py.read_bytes(), "/usr/lib/python3/dist-packages/ownenv/vsock.py", mode="0644")
        vm.push(VM_NAME, _ENTRY_SCRIPT.encode(), "/usr/bin/ownenv-vsock", mode="0755")
        vm.push(VM_NAME, profile_src.read_bytes(), "/etc/apparmor.d/ownenv-vsock", mode="0644")
        sh(vm, VM_NAME, "apparmor_parser -r -W /etc/apparmor.d/ownenv-vsock")
        _wait_kauditd_window(vm, VM_NAME)

        sh(
            vm, VM_NAME,
            f"loginctl enable-linger {config.GUEST_USER}\n"
            f"systemctl start user@{uid}.service\n"
            f"install -d -o {uid} -g {uid} -m 0700 {ch_rundir} {sess_rundir} {home}/.ssh\n"
            f"printf '%s\\n' {shlex.quote(secret_hex)} > {secret_file}\n"
            f"printf '%s\\n' {shlex.quote(secret_hex)} > {session_json}\n"
            f"printf '%s\\n' {shlex.quote(secret_hex)} > {ssh_secret}\n"
            f"printf '%s\\n' {shlex.quote(secret_hex)} > {outside_secret}\n"
            f"chmod 0600 {secret_file} {session_json} {ssh_secret} {outside_secret}\n"
            f"chown {uid}:{uid} {secret_file} {session_json} {ssh_secret} {outside_secret}",
        )
        vm.push(VM_NAME, _BACKENDS_PY.encode(), "/tmp/vsock-backends.py", mode="0644")

        user_env = f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path={dbus_sock}"
        sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=test-backends "
            f"--service-type=simple -- "
            f"/usr/bin/env TCP_PORT={tcp_port} TCP_DENY_PORT={tcp_deny_port} "
            f"CH_VSOCK={ch_vsock} API_SOCK={api_sock} CUSTOM_SOCK={custom_sock} "
            f"WANT_SECRET={secret_hex} "
            f"/usr/bin/python3 /tmp/vsock-backends.py",
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if sh(vm, VM_NAME, f"[ -S {ch_vsock} ] && [ -S {api_sock} ] && [ -S {custom_sock} ] && [ -S {dbus_sock} ]", check=False).returncode == 0:
                break
            time.sleep(0.1)
        assert sh(vm, VM_NAME, f"[ -S {ch_vsock} ] && [ -S {api_sock} ] && [ -S {custom_sock} ] && [ -S {dbus_sock} ]", check=False).returncode == 0

        # Launch /usr/bin/ownenv-vsock via systemd-run --user with _VSOCK_HARDENING.
        prop_flags = " ".join(f"-p {shlex.quote(p)}" for p in _VSOCK_HARDENING)
        fwd_tcp_sock = f"{ch_vsock}_1100001"
        fwd_custom_sock = f"{ch_vsock}_1100002"
        fwd_api_sock = f"{ch_vsock}_1100003"
        fwd_dbus_sock = f"{ch_vsock}_1100004"
        sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=inner-vsock "
            f"--service-type=simple --expand-environment=no {prop_flags} -- "
            f"/usr/bin/env -i -- PYTHONDONTWRITEBYTECODE=1 /usr/bin/ownenv-vsock "
            f"--vsock-socket {ch_vsock} "
            f"--forward 1100001:127.0.0.1:{tcp_port} "
            f"--forward 1100002:unix:{custom_sock} "
            f"--forward 1100003:unix:{api_sock} "
            f"--forward 1100004:unix:{dbus_sock} "
            f"--expose-secret-file {secret_file} "
            f"--expose-vsock-port 7000 "
            f"--expose {expose_sock}:8000",
        )

        def sockets_listening(*paths: str) -> bool:
            check_cmd = " && ".join(
                f"awk -v p={shlex.quote(p)} '$4==\"00010000\" && $5==\"0001\" && $6==\"01\" && $8==p {{f=1}} END {{exit !f}}' /proc/net/unix"
                for p in paths
            )
            return sh(vm, VM_NAME, check_cmd, check=False).returncode == 0

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if sockets_listening(fwd_tcp_sock, fwd_custom_sock, fwd_api_sock, fwd_dbus_sock, expose_sock):
                break
            if sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user is-active inner-vsock", check=False).returncode != 0:
                jlog = sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vsock --no-pager -n 40", check=False).stdout
                denials = _vsock_apparmor_denials(vm, VM_NAME)
                raise AssertionError(
                    f"ownenv-vsock exited early\n--- denials ---\n{denials}\n--- journal ---\n{jlog}"
                )
            time.sleep(0.1)
        else:
            denials = _vsock_apparmor_denials(vm, VM_NAME)
            raise AssertionError(f"ownenv-vsock sockets did not enter listening state\n--- denials ---\n{denials}")

        # Verify AppArmor enforcement, Landlock activation, strict socket mode,
        # minimal env, and no secret in cmdline/environ.
        pid = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemctl --user show -p MainPID --value inner-vsock",
        ).stdout.strip()
        assert pid and pid != "0"
        label = sh(vm, VM_NAME, f"cat /proc/{pid}/attr/current").stdout.strip()
        assert label in (
            "ownenv-vsock (enforce)",
            "ownenv-vsock//&unconfined (enforce)",
        ), f"ownenv-vsock not confined: {label!r}"
        env_raw = sh(vm, VM_NAME, f"tr '\\0' '\\n' < /proc/{pid}/environ").stdout.strip()
        assert env_raw == "PYTHONDONTWRITEBYTECODE=1", f"unexpected environ: {env_raw!r}"
        cmdline = sh(vm, VM_NAME, f"tr '\\0' ' ' < /proc/{pid}/cmdline").stdout
        assert secret_hex not in cmdline, "expose secret leaked into /proc/<pid>/cmdline"
        assert sh(vm, VM_NAME, f"stat -c %a {fwd_tcp_sock}").stdout.strip() == "700"
        assert sh(vm, VM_NAME, f"stat -c %a {expose_sock}").stdout.strip() == "700"

        startup_jlog = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vsock --no-pager -n 30",
        ).stdout
        assert "landlock active (ABI v" in startup_jlog, startup_jlog
        assert f"tcp_connect_ports=[{tcp_port}]" in startup_jlog, startup_jlog

        # Positive checks: TCP forward, user-configured custom Unix forward
        # (without any AppArmor drop-in), and expose splice with secret header.
        def probe_unix(sock_path: str) -> str:
            return sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} python3 -c "
                f"\"import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                f"s.settimeout(3); s.connect({sock_path!r}); print(s.recv(64).decode().strip())\"",
            ).stdout.strip()

        assert probe_unix(fwd_tcp_sock) == "tcp-forward-ok"
        assert probe_unix(fwd_custom_sock) == "custom-unix-ok"
        assert probe_unix(expose_sock) == "expose-ok:8000"

        # Positive workload must produce zero AppArmor denials before negative probes run.
        denials = _vsock_apparmor_denials(vm, VM_NAME)
        assert not denials, f"unexpected AppArmor denials during normal operation:\n{denials}"

        # Negative AppArmor checks:
        # 1. Explicit denies block CH api.sock and the user's D-Bus session bus.
        for sock_path in (fwd_api_sock, fwd_dbus_sock):
            out = probe_unix(sock_path)
            assert out == "", f"forbidden Unix forward {sock_path} returned data: {out!r}"
        jlog = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vsock --no-pager -n 30",
        ).stdout
        assert f"target {api_sock} unreachable: [Errno 13] Permission denied" in jlog, jlog
        assert f"target {dbus_sock} unreachable: [Errno 13] Permission denied" in jlog, jlog

        # 2. Reading denied sensitive files (~/.ssh, session.json) and an outside
        #    file (/var/tmp) via --expose-secret-file must be denied by AppArmor.
        for forbidden in (ssh_secret, session_json, outside_secret):
            r = sh(
                vm, VM_NAME,
                f"{setpriv_prefix()} timeout 3 /usr/bin/env -i -- PYTHONDONTWRITEBYTECODE=1 "
                f"/usr/bin/ownenv-vsock --vsock-socket {ch_vsock} "
                f"--expose-secret-file {forbidden} --expose {sess_rundir}/expose/8001.sock:8001",
                check=False,
            )
            assert r.returncode not in (0, 124) and "Permission denied" in (r.stdout + r.stderr), (
                f"expected Permission denied for {forbidden}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
            )

        # Explicit `deny` rules are silent by design, while /var/tmp is an implicit
        # denial and must appear in the AppArmor audit log.
        neg_denials = _vsock_apparmor_denials(vm, VM_NAME)
        assert outside_secret in neg_denials, f"expected AppArmor audit denial for {outside_secret}:\n{neg_denials}"

        # Negative Landlock check on the guest kernel: verify exact TCP port
        # pinning, TCP bind denial, file read denial, and cross-domain signal denial.
        ll_script = (
            "import errno, os, socket\n"
            "from ownenv import landlock\n"
            f"abi = landlock.restrict(tcp_connect_ports=[{tcp_port}])\n"
            "assert abi is not None and abi >= 6, abi\n"
            "s = socket.socket(socket.AF_INET)\n"
            f"s.connect(('127.0.0.1', {tcp_port}))\n"
            "assert s.recv(32) == b'tcp-forward-ok\\n'\n"
            "s.close()\n"
            "def denied(fn, want):\n"
            "    try:\n"
            "        fn()\n"
            "    except OSError as e:\n"
            "        assert e.errno == want, (e, want)\n"
            "    else:\n"
            "        raise AssertionError('expected denial')\n"
            f"denied(lambda: socket.socket(socket.AF_INET).connect(('127.0.0.1', {tcp_deny_port})), errno.EACCES)\n"
            "denied(lambda: socket.socket(socket.AF_INET).bind(('127.0.0.1', 0)), errno.EACCES)\n"
            f"denied(lambda: open({secret_file!r}).read(), errno.EACCES)\n"
            "denied(lambda: os.kill(os.getppid(), 0), errno.EPERM)\n"
            "print('landlock-ok', abi)\n"
        )
        ll_probe = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} python3 -c {shlex.quote(ll_script)}",
        ).stdout.strip()
        assert ll_probe.startswith("landlock-ok "), ll_probe

        # Clean shutdown under Landlock: process exits 0 with no asyncio cleanup
        # errors, leaving bound sockets for egress.py to unlink.
        sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user stop inner-vsock")
        exit_status = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} systemctl --user show -p ExecMainStatus --value inner-vsock",
        ).stdout.strip()
        assert exit_status == "0", f"inner-vsock did not exit cleanly: {exit_status!r}"
        stop_jlog = sh(
            vm, VM_NAME,
            f"{setpriv_prefix()} env {user_env} journalctl --user -u inner-vsock --no-pager -n 30",
        ).stdout
        assert "Unable to clean up" not in stop_jlog, stop_jlog
        assert sh(vm, VM_NAME, f"[ -S {fwd_tcp_sock} ]", check=False).returncode == 0, (
            "expected Landlock to prevent ownenv-vsock from unlinking sockets after restriction"
        )
        sh(vm, VM_NAME, f"{setpriv_prefix()} env {user_env} systemctl --user stop test-backends")
