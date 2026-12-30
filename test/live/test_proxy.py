"""Live Ubuntu 26.04 verification of `ownenv-proxy@.service` and its AppArmor profile.

Installs the checkout's `ownenv-proxy@.service`, `ownenv-proxy-guard.service`,
`ownenv-proxy-helper`, and `apparmor-ownenv-proxy` inside a disposable Ubuntu
26.04 VM and verifies:
  - nginx starts under `ownenv-proxy (enforce)` with full systemd hardening.
  - HTTPS traffic to `127.1.0.1:443` routes via nftables DNAT to the user's
    backend nginx and over the exposed Unix socket, with zero AppArmor denials.
  - `systemctl reload ownenv-proxy@user.service` spawns new workers still
    confined under `ownenv-proxy (enforce)`.
  - Cross-user requests and unknown SNI hostnames are refused.
"""

from __future__ import annotations

import secrets
import shlex
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from ownenv import config, landlock, modules, vsock
from ownenv.egress import _VSOCK_HARDENING
from ownenv.vmm import VmSpec
from vm_helpers import find_built_image, guest_egress, running_vm, setpriv_prefix, sh

VM_NAME = "live-proxy"
PROXY_UNIT = "ownenv-proxy@user.service"
HOST = "demo.test.example.com"
BACKEND_SOCK = f"/run/user/{config.GUEST_UID}/ownenv/demo/expose/8000.sock"
BACKEND_UNIT = "ownenv-proxy-test-backend.service"
CERT_COPY = "/tmp/ownenv-proxy-test.crt"

_BACKEND_PY = f"""\
import os, socket
sock = {BACKEND_SOCK!r}
os.makedirs(os.path.dirname(sock), mode=0o700, exist_ok=True)
if os.path.exists(sock):
    os.unlink(sock)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock)
s.listen(8)
while True:
    c, _ = s.accept()
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        chunk = c.recv(4096)
        if not chunk:
            break
        buf += chunk
    hdr, _, body = buf.partition(b"\\r\\n\\r\\n")
    clen = 0
    for line in hdr.split(b"\\r\\n")[1:]:
        k, _, v = line.partition(b":")
        if k.lower() == b"content-length":
            clen = int(v.strip())
    while len(body) < clen:
        chunk = c.recv(min(65536, clen - len(body)))
        if not chunk:
            break
        body += chunk
    out = f"posted:{{len(body)}}\\n".encode() if clen else b"proxy-backend-ok\\n"
    c.sendall(
        f"HTTP/1.1 200 OK\\r\\nContent-Length: {{len(out)}}\\r\\nConnection: close\\r\\n\\r\\n".encode() + out
    )
    c.close()
"""


def _ensure_packages(vm, vm_name: str, tmpl: config.Template) -> None:
    missing = [
        pkg for cmd, pkg in (
            ("nginx", "nginx"),
            ("nft", "nftables"),
            ("apparmor_parser", "apparmor"),
        )
        if sh(vm, vm_name, f"command -v {cmd} >/dev/null", check=False).returncode != 0
    ]
    if not missing:
        return
    resolved = modules.resolve(list(tmpl.requires))
    with guest_egress(vm, vm_name, tmpl, resolved):
        pkgs = " ".join(missing)
        sh(
            vm, vm_name,
            f"DEBIAN_FRONTEND=noninteractive apt-get update -q && "
            f"apt-get install -y -q --no-install-recommends {pkgs}",
        )


def _proxy_apparmor_denials(vm, vm_name: str) -> str:
    return sh(
        vm, vm_name,
        "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-proxy' || true",
        check=False,
    ).stdout.strip()


def _worker_pids(vm, vm_name: str) -> list[str]:
    main_pid = sh(vm, vm_name, f"systemctl show -p MainPID --value {PROXY_UNIT}").stdout.strip()
    assert main_pid and main_pid != "0", f"{PROXY_UNIT} has no MainPID"
    out = sh(vm, vm_name, f"pgrep -P {main_pid} || true").stdout.split()
    return [p.strip() for p in out if p.strip()]


@dataclass
class _ProxyGuest:
    vm: object
    vm_name: str


@pytest.fixture(scope="module")
def proxy_guest():
    # ownenv-proxy only runs on the supported host OS (Ubuntu 26.04).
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
        _ensure_packages(vm, VM_NAME, tmpl)
        if sh(vm, VM_NAME, "cat /sys/module/apparmor/parameters/enabled 2>/dev/null", check=False).stdout.strip() != "Y":
            pytest.skip("AppArmor is not enabled in the guest kernel")

        # Install the checkout's proxy files and AppArmor profile.
        proxy_share = config.SHARE / "proxy"
        vm.push(VM_NAME, (proxy_share / "ownenv-proxy-helper").read_bytes(), "/usr/libexec/ownenv/ownenv-proxy-helper", mode="0755")
        vm.push(VM_NAME, (proxy_share / "ownenv-proxy@.service").read_bytes(), "/etc/systemd/system/ownenv-proxy@.service", mode="0644")
        vm.push(VM_NAME, (proxy_share / "ownenv-proxy-guard.service").read_bytes(), "/etc/systemd/system/ownenv-proxy-guard.service", mode="0644")
        vm.push(VM_NAME, (proxy_share / "apparmor-ownenv-proxy").read_bytes(), "/etc/apparmor.d/ownenv-proxy", mode="0644")
        sh(vm, VM_NAME, "apparmor_parser -r -W /etc/apparmor.d/ownenv-proxy")

        # Stop stock nginx if installing the package started it on port 80/443.
        sh(vm, VM_NAME, "systemctl stop nginx.service 2>/dev/null || true", check=False)

        # Generate a self-signed wildcard test certificate and proxy.toml.
        sh(
            vm, VM_NAME,
            f"""
            set -euo pipefail
            install -d -o root -g root -m 0700 /etc/ownenv/proxy/certs
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
                -subj "/CN=*.test.example.com" \
                -addext "subjectAltName=DNS:*.test.example.com" \
                -keyout /etc/ownenv/proxy/certs/test.key \
                -out /etc/ownenv/proxy/certs/test.crt 2>/dev/null
            cp /etc/ownenv/proxy/certs/test.crt {CERT_COPY}
            chmod 0644 {CERT_COPY}
            """,
        )
        vm.push(
            VM_NAME,
            'front = "127.1.0.1"\n\n[[certificate]]\nnames = ["*.test.example.com"]\ncert = "test.crt"\nkey = "test.key"\n',
            "/etc/ownenv/proxy.toml",
            mode="0644",
        )

        # Configure a project for `user` and start a dummy Unix-socket backend as `user`.
        proj_dir = f"{config.GUEST_HOME}/.config/ownenv/projects"
        sh(vm, VM_NAME, f"install -d -o {config.GUEST_UID} -g {config.GUEST_UID} -m 0755 {proj_dir}")
        vm.push(
            VM_NAME,
            f'paths = ["/tmp"]\nexpose = [8000]\nhostnames = {{ "{HOST}" = 8000 }}\n',
            f"{proj_dir}/demo.toml",
            mode="0644",
        )
        sh(
            vm, VM_NAME,
            f"chown {config.GUEST_UID}:{config.GUEST_UID} {proj_dir}/demo.toml\n"
            f"install -d -o {config.GUEST_UID} -g {config.GUEST_UID} -m 0700 /run/user/{config.GUEST_UID}\n"
            f"systemd-run -q --unit={BACKEND_UNIT} -p User={config.GUEST_USER} -p Group={config.GUEST_USER} "
            f"python3 -c {shlex.quote(_BACKEND_PY)}",
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if sh(vm, VM_NAME, f"[ -S {BACKEND_SOCK} ]", check=False).returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise AssertionError(f"backend socket {BACKEND_SOCK} did not appear")

        sh(vm, VM_NAME, f"systemctl daemon-reload && systemctl start {PROXY_UNIT}")
        time.sleep(1.0)
        state = sh(vm, VM_NAME, f"systemctl is-active {PROXY_UNIT}", check=False).stdout.strip()
        if state != "active":
            jlog = sh(vm, VM_NAME, f"journalctl -u {PROXY_UNIT} -u ownenv-proxy-guard.service --no-pager -n 40", check=False).stdout
            aa = sh(vm, VM_NAME, "dmesg | grep -i apparmor | tail -n 20", check=False).stdout
            raise AssertionError(f"{PROXY_UNIT} state={state!r}\n--- journal ---\n{jlog}\n--- dmesg ---\n{aa}")
        yield _ProxyGuest(vm=vm, vm_name=VM_NAME)


def _assert_confined(vm, vm_name: str, pid: str) -> None:
    label = sh(vm, vm_name, f"cat /proc/{pid}/attr/current").stdout.strip()
    assert label in ("ownenv-proxy (enforce)", "ownenv-proxy//&unconfined (enforce)"), (
        f"pid {pid} not confined under ownenv-proxy: {label!r}"
    )


def test_proxy_runs_under_apparmor_and_serves_https(proxy_guest: _ProxyGuest) -> None:
    vm, vm_name = proxy_guest.vm, proxy_guest.vm_name
    main_pid = sh(vm, vm_name, f"systemctl show -p MainPID --value {PROXY_UNIT}").stdout.strip()
    assert main_pid and main_pid != "0"

    _assert_confined(vm, vm_name, main_pid)

    workers = _worker_pids(vm, vm_name)
    if not workers:
        denials = _proxy_apparmor_denials(vm, vm_name)
        jlog = sh(vm, vm_name, f"journalctl -u {PROXY_UNIT} --no-pager -n 20", check=False).stdout
        raise AssertionError(f"nginx spawned no worker processes\n--- denials ---\n{denials}\n--- journal ---\n{jlog}")
    for pid in workers:
        _assert_confined(vm, vm_name, pid)

    res = sh(
        vm, vm_name,
        f"{setpriv_prefix()} curl -fsS --noproxy '*' --cacert {CERT_COPY} "
        f"--resolve {HOST}:443:127.1.0.1 https://{HOST}/",
        check=False,
    )
    if res.returncode != 0:
        denials = _proxy_apparmor_denials(vm, vm_name)
        jlog = sh(vm, vm_name, f"journalctl -u {PROXY_UNIT} --no-pager -n 20", check=False).stdout
        raise AssertionError(
            f"HTTPS proxy request failed (rc={res.returncode}): {res.stdout}\n"
            f"--- denials ---\n{denials}\n--- journal ---\n{jlog}"
        )
    assert res.stdout.strip() == "proxy-backend-ok", res.stdout

    # POST >16 KB to exercise nginx writing to client_body_temp_path under AppArmor + ProtectSystem=strict.
    post = sh(
        vm, vm_name,
        f"{setpriv_prefix()} sh -c 'dd if=/dev/zero bs=1024 count=64 2>/dev/null | "
        f"curl -fsS --noproxy \"*\" --cacert {CERT_COPY} --resolve {HOST}:443:127.1.0.1 "
        f"--data-binary @- https://{HOST}/upload'",
        check=False,
    )
    if post.returncode != 0:
        denials = _proxy_apparmor_denials(vm, vm_name)
        jlog = sh(vm, vm_name, f"journalctl -u {PROXY_UNIT} --no-pager -n 20", check=False).stdout
        raise AssertionError(
            f"HTTPS POST failed (rc={post.returncode}): {post.stdout}\n"
            f"--- denials ---\n{denials}\n--- journal ---\n{jlog}"
        )
    assert post.stdout.strip() == "posted:65536", post.stdout

    denials = _proxy_apparmor_denials(vm, vm_name)
    assert not denials, f"unexpected AppArmor denials for ownenv-proxy:\n{denials}"


def test_proxy_reload_preserves_apparmor_confinement(proxy_guest: _ProxyGuest) -> None:
    vm, vm_name = proxy_guest.vm, proxy_guest.vm_name
    before = set(_worker_pids(vm, vm_name))
    sh(vm, vm_name, f"systemctl reload {PROXY_UNIT}")
    after = set(_worker_pids(vm, vm_name))
    new_workers = after - before
    assert new_workers, f"reload did not spawn a new worker: before={before}, after={after}"

    for pid in new_workers:
        _assert_confined(vm, vm_name, pid)

    res = sh(
        vm, vm_name,
        f"{setpriv_prefix()} curl -fsS --noproxy '*' --cacert {CERT_COPY} "
        f"--resolve {HOST}:443:127.1.0.1 https://{HOST}/",
        check=False,
    )
    if res.returncode != 0:
        denials = _proxy_apparmor_denials(vm, vm_name)
        jlog = sh(vm, vm_name, f"journalctl -u {PROXY_UNIT} --no-pager -n 20", check=False).stdout
        raise AssertionError(
            f"HTTPS proxy request failed (rc={res.returncode}): {res.stdout}\n"
            f"--- denials ---\n{denials}\n--- journal ---\n{jlog}"
        )
    assert res.stdout.strip() == "proxy-backend-ok", res.stdout

    denials = _proxy_apparmor_denials(vm, vm_name)
    assert not denials, f"unexpected AppArmor denials after reload:\n{denials}"


def test_proxy_refuses_cross_user_and_unclaimed_host(proxy_guest: _ProxyGuest) -> None:
    vm, vm_name = proxy_guest.vm, proxy_guest.vm_name

    # Root (uid 0) has no route in ownenv_proxy and must be rejected by nftables.
    cross = sh(
        vm, vm_name,
        f"curl -fsS --max-time 3 --noproxy '*' --cacert {CERT_COPY} "
        f"--resolve {HOST}:443:127.1.0.1 https://{HOST}/",
        check=False,
    )
    assert cross.returncode != 0, "root unexpectedly reached user's reverse proxy"

    # Unclaimed SNI hostname must be rejected at TLS handshake.
    unclaimed = sh(
        vm, vm_name,
        f"{setpriv_prefix()} curl -fsS --max-time 3 --noproxy '*' --cacert {CERT_COPY} "
        f"--resolve other.test.example.com:443:127.1.0.1 https://other.test.example.com/",
        check=False,
    )
    assert unclaimed.returncode != 0, "unclaimed SNI hostname was unexpectedly served"


def test_proxy_connects_to_confined_ownenv_vsock(proxy_guest: _ProxyGuest) -> None:
    """Verify confined ownenv-proxy (nginx) can proxy HTTPS to confined ownenv-vsock."""
    vm, vm_name = proxy_guest.vm, proxy_guest.vm_name
    uid = config.GUEST_UID
    vsock_profile = config.SHARE / "vsock" / "apparmor-ownenv-vsock"
    assert vsock_profile.is_file()

    # Install ownenv-vsock and its AppArmor profile at their packaged paths.
    vm.push(vm_name, b"", "/usr/lib/python3/dist-packages/ownenv/__init__.py", mode="0644")
    vm.push(vm_name, Path(landlock.__file__).read_bytes(), "/usr/lib/python3/dist-packages/ownenv/landlock.py", mode="0644")
    vm.push(vm_name, Path(vsock.__file__).read_bytes(), "/usr/lib/python3/dist-packages/ownenv/vsock.py", mode="0644")
    vm.push(
        vm_name,
        b"#!/usr/bin/python3\nimport sys\nfrom ownenv.vsock import main\nsys.exit(main())\n",
        "/usr/bin/ownenv-vsock",
        mode="0755",
    )
    vm.push(vm_name, vsock_profile.read_bytes(), "/etc/apparmor.d/ownenv-vsock", mode="0644")
    sh(vm, vm_name, "apparmor_parser -r -W /etc/apparmor.d/ownenv-vsock")

    # Replace the unconfined dummy backend with a simulated CH vsock server + confined ownenv-vsock.
    ch_rundir = f"/run/user/{uid}/ownenv-ch/demo"
    ch_vsock = f"{ch_rundir}/vsock"
    secret_file = f"/run/user/{uid}/ownenv/demo/expose.secret"
    secret_hex = secrets.token_hex(16)
    ch_server = f"""\
import os, socket, struct
sock = {ch_vsock!r}
want = bytes.fromhex({secret_hex!r})
os.makedirs(os.path.dirname(sock), mode=0o700, exist_ok=True)
if os.path.exists(sock):
    os.unlink(sock)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock)
s.listen(8)
while True:
    c, _ = s.accept()
    buf = b""
    while b"\\n" not in buf:
        buf += c.recv(256)
    c.sendall(b"OK 7000\\n")
    hdr = b""
    while len(hdr) < 18:
        hdr += c.recv(18 - len(hdr))
    assert hdr[:16] == want
    req = b""
    while b"\\r\\n\\r\\n" not in req:
        req += c.recv(4096)
    body = b"vsock-confined-ok\\n"
    c.sendall(
        f"HTTP/1.1 200 OK\\r\\nContent-Length: {{len(body)}}\\r\\nConnection: close\\r\\n\\r\\n".encode() + body
    )
    c.close()
"""
    sh(
        vm, vm_name,
        f"systemctl stop {BACKEND_UNIT} && rm -f {BACKEND_SOCK}\n"
        f"loginctl enable-linger {config.GUEST_USER}\n"
        f"systemctl start user@{uid}.service\n"
        f"install -d -o {uid} -g {uid} -m 0700 {ch_rundir} /run/user/{uid}/ownenv/demo\n"
        f"printf '%s\\n' {shlex.quote(secret_hex)} > {secret_file}\n"
        f"chmod 0600 {secret_file} && chown {uid}:{uid} {secret_file}",
    )
    user_env = f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
    sh(
        vm, vm_name,
        f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=ch-vsock-sim "
        f"--service-type=simple -- python3 -c {shlex.quote(ch_server)}",
    )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and sh(vm, vm_name, f"[ -S {ch_vsock} ]", check=False).returncode != 0:
        time.sleep(0.1)
    assert sh(vm, vm_name, f"[ -S {ch_vsock} ]", check=False).returncode == 0

    prop_flags = " ".join(f"-p {shlex.quote(p)}" for p in _VSOCK_HARDENING)
    sh(
        vm, vm_name,
        f"{setpriv_prefix()} env {user_env} systemd-run --user --unit=proxy-vsock "
        f"--service-type=simple --expand-environment=no {prop_flags} -- "
        f"/usr/bin/env -i -- PYTHONDONTWRITEBYTECODE=1 /usr/bin/ownenv-vsock "
        f"--vsock-socket {ch_vsock} --expose-secret-file {secret_file} "
        f"--expose-vsock-port 7000 --expose {BACKEND_SOCK}:8000",
    )
    listen_check = (
        f"awk -v p={shlex.quote(BACKEND_SOCK)} '$4==\"00010000\" && $5==\"0001\" && $6==\"01\" && $8==p "
        f"{{f=1}} END {{exit !f}}' /proc/net/unix"
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and sh(vm, vm_name, listen_check, check=False).returncode != 0:
        time.sleep(0.1)
    assert sh(vm, vm_name, listen_check, check=False).returncode == 0

    vpid = sh(
        vm, vm_name,
        f"{setpriv_prefix()} env {user_env} systemctl --user show -p MainPID --value proxy-vsock",
    ).stdout.strip()
    vlabel = sh(vm, vm_name, f"cat /proc/{vpid}/attr/current").stdout.strip()
    assert vlabel in ("ownenv-vsock (enforce)", "ownenv-vsock//&unconfined (enforce)"), vlabel

    # End-to-end HTTPS: confined ownenv-proxy -> confined ownenv-vsock -> simulated CH vsock.
    body = sh(
        vm, vm_name,
        f"{setpriv_prefix()} curl -fsS --noproxy '*' --cacert {CERT_COPY} "
        f"--resolve {HOST}:443:127.1.0.1 https://{HOST}/",
    ).stdout.strip()
    assert body == "vsock-confined-ok", f"unexpected response through confined proxy+vsock: {body!r}"

    assert not _proxy_apparmor_denials(vm, vm_name)
    vsock_denials = sh(
        vm, vm_name,
        "dmesg 2>/dev/null | grep -E 'apparmor=\"DENIED\".*profile=\"ownenv-vsock' || true",
        check=False,
    ).stdout.strip()
    assert not vsock_denials, f"unexpected ownenv-vsock AppArmor denials:\n{vsock_denials}"
    sh(vm, vm_name, f"{setpriv_prefix()} env {user_env} systemctl --user stop proxy-vsock ch-vsock-sim")
