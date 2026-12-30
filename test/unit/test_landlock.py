"""Unit tests for Landlock self-sandboxing (`ownenv.landlock` and `ownenv.vsock`)."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ownenv import egress, landlock, vsock

_SRC_DIR = str(Path(landlock.__file__).resolve().parent.parent)


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{_SRC_DIR}:{existing}" if existing else _SRC_DIR
    return env


def test_restrict_validates_tcp_ports():
    for bad in (0, -1, 65536, True, False, "80"):
        with pytest.raises(ValueError, match="invalid TCP port"):
            landlock.restrict(tcp_connect_ports=[bad])


def test_restrict_degrades_gracefully_when_unavailable(monkeypatch, caplog):
    monkeypatch.setattr(landlock, "abi_version", lambda: None)
    with caplog.at_level("WARNING", logger="ownenv.landlock"):
        assert landlock.restrict(tcp_connect_ports=[8080]) is None
    assert "landlock unavailable" in caplog.text


def test_abi_bitmasks_and_ruleset_packing():
    assert landlock._handled_fs_for_abi(1) == (1 << 13) - 1
    assert landlock._handled_fs_for_abi(2) == (1 << 14) - 1
    assert landlock._handled_fs_for_abi(3) == (1 << 15) - 1
    assert landlock._handled_fs_for_abi(4) == (1 << 15) - 1
    assert landlock._handled_fs_for_abi(5) == (1 << 16) - 1
    assert landlock._handled_fs_for_abi(8) == (1 << 16) - 1

    assert len(landlock._pack_ruleset_attr(1, 0x1, 0, 0)) == 8
    assert len(landlock._pack_ruleset_attr(3, 0x1, 0, 0)) == 8
    assert len(landlock._pack_ruleset_attr(4, 0x1, 0x3, 0)) == 16
    assert len(landlock._pack_ruleset_attr(5, 0x1, 0x3, 0)) == 16
    assert len(landlock._pack_ruleset_attr(6, 0x1, 0x3, 0x3)) == 24
    assert len(landlock._pack_ruleset_attr(8, 0x1, 0x3, 0x3)) == 24


def test_restrict_abi_gating_and_tsync_fallback(monkeypatch):
    def run_mock(abi: int, *, tsync_err: int = 0) -> list[tuple]:
        calls: list[tuple] = []
        rfd, wfd = os.pipe()
        os.close(wfd)

        class _FakeLibc:
            def prctl(self, *args):
                calls.append(("prctl", args))
                return 0

            def syscall(self, nr, *args):
                num = nr.value
                if num == landlock._SYS_LANDLOCK_CREATE_RULESET:
                    size = args[1].value
                    calls.append(("create", size, args[0].value))
                    return rfd
                if num == landlock._SYS_LANDLOCK_ADD_RULE:
                    rule_type = args[1].value
                    calls.append(("add", rule_type, args[2].value))
                    return 0
                if num == landlock._SYS_LANDLOCK_RESTRICT_SELF:
                    flags = args[1].value
                    calls.append(("restrict", flags))
                    if flags == landlock.LANDLOCK_RESTRICT_SELF_TSYNC and tsync_err:
                        ctypes.set_errno(tsync_err)
                        return -1
                    return 0
                raise AssertionError(f"unexpected syscall {num}")

        monkeypatch.setattr(landlock, "abi_version", lambda: abi)
        monkeypatch.setattr(landlock, "_get_libc", lambda: _FakeLibc())
        got = landlock.restrict(tcp_connect_ports=[8080])
        assert got == abi
        return calls

    c1 = run_mock(1)
    assert c1[0][:2] == ("create", 8)
    assert not any(c[0] == "add" for c in c1)
    assert ("restrict", 0) in c1

    c4 = run_mock(4)
    assert c4[0][:2] == ("create", 16)
    assert any(c[0] == "add" and c[1] == landlock.LANDLOCK_RULE_NET_PORT for c in c4)
    assert ("restrict", 0) in c4

    c6 = run_mock(6)
    assert c6[0][:2] == ("create", 24)
    assert ("restrict", 0) in c6

    c8 = run_mock(8)
    assert ("restrict", landlock.LANDLOCK_RESTRICT_SELF_TSYNC) in c8
    assert ("restrict", 0) not in c8

    # EINVAL on TSYNC falls back to flags=0.
    c8_fb = run_mock(8, tsync_err=errno.EINVAL)
    assert [c for c in c8_fb if c[0] == "restrict"] == [
        ("restrict", landlock.LANDLOCK_RESTRICT_SELF_TSYNC),
        ("restrict", 0),
    ]

    # Non-EINVAL errors on restrict_self fail closed without retrying.
    with pytest.raises(PermissionError):
        run_mock(8, tsync_err=errno.EPERM)


def test_vsock_parse_forward_ipv6_and_port_validation():
    assert vsock.parse_forward("1:[::1]:8080") == vsock.ForwardRule(
        vsock_port=1, target_host="::1", target_port=8080,
    )
    assert vsock.parse_forward("1:::1:8080") == vsock.ForwardRule(
        vsock_port=1, target_host="::1", target_port=8080,
    )
    assert vsock._is_ip_literal("127.0.0.1")
    assert vsock._is_ip_literal("::1")
    assert not vsock._is_ip_literal("[::1]")
    assert not vsock._is_ip_literal("localhost")

    for bad in (
        "1:127.0.0.1:0",
        "1:127.0.0.1:65536",
        "1:[::1:8080",
        "1:::1]:8080",
        "1:[]:8080",
    ):
        with pytest.raises(ValueError):
            vsock.parse_forward(bad)


def test_restrict_enforces_fs_tcp_and_ipc_scopes(tmp_path):
    abi = landlock.abi_version()
    if abi is None:
        pytest.skip("Landlock is not enabled in this kernel")

    allowed_file = tmp_path / "allowed.txt"
    secret_file = tmp_path / "secret.txt"
    allowed_file.write_text("ok")
    secret_file.write_text("top-secret")

    tcp_allow = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_allow.bind(("127.0.0.1", 0))
    tcp_allow.listen(4)
    p_allow = tcp_allow.getsockname()[1]

    tcp_deny = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_deny.bind(("127.0.0.1", 0))
    tcp_deny.listen(4)
    p_deny = tcp_deny.getsockname()[1]

    abstract_name = f"\0ownenv-landlock-test-{os.getpid()}-{secrets.token_hex(4)}"
    abs_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abs_srv.bind(abstract_name)
    abs_srv.listen(4)

    probe_code = """
import errno, json, os, socket, sys
from ownenv import landlock

cfg = json.loads(sys.argv[1])
abi = landlock.restrict(
    read_only_files=[cfg["allowed_file"], cfg["missing_file"]],
    tcp_connect_ports=[cfg["p_allow"]],
)

def check(fn):
    try:
        fn()
        return "OK"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))

results = {
    "abi": abi,
    "read_allowed": check(lambda: open(cfg["allowed_file"]).read()),
    "write_allowed": check(lambda: open(cfg["allowed_file"], "a").write("x")),
    "read_secret": check(lambda: open(cfg["secret_file"]).read()),
    "unlink_allowed": check(lambda: os.unlink(cfg["allowed_file"])),
    "unix_bind": check(lambda: socket.socket(socket.AF_UNIX).bind(cfg["new_sock"])),
    "tcp_allow": check(lambda: socket.socket(socket.AF_INET).connect(("127.0.0.1", cfg["p_allow"]))),
    "tcp_deny": check(lambda: socket.socket(socket.AF_INET).connect(("127.0.0.1", cfg["p_deny"]))),
    "tcp_bind": check(lambda: socket.socket(socket.AF_INET).bind(("127.0.0.1", 0))),
    "signal_parent": check(lambda: os.kill(os.getppid(), 0)),
    "abstract_connect": check(lambda: socket.socket(socket.AF_UNIX).connect(cfg["abstract_name"])),
}
print(json.dumps(results))
"""
    cfg = {
        "allowed_file": str(allowed_file),
        "missing_file": str(tmp_path / "does-not-exist"),
        "secret_file": str(secret_file),
        "new_sock": str(tmp_path / "new.sock"),
        "p_allow": p_allow,
        "p_deny": p_deny,
        "abstract_name": abstract_name,
    }
    try:
        r = subprocess.run(
            [sys.executable, "-c", probe_code, json.dumps(cfg)],
            env=_child_env(), capture_output=True, text=True, timeout=10,
        )
        assert r.returncode == 0, f"probe failed:\nstdout={r.stdout}\nstderr={r.stderr}"
        res = json.loads(r.stdout)
        assert res["abi"] == abi
        assert res["read_allowed"] == "OK"
        assert res["write_allowed"] == "EACCES"
        assert res["read_secret"] == "EACCES"
        assert res["unlink_allowed"] == "EACCES"
        assert res["unix_bind"] == "EACCES"
        if abi >= 4:
            assert res["tcp_allow"] == "OK"
            assert res["tcp_deny"] == "EACCES"
            assert res["tcp_bind"] == "EACCES"
        if abi >= 6:
            assert res["signal_parent"] == "EPERM"
            assert res["abstract_connect"] == "EPERM"
    finally:
        tcp_allow.close()
        tcp_deny.close()
        abs_srv.close()


def test_restrict_zero_tcp_ports_blocks_all_tcp_and_enforces_ipv6():
    abi = landlock.abi_version()
    if abi is None or abi < 4:
        pytest.skip("Landlock ABI >= 4 is required for TCP port rules")

    t4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t4.bind(("127.0.0.1", 0))
    t4.listen(4)
    p4 = t4.getsockname()[1]

    t6_allow = t6_deny = None
    try:
        t6_allow = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        t6_allow.bind(("::1", 0))
        t6_allow.listen(4)
        t6_deny = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        t6_deny.bind(("::1", 0))
        t6_deny.listen(4)
    except OSError:
        for s in (t6_allow, t6_deny):
            if s is not None:
                s.close()
        t6_allow = t6_deny = None

    try:
        # Empty tcp_connect_ports denies every TCP connect.
        zero_code = (
            "import errno, socket, sys\n"
            "from ownenv import landlock\n"
            "landlock.restrict(tcp_connect_ports=())\n"
            "try:\n"
            "    socket.socket(socket.AF_INET).connect(('127.0.0.1', int(sys.argv[1])))\n"
            "except OSError as e:\n"
            "    assert e.errno == errno.EACCES, e\n"
            "else:\n"
            "    raise AssertionError('expected EACCES')\n"
        )
        r = subprocess.run(
            [sys.executable, "-c", zero_code, str(p4)],
            env=_child_env(), capture_output=True, text=True, timeout=10,
        )
        assert r.returncode == 0, r.stderr

        # IPv6 loopback obeys exact TCP port pinning as well.
        if t6_allow is not None and t6_deny is not None:
            p6_allow = t6_allow.getsockname()[1]
            p6_deny = t6_deny.getsockname()[1]
            v6_code = (
                "import errno, socket, sys\n"
                "from ownenv import landlock\n"
                "p_ok, p_no = int(sys.argv[1]), int(sys.argv[2])\n"
                "landlock.restrict(tcp_connect_ports=[p_ok])\n"
                "s = socket.socket(socket.AF_INET6)\n"
                "s.connect(('::1', p_ok))\n"
                "s.close()\n"
                "try:\n"
                "    socket.socket(socket.AF_INET6).connect(('::1', p_no))\n"
                "except OSError as e:\n"
                "    assert e.errno == errno.EACCES, e\n"
                "else:\n"
                "    raise AssertionError('expected EACCES')\n"
            )
            r = subprocess.run(
                [sys.executable, "-c", v6_code, str(p6_allow), str(p6_deny)],
                env=_child_env(), capture_output=True, text=True, timeout=10,
            )
            assert r.returncode == 0, r.stderr
    finally:
        t4.close()
        if t6_allow is not None:
            t6_allow.close()
        if t6_deny is not None:
            t6_deny.close()


def test_vsock_serve_runs_under_landlock_and_exits_cleanly(tmp_path):
    abi = landlock.abi_version()
    if abi is None:
        pytest.skip("Landlock is not enabled in this kernel")

    secret_hex = secrets.token_hex(16)
    want_secret = bytes.fromhex(secret_hex)
    secret_file = tmp_path / "expose.secret"
    secret_file.write_text(secret_hex + "\n")

    ch_vsock = tmp_path / "vsock"
    custom_unix = tmp_path / "custom.sock"
    expose_sock = tmp_path / "expose-8000.sock"

    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(8)
    tcp_port = tcp_srv.getsockname()[1]

    tcp6_srv = None
    tcp6_port = None
    try:
        tcp6_srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        tcp6_srv.bind(("::1", 0))
        tcp6_srv.listen(8)
        tcp6_port = tcp6_srv.getsockname()[1]
    except OSError:
        if tcp6_srv is not None:
            tcp6_srv.close()
        tcp6_srv = None

    unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix_srv.bind(str(custom_unix))
    unix_srv.listen(8)

    ch_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ch_srv.bind(str(ch_vsock))
    ch_srv.listen(8)

    stop = threading.Event()

    def serve_static(srv: socket.socket, payload: bytes) -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.sendall(payload)
            conn.close()

    def serve_ch() -> None:
        ch_srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = ch_srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(256)
                if not chunk:
                    break
                buf += chunk
            if buf.startswith(b"CONNECT 7000\n"):
                conn.sendall(b"OK 7000\n")
                hdr = b""
                while len(hdr) < 18:
                    chunk = conn.recv(18 - len(hdr))
                    if not chunk:
                        break
                    hdr += chunk
                if hdr[:16] == want_secret:
                    (gport,) = struct.unpack(">H", hdr[16:18])
                    conn.sendall(f"expose-ok:{gport}\n".encode())
            conn.close()

    threads = [
        threading.Thread(target=serve_static, args=(tcp_srv, b"tcp-ok\n"), daemon=True),
        threading.Thread(target=serve_static, args=(unix_srv, b"unix-ok\n"), daemon=True),
        threading.Thread(target=serve_ch, daemon=True),
    ]
    if tcp6_srv is not None:
        threads.append(threading.Thread(target=serve_static, args=(tcp6_srv, b"tcp6-ok\n"), daemon=True))
    for t in threads:
        t.start()

    fwd_ip = Path(f"{ch_vsock}_1100001")
    fwd_host = Path(f"{ch_vsock}_1100002")
    fwd_unix = Path(f"{ch_vsock}_1100003")
    fwd_ip6 = Path(f"{ch_vsock}_1100004")

    cmd = [
        sys.executable, "-m", "ownenv.vsock",
        "--vsock-socket", str(ch_vsock),
        "--forward", f"1100001:127.0.0.1:{tcp_port}",
        "--forward", f"1100002:localhost:{tcp_port}",
        "--forward", f"1100003:unix:{custom_unix}",
        "--expose-secret-file", str(secret_file),
        "--expose-vsock-port", "7000",
        "--expose", f"{expose_sock}:8000",
    ]
    expected = [fwd_ip, fwd_host, fwd_unix, expose_sock]
    want_ports = [tcp_port]
    if tcp6_port is not None:
        cmd += ["--forward", f"1100004:[::1]:{tcp6_port}"]
        expected.append(fwd_ip6)
        want_ports.append(tcp6_port)

    proc = subprocess.Popen(
        cmd, env=_child_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                _, err = proc.communicate(timeout=2)
                raise AssertionError(f"ownenv.vsock exited early ({proc.returncode}):\n{err}")
            if egress._unix_sockets_listening(expected):
                break
            time.sleep(0.05)
        assert egress._unix_sockets_listening(expected)

        def read_unix(sock_path: Path) -> str:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(3.0)
                s.connect(str(sock_path))
                return s.recv(64).decode().strip()

        assert read_unix(fwd_ip) == "tcp-ok"
        assert read_unix(fwd_host) == "tcp-ok"
        assert read_unix(fwd_unix) == "unix-ok"
        assert read_unix(expose_sock) == "expose-ok:8000"
        if tcp6_port is not None:
            assert read_unix(fwd_ip6) == "tcp6-ok"

        proc.send_signal(signal.SIGTERM)
        _, stderr = proc.communicate(timeout=5)
        assert proc.returncode == 0, f"expected clean SIGTERM exit, got {proc.returncode}:\n{stderr}"
        assert f"landlock active (ABI v{abi}, tcp_connect_ports={sorted(set(want_ports))})" in stderr
        assert "Unable to clean up" not in stderr, stderr
        assert "PermissionError" not in stderr, stderr
        # Landlock intentionally drops REMOVE_FILE after binding, so sockets remain for egress.py to unlink.
        assert fwd_ip.exists()
    finally:
        stop.set()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for s in (tcp_srv, unix_srv, ch_srv, tcp6_srv):
            if s is not None:
                s.close()
