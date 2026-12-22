"""Host-side agent wire-protocol tests against an in-process unix socket mock."""
from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from ownenv.vmm import chagent  # noqa: E402


class _Mock:
    """A unix-socket server that answers one request per connection.

    `handler(conn, reader, req)` runs after the CONNECT handshake with the
    parsed request header; it writes whatever reply the test wants.
    """

    def __init__(self, handler):
        self.path = str(Path(tempfile.mkdtemp(prefix="ownenv-mock-")) / "s")
        self.handler = handler
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen(8)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        f = conn.makefile("rb")
        connect = f.readline()
        assert connect.startswith(b"CONNECT "), connect
        conn.sendall(b"OK 0\n")
        header = f.readline()
        req = json.loads(header) if header else {}
        try:
            self.handler(conn, f, req)
        finally:
            conn.close()

    def agent(self) -> chagent.Agent:
        return chagent.Agent(self.path, port=9000, timeout=5.0)

    def close(self):
        self.sock.close()


def test_exec_roundtrip():
    def handler(conn, f, req):
        assert req["op"] == "exec" and req["argv"] == ["echo", "hi"]
        body = b"hi\n"
        conn.sendall(json.dumps({"exit": 0, "len": len(body)}).encode() + b"\n" + body)
    m = _Mock(handler)
    try:
        code, out = m.agent().exec(["echo", "hi"])
        assert code == 0 and out == b"hi\n", (code, out)
    finally:
        m.close()


def test_ping_needs_nothing_on_path():
    """Readiness must not depend on the agent's PATH holding coreutils.

    The bootstrap agent a build's seed starts on NixOS execs with systemd's FHS
    default PATH, where only /bin/sh exists. A ping of `true` failed there with
    the agent up, and the build timed out waiting for it.
    """
    def handler(conn, f, req):
        argv = req["argv"]
        if argv[0].startswith("/") and Path(argv[0]).name == "sh":
            conn.sendall(json.dumps({"exit": 0, "len": 0}).encode() + b"\n")
        else:
            conn.sendall(json.dumps({"error": "No such file or directory (os error 2)"})
                         .encode() + b"\n")
    m = _Mock(handler)
    try:
        assert m.agent().ping(), "ping must use an absolute /bin/sh, not a PATH lookup"
    finally:
        m.close()


def test_exec_stream_frames():
    def handler(conn, f, req):
        assert req["op"] == "exec_stream"
        for chunk in (b"abc", b"de"):
            conn.sendall(json.dumps({"out": len(chunk)}).encode() + b"\n" + chunk)
        conn.sendall(json.dumps({"exit": 7}).encode() + b"\n")
    m = _Mock(handler)
    try:
        seen = bytearray()
        code = m.agent().exec_stream(["x"], on_output=seen.extend)
        assert code == 7 and bytes(seen) == b"abcde", (code, bytes(seen))
    finally:
        m.close()


def test_exec_stream_spawn_failure_returns_127():
    def handler(conn, f, req):
        conn.sendall(json.dumps({"exit": 127, "error": "No such file"}).encode() + b"\n")
    m = _Mock(handler)
    try:
        seen = bytearray()
        code = m.agent().exec_stream(["/no/such"], on_output=seen.extend)
        assert code == 127, code
        assert b"No such file" in bytes(seen), bytes(seen)
    finally:
        m.close()


def test_exec_stream_usage_error_raises():
    def handler(conn, f, req):
        conn.sendall(json.dumps({"error": "exec_stream: empty argv"}).encode() + b"\n")
    m = _Mock(handler)
    try:
        raised = False
        try:
            m.agent().exec_stream([], on_output=lambda c: None)
        except chagent.AgentError:
            raised = True
        assert raised, "an error frame with no exit must raise"
    finally:
        m.close()


def test_pull_roundtrip():
    def handler(conn, f, req):
        assert req["op"] == "pull" and req["path"] == "/etc/hostname"
        data = b"host\n"
        conn.sendall(json.dumps({"size": len(data)}).encode() + b"\n" + data)
    m = _Mock(handler)
    try:
        assert m.agent().pull("/etc/hostname") == b"host\n"
    finally:
        m.close()


def test_push_roundtrip():
    got = {}

    def handler(conn, f, req):
        assert req["op"] == "push"
        got["payload"] = f.read(req["size"])
        conn.sendall(json.dumps({"wrote": req["size"], "path": req["path"]}).encode() + b"\n")
    m = _Mock(handler)
    try:
        m.agent().push("/tmp/x", b"payload-bytes", mode=0o644)
        assert got["payload"] == b"payload-bytes", got
    finally:
        m.close()


def test_vsock_rule_parsing():
    from ownenv import vsock

    assert vsock.parse_forward("5001:127.0.0.1:8080") == vsock.ForwardRule(
        vsock_port=5001, target_host="127.0.0.1", target_port=8080,
    )
    assert vsock.parse_forward("5002:unix:/run/llama.sock") == vsock.ForwardRule(
        vsock_port=5002, target_unix="/run/llama.sock",
    )
    assert vsock.parse_expose("/run/user/1000/ownenv/p/expose/3000.sock:3000") == vsock.ExposeRule(
        unix_path="/run/user/1000/ownenv/p/expose/3000.sock", guest_port=3000,
    )


def test_pty_framed_exit_code_and_data(monkeypatch):
    import os
    import struct
    from ownenv.vmm import ch as vmm_ch

    seen_req = {}

    def handler(conn, f, req):
        seen_req.update(req)
        conn.sendall(b'{"pty":true,"framed":true}\n')
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_DATA, 6) + b"hello\n")
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_EXIT, 4) + struct.pack(">i", 42))

    m = _Mock(handler)
    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    try:
        backend = vmm_ch.CloudHypervisor()
        monkeypatch.setattr(backend, "_vsock", lambda name: Path(m.path))
        monkeypatch.setattr(vmm_ch.sys, "stdin", os.fdopen(r_in, "rb", buffering=0))
        monkeypatch.setattr(vmm_ch.sys, "stdout", os.fdopen(w_out, "wb", buffering=0))
        monkeypatch.setattr(vmm_ch.termios, "tcgetattr", lambda fd: [0])
        monkeypatch.setattr(vmm_ch.termios, "tcsetattr", lambda fd, when, attr: None)
        monkeypatch.setattr(vmm_ch.tty, "setraw", lambda fd: None)
        monkeypatch.setattr(vmm_ch, "_tty_size", lambda fd: (30, 120))

        rc = backend._pty_relay("demo", ["false"], {"K": "V"}, "/workspace")
        assert rc == 42
        assert seen_req["framed"] is True
        assert (seen_req["rows"], seen_req["cols"]) == (30, 120)
        assert os.read(r_out, 64) == b"hello\n"
    finally:
        os.close(w_in)
        os.close(r_out)
        m.close()
