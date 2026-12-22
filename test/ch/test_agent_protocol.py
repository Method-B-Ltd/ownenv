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


def _run_pty(monkeypatch, handler, *, argv=("bash",), env=None, size=(24, 80)):
    import os
    from ownenv.vmm import ch as vmm_ch

    m = _Mock(handler)
    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    logged = []
    try:
        backend = vmm_ch.CloudHypervisor()
        monkeypatch.setattr(backend, "_vsock", lambda name: Path(m.path))
        monkeypatch.setattr(vmm_ch.sys, "stdin", os.fdopen(r_in, "rb", buffering=0))
        monkeypatch.setattr(vmm_ch.sys, "stdout", os.fdopen(w_out, "wb", buffering=0))
        monkeypatch.setattr(vmm_ch.termios, "tcgetattr", lambda fd: [0])
        monkeypatch.setattr(vmm_ch.termios, "tcsetattr", lambda fd, when, attr: None)
        monkeypatch.setattr(vmm_ch.tty, "setraw", lambda fd: None)
        monkeypatch.setattr(vmm_ch, "_tty_size", lambda fd: size)
        monkeypatch.setattr(vmm_ch.syslog, "syslog", lambda prio, msg: logged.append(msg))

        rc = backend._pty_relay("demo", list(argv), env or {}, "/workspace")
        vmm_ch.sys.stdout.close()
        out = os.read(r_out, 4096)
        return rc, out, logged
    finally:
        os.close(w_in)
        os.close(r_out)
        m.close()


def test_pty_framed_exit_code_and_data(monkeypatch):
    import struct
    from ownenv.vmm import ch as vmm_ch

    seen_req = {}

    def handler(conn, f, req):
        seen_req.update(req)
        conn.sendall(b'{"pty":true,"framed":true}\n')
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_DATA, 6) + b"hello\n")
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_EXIT, 4) + struct.pack(">i", 42))

    rc, out, logged = _run_pty(monkeypatch, handler, argv=["false"], env={"K": "V"}, size=(30, 120))
    assert rc == 42 and out == b"hello\n" and logged == []
    assert seen_req["framed"] is True
    assert (seen_req["rows"], seen_req["cols"]) == (30, 120)


def test_pty_unexpected_eof_logs_and_returns_nonzero(monkeypatch, capsys):
    from ownenv.vmm import ch as vmm_ch

    def handler(conn, f, req):
        conn.sendall(b'{"pty":true,"framed":true}\n')
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_DATA, 3) + b"hey")
        # Close without PTY_EXIT to simulate guest agent crash/restart.

    rc, out, logged = _run_pty(monkeypatch, handler)
    assert rc == 1 and out == b"hey"
    err = capsys.readouterr().err
    assert "PTY disconnected unexpectedly" in err
    assert "vsock EOF from guest agent" in err
    assert len(logged) == 1 and "vsock EOF from guest agent" in logged[0]


def test_pty_mid_frame_eof_logs_truncated_counts(monkeypatch, capsys):
    from ownenv.vmm import ch as vmm_ch

    def handler(conn, f, req):
        conn.sendall(b'{"pty":true,"framed":true}\n')
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_DATA, 10) + b"abc")

    rc, _out, logged = _run_pty(monkeypatch, handler)
    assert rc == 1
    assert "3/10 bytes" in capsys.readouterr().err
    assert len(logged) == 1 and "3/10 bytes" in logged[0]


def test_write_all_fd_handles_short_writes_and_eagain(monkeypatch):
    from ownenv.vmm import ch as vmm_ch

    chunks = []
    calls = {"n": 0}

    def fake_write(fd, view):
        calls["n"] += 1
        if calls["n"] == 2:
            raise BlockingIOError()
        piece = bytes(view[:3])
        chunks.append(piece)
        return len(piece)

    monkeypatch.setattr(vmm_ch.os, "write", fake_write)
    monkeypatch.setattr(vmm_ch.select, "select", lambda r, w, x: ([], w, []))
    vmm_ch._write_all_fd(1, b"abcdefgh")
    assert b"".join(chunks) == b"abcdefgh"


def test_stop_falls_back_to_acpi_power_button(monkeypatch, capsys):
    from ownenv.vmm import ch as vmm_ch

    backend = vmm_ch.CloudHypervisor()
    api_calls = []
    active = {"vm": True}

    def fake_exec(self, argv, **kw):
        raise chagent.AgentError("agent restarting")

    def fake_api(name, method, endpoint, body=None, timeout=10):
        api_calls.append((name, method, endpoint))
        active["vm"] = False
        return None

    monkeypatch.setattr(chagent.Agent, "exec", fake_exec)
    monkeypatch.setattr(backend, "_unit_active", lambda unit: active["vm"])
    monkeypatch.setattr(backend, "_api_request", fake_api)
    monkeypatch.setattr(backend, "_stop_unit", lambda unit: None)
    monkeypatch.setattr(backend, "_clean_sockets", lambda name: None)
    monkeypatch.setattr(backend, "_load_spec", lambda name: None)

    backend.stop("demo", grace=2)
    assert api_calls == [("demo", "PUT", "vm.power-button")]
    err = capsys.readouterr().err
    assert "guest poweroff via agent failed" in err
    assert "ACPI power button" in err

    # Non-zero exit code from `systemctl poweroff` must also trigger the fallback.
    api_calls.clear()
    active["vm"] = True
    monkeypatch.setattr(chagent.Agent, "exec", lambda self, argv, **kw: (1, b"Failed to connect to bus\n"))
    backend.stop("demo", grace=2)
    assert api_calls == [("demo", "PUT", "vm.power-button")]
    err = capsys.readouterr().err
    assert "systemctl poweroff exited 1: Failed to connect to bus" in err


def test_title_prefixer_rewrites_osc_0_and_2_across_chunks():
    from ownenv.vmm.ch import _TitlePrefixer

    p = _TitlePrefixer("proj")
    stream = (
        b"\x1b[32mgreen\x1b[0m"
        b"\x1b]0;user@proj: /workspace\x07"
        b"\x1b]2;vim\x1b\\"
        b"\x1b]0;\x07"
        b"\x1b]0;proj: already prefixed\x07"
        b"\x1b]8;;https://example.com\x07link\x1b]8;;\x07"
    )
    # Feed 1 byte at a time to exercise every chunk boundary.
    out = b"".join(p.feed(bytes([b])) for b in stream) + p.flush()
    assert out == (
        b"\x1b[32mgreen\x1b[0m"
        b"\x1b]0;proj: user@proj: /workspace\x07"
        b"\x1b]2;proj: vim\x1b\\"
        b"\x1b]0;proj\x07"
        b"\x1b]0;proj: already prefixed\x07"
        b"\x1b]8;;https://example.com\x07link\x1b]8;;\x07"
    )


def test_title_prefixer_handles_unterminated_and_oversized_titles():
    from ownenv.vmm.ch import MAX_TITLE_BYTES, _TitlePrefixer

    p = _TitlePrefixer("proj")
    # ESC followed by CSI inside a title aborts the title without dropping the CSI.
    assert p.feed(b"\x1b]0;half\x1b[31mred") + p.flush() == b"\x1b]0;half\x1b[31mred"

    big = b"x" * (MAX_TITLE_BYTES + 10)
    assert p.feed(b"\x1b]0;" + big + b"tail") + p.flush() == b"\x1b]0;proj: " + big + b"tail"


def test_pty_relay_pushes_prefixes_and_pops_terminal_title(monkeypatch):
    import struct
    from ownenv.vmm import ch as vmm_ch

    def handler(conn, f, req):
        conn.sendall(b'{"pty":true,"framed":true}\n')
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_DATA, 10) + b"\x1b]0;shell\x07")
        conn.sendall(vmm_ch.PTY_FRAME.pack(vmm_ch.PTY_EXIT, 4) + struct.pack(">i", 0))

    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(vmm_ch.os, "isatty", lambda fd: True)
    rc, out, _ = _run_pty(monkeypatch, handler)
    assert rc == 0
    assert out == b"\x1b[22;0t\x1b]0;demo\x07\x1b]0;demo: shell\x07\x1b[23;0t"


def test_attach_forwards_term_and_colorterm(monkeypatch, tmp_path):
    from ownenv import cli
    from ownenv.config import Project

    seen = {}

    class _FakeBackend:
        def shell(self, name, *, cwd, env, command=None, tty_requested=True):
            seen["env"] = dict(env)
            return 0

    monkeypatch.setattr(cli, "backend", lambda: _FakeBackend())
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLORTERM", "truecolor")
    cli._attach(Project(name="demo", roots=[tmp_path]), None)
    assert seen["env"]["TERM"] == "xterm-256color"
    assert seen["env"]["COLORTERM"] == "truecolor"

    monkeypatch.delenv("TERM")
    monkeypatch.delenv("COLORTERM")
    cli._attach(Project(name="demo", roots=[tmp_path]), None)
    assert "TERM" not in seen["env"] and "COLORTERM" not in seen["env"]
