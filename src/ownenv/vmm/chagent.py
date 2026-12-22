"""Host client for `ownenv-guest agent` over Cloud Hypervisor's hybrid vsock.

Protocol (one op per connection after `CONNECT <port>\\n` / `OK ...\\n`):
  request: JSON header line + optional raw payload (`push`)
  reply:   JSON header line + optional raw payload (`exec`/`pull`), or framed
           `{"out":N}` chunks followed by `{"exit":C}` (`exec_stream`).

Access control is DAC on the 0700 host vsock socket directory.
"""

from __future__ import annotations

import json
import socket
import time

AGENT_PORT = 9000


class AgentError(Exception):
    """Raised when the guest agent is unreachable or returns an error."""


def _dial(sockpath: str, port: int, timeout: float) -> socket.socket:
    """Open a hybrid-vsock channel to guest PORT."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sockpath)
    except OSError as exc:
        s.close()
        raise AgentError(f"cannot reach the VM's vsock socket {sockpath}: {exc}") from None
    s.sendall(b"CONNECT %d\n" % port)
    line = b""
    while not line.endswith(b"\n"):
        ch = s.recv(1)
        if not ch:
            s.close()
            raise AgentError(
                f"no CONNECT reply from the guest agent on vsock port {port} "
                f"(is ownenv-ch-agent running in the guest?); got {line!r}"
            )
        line += ch
    if not line.startswith(b"OK"):
        s.close()
        raise AgentError(f"guest refused CONNECT on port {port}: {line!r}")
    return s


def _recv_header(f) -> dict:
    line = f.readline()
    if not line:
        raise AgentError("guest agent closed the connection without a reply")
    try:
        return json.loads(line)
    except json.JSONDecodeError as exc:
        raise AgentError(f"malformed reply from guest agent: {line!r} ({exc})") from None


def _recv_exact(f, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            raise AgentError(f"guest agent sent {len(buf)} of {n} payload bytes then closed")
        buf += chunk
    return bytes(buf)


class Agent:
    """Stateless client for one VM's guest agent."""

    def __init__(self, sockpath: str, port: int = AGENT_PORT, timeout: float = 30.0):
        self.sockpath = sockpath
        self.port = port
        self.timeout = timeout

    def ping(self, timeout: float = 2.0) -> bool:
        # Use /bin/sh rather than `true`: minimal bootstrap environments (e.g. NixOS)
        # only guarantee /bin/sh on the unit's default PATH.
        try:
            exit_code, _ = self.exec(["/bin/sh", "-c", ":"], timeout=timeout)
            return exit_code == 0
        except (AgentError, OSError):
            return False

    def exec(
        self,
        argv: list[str],
        *,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> tuple[int, bytes]:
        hdr: dict = {"op": "exec", "argv": argv}
        if env:
            hdr["env"] = env
        if cwd:
            hdr["cwd"] = cwd
        reply, body = self._round_trip(hdr, timeout=timeout)
        if "error" in reply:
            raise AgentError(f"guest exec failed: {reply['error']}")
        return int(reply.get("exit", -1)), body

    def exec_stream(
        self,
        argv: list[str],
        *,
        on_output,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> int:
        hdr: dict = {"op": "exec_stream", "argv": argv}
        if env:
            hdr["env"] = env
        if cwd:
            hdr["cwd"] = cwd
        s = _dial(self.sockpath, self.port, self.timeout)
        s.settimeout(timeout)
        try:
            s.sendall(json.dumps(hdr).encode() + b"\n")
            s.shutdown(socket.SHUT_WR)
            f = s.makefile("rb")
            while True:
                reply = _recv_header(f)
                if "exit" in reply:
                    if "error" in reply:
                        on_output(f"exec_stream: {reply['error']}\n".encode())
                    return int(reply["exit"])
                if "out" in reply:
                    n = int(reply["out"])
                    on_output(_recv_exact(f, n) if n else b"")
                    continue
                if "error" in reply:
                    raise AgentError(f"guest exec_stream failed: {reply['error']}")
                raise AgentError(f"unexpected exec_stream frame: {reply!r}")
        finally:
            s.close()

    def push(self, dest: str, content: bytes, mode: int = 0o644) -> None:
        hdr = {"op": "push", "path": dest, "size": len(content), "mode": mode}
        reply, _ = self._round_trip(hdr, payload=content)
        if "error" in reply:
            raise AgentError(f"guest push to {dest} failed: {reply['error']}")

    def pull(self, path: str) -> bytes:
        reply, body = self._round_trip({"op": "pull", "path": path})
        if "error" in reply:
            raise AgentError(f"guest pull of {path} failed: {reply['error']}")
        return body

    def _round_trip(
        self,
        header: dict,
        *,
        payload: bytes = b"",
        timeout: float | None = None,
    ) -> tuple[dict, bytes]:
        s = _dial(self.sockpath, self.port, timeout or self.timeout)
        try:
            s.sendall(json.dumps(header).encode() + b"\n" + payload)
            if header.get("op") in ("exec", "pull"):
                s.shutdown(socket.SHUT_WR)
            f = s.makefile("rb")
            reply = _recv_header(f)
            size = int(reply.get("len", reply.get("size", 0)))
            body = _recv_exact(f, size) if size else b""
            return reply, body
        finally:
            s.close()


def wait_ready(sockpath: str, port: int = AGENT_PORT, timeout: int = 90) -> Agent:
    """Poll until the guest agent answers and return a bound client."""
    agent = Agent(sockpath, port)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if agent.ping():
            return agent
        time.sleep(1)
    raise AgentError(
        f"guest agent on vsock {port} ({sockpath}) did not answer within {timeout}s; "
        f"check the VM's serial log"
    )
