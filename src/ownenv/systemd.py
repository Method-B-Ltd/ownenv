"""systemd unit helpers and process teardown."""

from __future__ import annotations

import os
import socket
import subprocess
import sys

SYSTEMCTL_TIMEOUT_S = 30


def session_unit(project: str) -> str:
    # Not systemd-escaped: project names are already valid instance names and
    # escaping '-' to '\x2d' hurts readability.
    return f"ownenv@{project}.service"


def systemctl(
    *args: str,
    check: bool = True,
    timeout: float | None = SYSTEMCTL_TIMEOUT_S,
) -> subprocess.CompletedProcess:
    """Run `systemctl --user ...` with a bounded timeout (returns rc 124 on timeout if check=False)."""
    try:
        return subprocess.run(
            ["systemctl", "--user", *args],
            text=True,
            capture_output=True,
            check=check,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        if check:
            raise
        return subprocess.CompletedProcess(
            args, returncode=124, stdout="", stderr=f"systemctl {' '.join(args)} timed out",
        )


def session_active(project: str) -> bool:
    return systemctl("is-active", session_unit(project), check=False).stdout.strip() == "active"


def proxy_unit() -> str:
    return f"ownenv-proxy@{os.environ.get('USER') or os.getlogin()}.service"


def _proxy_active(unit: str) -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def reload_proxy() -> subprocess.CompletedProcess | None:
    """Reload the user's reverse proxy if running, else None."""
    unit = proxy_unit()
    if not _proxy_active(unit):
        return None
    return subprocess.run(
        ["systemctl", "reload", "--no-ask-password", unit],
        capture_output=True, text=True, check=False,
    )


def ensure_proxy() -> subprocess.CompletedProcess:
    """Start the user's reverse proxy, or reload it if already active."""
    unit = proxy_unit()
    verb = "reload" if _proxy_active(unit) else "start"
    return subprocess.run(
        ["systemctl", verb, "--no-ask-password", unit],
        capture_output=True, text=True, check=False,
    )


def notify_ready(status: str) -> None:
    """Send READY=1 and STATUS over $NOTIFY_SOCKET (best-effort)."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(addr)
            sock.sendall(f"READY=1\nSTATUS={status}\n".encode())
    except OSError as exc:
        print(f"ownenv: could not notify systemd: {exc}", file=sys.stderr)


def stop_all(procs: list[subprocess.Popen], timeout: float = 10) -> None:
    """SIGTERM all processes concurrently, then SIGKILL stragglers after timeout."""
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
