"""Track interactive shells attached to a session.

Shells run outside the session's systemd cgroup so closing a terminal does not
stop the VM. Each shell writes its PID and /proc start time into the session's
RuntimeDirectory; readers verify both so SIGKILLed or recycled PIDs are ignored.
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

from .config import runtime_dir


def proc_starttime(pid: int) -> str:
    """Field 22 of /proc/<pid>/stat (boot-relative start time), or "" if gone."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        # Parse from the last ')' because comm (field 2) may contain spaces or ')'.
        return stat[stat.rindex(")") + 1:].split()[19]
    except (OSError, ValueError, IndexError):
        return ""


def attached(name: str) -> list[tuple[int, str]]:
    """Return (pid, cwd) for every live shell attached to NAME, oldest first."""
    live: list[tuple[int, int, str]] = []
    for path in runtime_dir(name).glob("shell.*"):
        try:
            pid = int(path.name.split(".", 1)[1])
            started, cwd = (path.read_text().splitlines() + [""])[:2]
        except (OSError, ValueError):
            continue
        if started and proc_starttime(pid) == started:
            live.append((int(started), pid, cwd))
    return [(pid, cwd) for _, pid, cwd in sorted(live)]


@contextlib.contextmanager
def registered(project: str):
    """Register the current process as an attached shell for PROJECT."""
    path = runtime_dir(project) / f"shell.{os.getpid()}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{proc_starttime(os.getpid())}\n{Path.cwd()}\n")
    except OSError as exc:
        print(f"ownenv: could not record this shell: {exc}", file=sys.stderr)
        path = None
    try:
        yield
    finally:
        if path is not None:
            path.unlink(missing_ok=True)
