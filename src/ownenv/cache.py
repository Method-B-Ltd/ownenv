"""Client-side checks, session environment, and status reporting for `ownenv-cache`."""

from __future__ import annotations

import os
import pwd
import shutil
import socket
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import access
from .config import ConfigError, LOG_DIR

ADDR = ("127.0.0.1", 3129)
UNIT = "ownenv-cache.service"
CACHE_USER = "ownenv-cache"
MEMBERS_PATH = "ownenv-cache-members.path"
GROUP = "ownenv"
CACHE_SHARE = Path("/usr/share/ownenv/cache")
INSTALLED_MARKER = CACHE_SHARE / "squid.conf"
HOSTS_FILE = Path("/var/lib/ownenv-cache/cacheable-hosts")
CLIENTS_DIR = Path("/var/lib/ownenv-cache/clients")
STORE = Path("/var/cache/ownenv-cache")
ACCESS_LOG = Path("/var/log/ownenv-cache/access.log")
HELPER = Path("/usr/libexec/ownenv/ownenv-cache-helper")
TOKEN_HEADER = "X-Ownenv-Cache-Token"
HEALTH_PATH = "/squid-internal-static/icons/SN.png"
GATE_TIMEOUT = 5.0

LISTENER_RULE = Path("/var/lib/ownenv-cache/listener-rule")
APPARMOR_ENABLED = Path("/sys/module/apparmor/parameters/enabled")
APPARMOR_DISABLE = Path("/etc/apparmor.d/disable/ownenv-cache")
APPARMOR_PARSER = "apparmor_parser"
CONTAINER_MARK = Path("/run/systemd/container")
PROFILE = "ownenv-cache"

NESTED = (
    "not used here: this ownenv runs inside an ownenv guest, and the outer session's "
    "cache serves its downloads"
)


def token_file(uid: int | None = None) -> Path:
    return CLIENTS_DIR / str(os.getuid() if uid is None else uid)


def read_token(uid: int | None = None) -> str:
    try:
        return token_file(uid).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return ""


def cache_uid() -> int | None:
    try:
        return pwd.getpwnam(CACHE_USER).pw_uid
    except KeyError:
        return None


def installed() -> bool:
    return INSTALLED_MARKER.is_file()


def session_env() -> dict[str, str]:
    """Environment variables passed to mitmdump for `cache_route.py`."""
    if why := setup_problem():
        raise ConfigError(f"the ownenv package cache: {why}")
    if (uid := cache_uid()) is None:
        raise ConfigError(
            f"the ownenv package cache: there is no {CACHE_USER} user, which "
            f"Squid runs as; reinstall: sudo apt install --reinstall ownenv-cache"
        )
    return {
        "OWNENV_CACHE": f"{ADDR[0]}:{ADDR[1]}",
        "OWNENV_CACHE_HOSTS": str(HOSTS_FILE),
        "OWNENV_CACHE_TOKEN_FILE": str(token_file()),
        "OWNENV_CACHE_UID": str(uid),
    }


def probe(token: str, timeout: float = 1.0) -> str:
    """Health-check Squid with TOKEN; returns "" on 200 OK or an error description."""
    authority = f"ownenv-cache:{ADDR[1]}"
    try:
        with socket.create_connection(ADDR, timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(
                f"HEAD http://{authority}{HEALTH_PATH} HTTP/1.1\r\nHost: {authority}\r\n"
                f"{TOKEN_HEADER}: {token}\r\nConnection: close\r\n\r\n".encode()
            )
            line = s.recv(256).split(b"\r\n", 1)[0].decode(errors="replace")
    except OSError as exc:
        return f"no answer on {ADDR[0]}:{ADDR[1]} ({exc.__class__.__name__})"
    if line.startswith("HTTP/1.1 200"):
        return ""
    return f"answered {line or 'nothing'}" + (" (token refused)" if " 403 " in line + " " else "")


def unit_state() -> dict[str, str]:
    keys = (
        "LoadState", "ActiveState", "SubState", "UnitFileState",
        "MainPID", "Result", "NRestarts",
    )
    if not shutil.which("systemctl"):
        return {}
    out = subprocess.run(
        ["systemctl", "show", UNIT, "-p", ",".join(keys)],
        capture_output=True, text=True,
    ).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def listener_rule(active: str) -> str:
    """Describe the nftables listener-cgroup rule state for `ownenv cache status`."""
    try:
        mode, _, why = LISTENER_RULE.read_text(encoding="utf-8").strip().partition(" ")
    except (OSError, UnicodeDecodeError):
        return f"unknown: {LISTENER_RULE} is missing: sudo systemctl restart {UNIT}"
    if mode in ("enforced", "closed") and active not in ("active", "reloading"):
        return (
            f"{UNIT} is down ({active or 'unknown'}): nothing answers on {ADDR[0]}:{ADDR[1]}, "
            f"and the nft rule resets every connection to it (a stand-in's too) until "
            f"{UNIT} starts"
        )
    if mode == "enforced":
        return f"only {UNIT}'s own Squid may answer on {ADDR[0]}:{ADDR[1]} (nft, by cgroup)"
    if mode == "closed":
        return f"every connection to {ADDR[0]}:{ADDR[1]} is reset until {UNIT} starts"
    return (
        f"NOT ENFORCED: {why or mode}. Any local user who binds {ADDR[0]}:{ADDR[1]} while "
        f"Squid is down gets the sessions' cache requests and tokens; sessions refuse a "
        f"listener that is not Squid's uid, but that check is not atomic. Needs cgroup v2 "
        f"and Linux >= 5.13"
    )


def members_watched() -> bool:
    if not shutil.which("systemctl"):
        return False
    return subprocess.run(["systemctl", "is-active", "--quiet", MEMBERS_PATH]).returncode == 0


def confinement(pid: str) -> str:
    """Return the kernel AppArmor label for PID."""
    if not pid or pid == "0":
        return "-"
    for attr in (f"/proc/{pid}/attr/apparmor/current", f"/proc/{pid}/attr/current"):
        try:
            return Path(attr).read_text().strip().rstrip("\0") or "-"
        except OSError:
            continue
    return "(unreadable)"


def apparmor_state(label: str) -> str:
    """Format Squid's AppArmor confinement status."""
    if label.split(" ", 1)[0].split("//", 1)[0] == PROFILE:
        mode = label.rsplit("(", 1)[-1].rstrip(")") if "(" in label else "?"
        return f"enforced ({label})" if mode == "enforce" else f"{mode.upper()} ({label})"
    if label in ("-", "(unreadable)"):
        return label
    try:
        enabled = APPARMOR_ENABLED.read_text().strip() == "Y"
    except OSError:
        enabled = False
    if not enabled:
        why = "AppArmor is not enabled on this host"
    elif CONTAINER_MARK.exists():
        why = "this host is a container, and the profile is the outer host's to load"
    elif not shutil.which(APPARMOR_PARSER, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin"):
        why = "AppArmor's tools are not installed (sudo apt install apparmor, then reconfigure ownenv-cache)"
    elif APPARMOR_DISABLE.exists() or APPARMOR_DISABLE.is_symlink():
        why = f"disabled by an admin ({APPARMOR_DISABLE}); re-enable: sudo {HELPER} apparmor on"
    else:
        why = f"the profile did not load; an admin retries with: sudo {HELPER} apparmor on (its error is shown there)"
    return f"NOT LOADED: {why}; Squid runs as {label}, under its systemd sandbox only"


def in_group(user: str | None = None) -> bool:
    return access.in_group(GROUP, user)


@dataclass
class Usage:
    hits: int = 0
    revalidated: int = 0
    misses: int = 0
    other: int = 0
    hit_bytes: int = 0
    skipped: int = 0
    errors: int = 0

    @property
    def routed(self) -> int:
        return self.hits + self.revalidated + self.misses + self.other

    def summary(self) -> str:
        if not self.routed:
            return "nothing routed via the cache"
        ratio = 100 * (self.hits + self.revalidated) / self.routed
        mb = self.hit_bytes / 1e6
        return (
            f"{self.routed} routed: {self.hits} hits, "
            + (f"{self.revalidated} revalidated, " if self.revalidated else "")
            + f"{self.misses} misses ({ratio:.0f}% served from cache, {mb:.1f} MB from hits)"
            + (f"; {self.errors} errors" if self.errors else "")
        )


def classify(status: str) -> str:
    """Classify an RFC 9211 Cache-Status value as hit, revalidated, miss, or other."""
    params = status.split(";")
    if "hit" in params:
        return "hit"
    if any(p.startswith("fwd=stale") for p in params):
        return "revalidated"
    if any(p.startswith(("fwd=", "detail=")) for p in params):
        return "miss"
    return "other"


def usage(logs: list[Path]) -> Usage:
    u = Usage()
    for base in logs:
        for log in (Path(f"{base}.1"), base):
            try:
                lines = log.read_text(errors="replace").split("\n")
            except OSError:
                continue
            for line in lines:
                f = line.split(" ")
                if len(f) < 4:
                    continue
                if f[1] == "CACHE":
                    kind = classify(f[3])
                    field = {"hit": "hits", "revalidated": "revalidated", "miss": "misses"}.get(kind, "other")
                    setattr(u, field, getattr(u, field) + 1)
                    size = next((x[5:] for x in f if x.startswith("size=")), "")
                    if kind == "hit" and size.isdigit():
                        u.hit_bytes += int(size)
                elif f[1] == "CACHE-SKIP":
                    u.skipped += 1
                elif f[1] == "CACHE-ERROR":
                    u.errors += 1
    return u


def session_logs() -> list[Path]:
    return sorted(p for p in LOG_DIR.glob("*.log") if not p.name.endswith(".listener.log"))


def session_state(decisions: Path) -> str:
    """Summarise cache routing status and any errors from a session decision log."""
    lines: list[str] = []
    for log in (Path(f"{decisions}.1"), decisions):
        try:
            lines.extend(log.read_text(errors="replace").split("\n"))
        except OSError:
            continue
    if not lines:
        return "no session log"
    load = next((l for l in lines if " LOAD " in l), None)
    if load is None:
        return "no session log"
    if "; cache " not in load:
        return "not loaded"
    errors = [l.split(" ", 3) for l in lines if " CACHE-ERROR " in l]
    good = [l.split(" ", 1)[0] for l in lines if " CACHE " in l]
    if not errors:
        return "routing via the cache"
    last = errors[-1]
    since = "" if not good or good[-1] < last[0] else f"; fetched fine since {good[-1][11:]}"
    detail = last[3][:120] if len(last) > 3 else "?"
    return f"routing via the cache; {len(errors)} failed, the last at {last[0][11:]} ({detail}){since}"


def failing(st: dict[str, str]) -> str:
    """Explain why `ownenv-cache.service` is not answering and how to recover."""
    active, sub = st.get("ActiveState", ""), st.get("SubState", "")
    result, restarts = st.get("Result", ""), st.get("NRestarts", "0")
    journal = f"journalctl -u {UNIT}"
    failures = int(restarts) if restarts.isdigit() else 0
    if sub == "auto-restart":
        failures += 1
    if failures >= 2 and (sub == "auto-restart" or active == "activating"):
        last = f"last result: {result}, " if result and result != "success" else ""
        return (
            f"{UNIT} keeps failing ({last}restarted {restarts} times); systemd retries "
            f"it by itself, but the cause needs an admin: {journal}"
        )
    if active == "failed":
        return (
            f"{UNIT} failed (result: {result or '?'}); an admin reads why with: {journal} "
            f"-- then: sudo systemctl restart {UNIT}"
        )
    if active == "active":
        return (
            f"{UNIT} is running but not answering; its watchdog restarts a hung Squid "
            f"within about 20 s -- if this persists: {journal}"
        )
    if active in ("activating", "reloading", "deactivating"):
        return f"{UNIT} is {active}; try again in a few seconds (if it persists: {journal})"
    return (
        f"{UNIT} is {active or 'not running'}; an admin starts it with: "
        f"sudo systemctl start {UNIT}  (why it stopped: {journal})"
    )


def setup_problem() -> str:
    if not installed():
        return (
            "the ownenv-cache package is not installed, and ownenv requires it: "
            "sudo apt install ownenv-cache"
        )
    if not read_token():
        if in_group():
            return (
                f"you are in the {GROUP} group but have no client token yet; it appears "
                f"within seconds, or an admin runs: sudo systemctl reload {UNIT}"
            )
        return (
            f"you are not a client (not in the {GROUP} group); an admin runs: "
            f"sudo gpasswd -a $USER {GROUP}"
        )
    if not HOSTS_FILE.is_file():
        return f"{HOSTS_FILE} is missing; an admin runs: sudo systemctl reload {UNIT}"
    return ""


def nested() -> bool:
    from . import nesting
    return nesting.outer() is not None


def problem() -> str:
    try:
        if nested():
            return ""
    except ConfigError as exc:
        return str(exc)
    if why := setup_problem():
        return why
    if why := probe(read_token(), timeout=GATE_TIMEOUT):
        return f"squid is not answering: {why}. {failing(unit_state())}; see `ownenv cache status`"
    return ""


def require() -> None:
    if why := problem():
        raise ConfigError(
            f"the ownenv package cache is unavailable, and every session "
            f"downloads packages through it:\n  {why}"
        )


def store_size() -> int | None:
    """Allocated bytes in the Squid store (root only; None if unreadable)."""
    def _raise(exc: OSError) -> None:
        raise exc

    try:
        total = 0
        for dirpath, _, files in os.walk(STORE, onerror=_raise):
            for f in files:
                try:
                    total += os.lstat(os.path.join(dirpath, f)).st_blocks * 512
                except OSError:
                    pass
        return total
    except OSError:
        return None


def access_log_summary() -> str | None:
    """Host-wide hit ratio from Squid's access.log (root only; None if unreadable)."""
    try:
        lines = ACCESS_LOG.read_text(errors="replace").splitlines()
    except OSError:
        return None
    codes = Counter(l.split()[3].split("/")[0] for l in lines if len(l.split()) > 3)
    total = sum(codes.values())
    if not total:
        return "empty"
    hits = sum(n for c, n in codes.items() if "HIT" in c or c == "TCP_REFRESH_UNMODIFIED")
    denied = codes.get("TCP_DENIED", 0)
    return (
        f"{total} requests, {hits} served from cache ({100 * hits / total:.0f}%)"
        + (f", {denied} refused" if denied else "")
    )
