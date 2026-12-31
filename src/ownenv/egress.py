"""Host-side egress proxy (`mitmdump`), multiplexed vsock forwarder, and allowlist management."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from . import cache, nesting, systemd
from .config import (
    CONFIG_DIR,
    DATA_DIR,
    GUEST_EXPOSE_VSOCK_PORT,
    HOSTNAME_RE,
    LOG_DIR,
    PROJECTS_DIR,
    SHARE,
    ConfigError,
    Project,
    Service,
    Settings,
    Template,
    expose_socket,
    find_tool,
    resolve_project_modules,
    runtime_dir,
)

MIN_MITMPROXY = 12
MITM_MEMORY_MAX = "1G"
MITM_TASKS_MAX = "256"
MITM_LIMIT_NOFILE = 131072
MITM_STOP_TIMEOUT_S = 15
VSOCK_MEMORY_MAX = "256M"
VSOCK_TASKS_MAX = "64"
VSOCK_LIMIT_NOFILE = 65536
VSOCK_STOP_TIMEOUT_S = 10
_MITM_ENV_KEYS = ("PATH", "HOME", "LANG", "TZ")

_VSOCK_HARDENING = (
    "NoNewPrivileges=yes",
    f"MemoryMax={VSOCK_MEMORY_MAX}",
    f"TasksMax={VSOCK_TASKS_MAX}",
    f"LimitNOFILE={VSOCK_LIMIT_NOFILE}",
    "UMask=0077",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "MemoryDenyWriteExecute=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "SystemCallArchitectures=native",
    "RestrictSUIDSGID=yes",
    "LimitCORE=0",
)


def _mitm_env(extra: dict[str, str]) -> dict[str, str]:
    """Build a minimal environment for mitmdump, stripping host secrets and session vars."""
    base = {
        k: v for k, v in os.environ.items()
        if k in _MITM_ENV_KEYS or k.startswith("LC_")
    }
    return {**base, "PYTHONDONTWRITEBYTECODE": "1", **extra}


_MITM_UNIT_PREFIX = "ownenv-mitm-"
_MITM_UNIT_SUFFIX = ".service"
_VSOCK_UNIT_PREFIX = "ownenv-vsock-"
_VSOCK_UNIT_SUFFIX = ".service"


def mitm_unit(name: str) -> str:
    return f"{_MITM_UNIT_PREFIX}{name}{_MITM_UNIT_SUFFIX}"


def vsock_unit(name: str) -> str:
    return f"{_VSOCK_UNIT_PREFIX}{name}{_VSOCK_UNIT_SUFFIX}"


def _vsock_run_cmd(name: str, argv: list[str]) -> list[str]:
    """Build the `systemd-run --user` command launching ownenv-vsock in a hardened transient unit."""
    env_bin = shutil.which("env") or "/usr/bin/env"
    cmd = [
        "systemd-run", "--user",
        f"--unit={vsock_unit(name)}",
        f"--description=ownenv vsock forwarder ({name})",
        "--service-type=simple",
        "--expand-environment=no",
        "--quiet",
    ]
    for prop in _VSOCK_HARDENING:
        cmd += ["-p", prop]
    cmd += [
        "-p", "KillMode=mixed",
        "-p", f"TimeoutStopSec={VSOCK_STOP_TIMEOUT_S}",
        "-p", "StandardOutput=journal",
        "-p", "StandardError=journal",
        "--", env_bin, "-i", "--", "PYTHONDONTWRITEBYTECODE=1", *argv,
    ]
    return cmd


def _mitm_run_cmd(
    name: str,
    argv: list[str],
    env: dict[str, str],
) -> list[str]:
    """Build the `systemd-run --user` command launching mitmdump in a hardened transient unit."""
    env_bin = shutil.which("env") or "/usr/bin/env"
    env_args = [f"{k}={v}" for k, v in sorted(env.items())]
    return [
        "systemd-run", "--user",
        f"--unit={mitm_unit(name)}",
        f"--description=ownenv egress proxy ({name})",
        "--service-type=simple",
        "--expand-environment=no",
        "--quiet",
        "-p", "NoNewPrivileges=yes",
        "-p", f"MemoryMax={MITM_MEMORY_MAX}",
        "-p", f"TasksMax={MITM_TASKS_MAX}",
        "-p", f"LimitNOFILE={MITM_LIMIT_NOFILE}",
        "-p", "UMask=0077",
        "-p", "RestrictNamespaces=yes",
        "-p", "LockPersonality=yes",
        "-p", "RestrictRealtime=yes",
        "-p", "KillMode=mixed",
        "-p", f"TimeoutStopSec={MITM_STOP_TIMEOUT_S}",
        "-p", "StandardOutput=journal",
        "-p", "StandardError=journal",
        "--", env_bin, "-i", "--", *env_args, *argv,
    ]


class _UserUnit:
    """Handle for a hardened transient `systemd --user` service unit."""

    def __init__(self, unit: str) -> None:
        self.unit = unit

    def poll(self) -> int | None:
        r = systemd.systemctl(
            "show", self.unit, "-p", "ActiveState,ExecMainCode,ExecMainStatus,Result", check=False,
        )
        if r.returncode != 0:
            return None
        props = dict(
            line.split("=", 1) for line in r.stdout.splitlines() if "=" in line
        )
        if "ActiveState" not in props:
            return None
        if props["ActiveState"] in ("active", "activating", "reloading"):
            return None
        try:
            status = int(props.get("ExecMainStatus", "0"))
        except ValueError:
            status = 1
        if status != 0:
            # Negate signal number for CLD_KILLED/CLD_DUMPED to match Popen.poll().
            if props.get("ExecMainCode") in ("2", "3"):
                return -status
            return status
        return 0 if props.get("Result", "success") == "success" else 1

    def stop(self) -> None:
        r = systemd.systemctl("stop", self.unit, check=False)
        if r.returncode == 124:
            systemd.systemctl("kill", "-s", "KILL", self.unit, check=False, timeout=10)
        systemd.systemctl("reset-failed", self.unit, check=False)


_MitmUnit = _UserUnit


def _list_units(prefix: str, suffix: str) -> list[str]:
    r = systemd.systemctl(
        "list-units", "--all", "--no-legend", "--no-pager", "--plain",
        "--type=service", f"{prefix}*{suffix}",
        check=False,
    )
    if r.returncode != 0:
        return []
    names: list[str] = []
    for line in r.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        unit, _load, active = fields[0], fields[1], fields[2]
        if active == "inactive":
            continue
        if unit.startswith(prefix) and unit.endswith(suffix):
            names.append(unit[len(prefix):-len(suffix)])
    return names


def mitm_units() -> list[str]:
    """Names of loaded non-inactive `ownenv-mitm-*.service` units (active, activating, failed, ...)."""
    return _list_units(_MITM_UNIT_PREFIX, _MITM_UNIT_SUFFIX)


def vsock_units() -> list[str]:
    """Names of loaded non-inactive `ownenv-vsock-*.service` units."""
    return _list_units(_VSOCK_UNIT_PREFIX, _VSOCK_UNIT_SUFFIX)


def stop_mitm(name: str) -> None:
    _UserUnit(mitm_unit(name)).stop()


def stop_vsock(name: str) -> None:
    _UserUnit(vsock_unit(name)).stop()


def _start_mitm(
    name: str,
    argv: list[str],
    env: dict[str, str],
) -> _UserUnit:
    unit = mitm_unit(name)
    handle = _UserUnit(unit)
    handle.stop()
    try:
        r = subprocess.run(
            _mitm_run_cmd(name, argv, env),
            text=True, capture_output=True, timeout=systemd.SYSTEMCTL_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        handle.stop()
        raise RuntimeError(f"timed out starting {unit}") from None
    except BaseException:
        handle.stop()
        raise
    if r.returncode != 0:
        handle.stop()
        raise RuntimeError(f"could not start {unit}: {r.stderr.strip() or r.stdout.strip()}")
    return handle


def route_note() -> str:
    if outer := nesting.outer():
        return f"nested: out through the outer ownenv's proxy {outer.proxy_spec}, no cache here"
    return "downloads via the package cache"


def _free_loopback_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tool(name: str) -> str:
    found = find_tool(name)
    if not found:
        raise FileNotFoundError(f"{name} not found; run `ownenv setup`")
    return found


def merged_allowlist(extra_files: list[Path], *, extra_text: str = "") -> str:
    parts = []
    base = CONFIG_DIR / "egress-allow.list"
    if base.exists():
        parts.append(base.read_text())
    if extra_text:
        parts.append(extra_text)
    for f in extra_files:
        if f.exists():
            parts.append(f"\n# from {f.name}\n" + f.read_text())
    return "".join(parts)


def project_allow_files(name: str) -> list[Path]:
    """Per-project allowlist files (optional template overrides followed by project list)."""
    files: list[Path] = []
    try:
        proj = Project.load(name)
        files += Template.load(proj.effective_template()).session_allow_files
    except ConfigError:
        pass
    files.append(PROJECTS_DIR / f"{name}.allow.list")
    return files


def project_allow_text(name: str, settings: Settings | None = None) -> str:
    """Allowlist entries contributed by a project's active modules."""
    try:
        proj = Project.load(name)
        _, resolved = resolve_project_modules(proj, settings)
        return resolved.allow_text(for_build=False)
    except ConfigError:
        return ""


def project_allowlist(name: str, settings: Settings | None = None) -> str:
    """Full merged allowlist text for a project (global + modules + template + project)."""
    return merged_allowlist(
        project_allow_files(name),
        extra_text=project_allow_text(name, settings),
    )


def live_allowlist(name: str) -> Path:
    return LOG_DIR / f"{name}.allow.list"


def write_allowlist(name: str, extra_files: list[Path], *, extra_text: str = "") -> str:
    """Atomically write the merged allowlist read by the running proxy."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path = live_allowlist(name)
    text = merged_allowlist(extra_files, extra_text=extra_text)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)
    return text


def decision_log(name: str) -> Path:
    return LOG_DIR / f"{name}.log"


def _read_decision_lines(path: Path) -> list[str]:
    """Read rotated (`.1`) and active decision log lines, tolerating concurrent rotation."""
    lines: list[str] = []
    for p in (Path(f"{path}.1"), path):
        try:
            lines.extend(p.read_text(errors="replace").split("\n"))
        except OSError:
            continue
    return lines


def printable(text: str) -> str:
    """Escape everything outside printable ASCII before printing log lines."""
    return "".join(
        c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii")
        for c in text
    )


def host_diff(after: set[str], before: set[str]) -> str:
    return ", ".join(
        sorted(f"+{h}" for h in after - before) + sorted(f"-{h}" for h in before - after)
    )


def allowlist_hosts(text: str) -> set[str]:
    return {
        line.split("#", 1)[0].strip().lower()
        for line in text.splitlines()
        if line.split("#", 1)[0].strip()
    }


def normalize_host_pattern(raw: str) -> str:
    """Validate and normalize an allowlist/mute host pattern (`example.com` or `*.example.com`)."""
    host = raw.strip().lower()
    base = host[2:] if host.startswith("*.") else host
    if not HOSTNAME_RE.match(base):
        raise ConfigError(
            f"invalid host pattern {raw!r}: use a hostname like 'example.com' "
            f"or '*.example.com' (no scheme, port, or path)"
        )
    return host


def host_matches(host: str, pattern: str) -> bool:
    """True if HOST (exact or `*.base`) is matched by allowlist/mute PATTERN."""
    if host == pattern:
        return True
    if pattern.startswith("*."):
        base = pattern[2:]
        target = host[2:] if host.startswith("*.") else host
        return target == base or target.endswith("." + base)
    return False


def add_list_entry(path: Path, pattern: str) -> bool:
    """Append PATTERN to an allow/mute list file if absent; return True if added."""
    host = normalize_host_pattern(pattern)
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    if host in allowlist_hosts(existing):
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = existing if (not existing or existing.endswith("\n")) else existing + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(f"{prefix}{host}\n", encoding="utf-8")
    os.replace(tmp, path)
    return True


def remove_list_entry(path: Path, pattern: str) -> bool:
    """Remove exact PATTERN entries from an allow/mute list file; return True if removed."""
    host = normalize_host_pattern(pattern)
    if not path.exists():
        return False
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [
        line for line in lines
        if line.split("#", 1)[0].strip().lower() != host
    ]
    if len(kept) == len(lines):
        return False
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("".join(kept), encoding="utf-8")
    os.replace(tmp, path)
    return True


def allow_sources(host: str, project_name: str, settings: Settings | None = None) -> list[str]:
    """Describe every allowlist source currently permitting HOST for PROJECT_NAME."""
    host = normalize_host_pattern(host)
    settings = settings or Settings.load()
    sources: list[str] = []

    def check_file(path: Path, label: str) -> None:
        if not path.exists():
            return
        matched = sorted(p for p in allowlist_hosts(path.read_text(encoding="utf-8"))
                         if host_matches(host, p))
        if matched:
            sources.append(f"{label} ({', '.join(matched)})")

    check_file(CONFIG_DIR / "egress-allow.list", f"global allowlist {CONFIG_DIR / 'egress-allow.list'}")
    try:
        proj = Project.load(project_name)
        tmpl, resolved = resolve_project_modules(proj, settings)
        for mod in resolved.modules:
            matched = sorted(p for p in allowlist_hosts("\n".join(mod.allow))
                             if host_matches(host, p))
            if matched:
                sources.append(f"module {mod.name!r} ({', '.join(matched)})")
        for f in tmpl.session_allow_files:
            check_file(f, f"template {tmpl.name!r} ({f})")
    except ConfigError:
        pass
    proj_file = PROJECTS_DIR / f"{project_name}.allow.list"
    check_file(proj_file, f"project allowlist {proj_file}")
    return sources


def mute_patterns(name: str) -> set[str]:
    """Host patterns suppressed from the recent-denials tail (display only)."""
    patterns: set[str] = set()
    for f in (CONFIG_DIR / "egress-mute.list", PROJECTS_DIR / f"{name}.mute.list"):
        if f.exists():
            patterns |= allowlist_hosts(f.read_text())
    return patterns


def muted(host: str, patterns: set[str]) -> bool:
    return any(
        host == p or (p.startswith("*.") and (host == p[2:] or host.endswith("." + p[2:])))
        for p in patterns
    )


def print_report(name: str) -> None:
    """Print per-host allow/deny counts and recent unmuted denials for a session."""
    raw = _read_decision_lines(decision_log(name))
    if not raw:
        return
    lines = [printable(l) for l in raw]
    rows = [r for l in lines if l.strip() and len(r := l.split(" ", 3)) >= 3]
    if not rows:
        return

    mute = mute_patterns(name)
    counts = {"ALLOW": Counter(), "DENY": Counter()}
    for _, verdict, host, *_rest in rows:
        if verdict in counts:
            counts[verdict][host] += 1

    total = sum(sum(c.values()) for c in counts.values())
    print(f"\negress    {total} requests this session, since {rows[0][0][11:]}")
    for verdict, label in (("ALLOW", "allowed"), ("DENY", "denied")):
        ranked = sorted(counts[verdict].items(), key=lambda kv: (-kv[1], kv[0]))
        for i, (host, n) in enumerate(ranked):
            tag = "  (muted)" if muted(host, mute) else ""
            print(f"{label if i == 0 else '':<10}{n:>4} {host}{tag}")

    denied = [" ".join(r) for r in rows if r[1] == "DENY" and not muted(r[2], mute)][-10:]
    if denied:
        print("\nrecent denials:")
        for line in denied:
            print(f"  {line}")


def _unix_sockets_listening(paths: list[Path]) -> bool:
    """True when every path in PATHS is bound AND listening (`__SO_ACCEPTCON`) in `/proc/net/unix`."""
    if not paths:
        return True
    try:
        lines = Path("/proc/net/unix").read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except OSError:
        return all(sock.exists() for sock in paths)
    listening: set[str] = set()
    for line in lines:
        fields = line.split(None, 7)
        # Num RefCount Protocol Flags Type St Inode Path
        # __SO_ACCEPTCON (00010000), SOCK_STREAM (0001), SS_UNCONNECTED (01)
        if len(fields) == 8 and fields[3] == "00010000" and fields[4] == "0001" and fields[5] == "01":
            listening.add(fields[7])
    return all(
        str(sock) in listening or os.path.realpath(sock) in listening
        for sock in paths
    )


def _start_vsock(
    name: str,
    argv: list[str],
    expected_sockets: list[Path],
    *,
    timeout: float = 10,
) -> _UserUnit:
    unit = vsock_unit(name)
    handle = _UserUnit(unit)
    handle.stop()
    for sock in expected_sockets:
        sock.unlink(missing_ok=True)
    try:
        r = subprocess.run(
            _vsock_run_cmd(name, argv),
            text=True, capture_output=True, timeout=systemd.SYSTEMCTL_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        handle.stop()
        raise RuntimeError(f"timed out starting {unit}") from None
    except BaseException:
        handle.stop()
        raise
    if r.returncode != 0:
        handle.stop()
        raise RuntimeError(f"could not start {unit}: {r.stderr.strip() or r.stdout.strip()}")

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (rc := handle.poll()) is not None:
            jlog = ""
            try:
                jlog = subprocess.run(
                    ["journalctl", "--user", "-u", unit, "--no-pager", "-n", "15", "-o", "cat"],
                    text=True, capture_output=True, timeout=5,
                ).stdout.strip()
            except (OSError, subprocess.TimeoutExpired):
                pass
            finally:
                handle.stop()
            detail = jlog or f"exited {rc} with no output"
            raise RuntimeError(
                f"ownenv-vsock failed to start (see `journalctl --user -u {unit}`):\n  {detail}"
            )
        if _unix_sockets_listening(expected_sockets):
            return handle
        time.sleep(0.05)
    handle.stop()
    raise RuntimeError(f"ownenv-vsock did not bind all sockets within {timeout:.0f}s")


def _write_secret_file(path: Path, text: str) -> None:
    """Atomically write a mode-0600 secret file without following symlinks."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("ascii"))
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _stage_addon(src: Path, dest: Path) -> Path:
    """Copy a mitmproxy addon to a per-launch read-only file so upgrades don't reload it."""
    shutil.copyfile(src, dest)
    dest.chmod(0o444)
    return dest


@dataclass
class Egress:
    mitm: _UserUnit
    listener: _UserUnit
    port: int
    log: Path
    services: list[str] = field(default_factory=list)
    exposed: list[int] = field(default_factory=list)

    def denials(self, limit: int = 20) -> list[str]:
        return [
            printable(l)
            for l in _read_decision_lines(self.log)
            if " DENY " in l
        ][-limit:]


def _loopback_listener_uid(port: int) -> int | None:
    want = f"0100007F:{port:04X}"
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        f = line.split()
        if f[1] == want and f[3] == "0A":
            return int(f[7])
    return None


def _load_line(decisions: Path, launch: str) -> str | None:
    for line in _read_decision_lines(decisions):
        if f" LOAD {launch} " in line:
            return line
    return None


@contextmanager
def egress(
    *,
    name: str,
    vsock_port: int,
    vsock_socket: str,
    services: list[Service],
    service_ports: dict[str, int] | None = None,
    expose: list[int] | None = None,
    passthrough: list[str] | None = None,
    extra_allow: list[Path] | None = None,
    extra_allow_text: str = "",
    settings: Settings | None = None,
    expose_secret: str | None = None,
):
    """Run mitmdump and a single multiplexed `ownenv-vsock` process for a session or build."""
    settings = settings or Settings.load()
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    allow_file = live_allowlist(name)
    write_allowlist(name, extra_allow or [], extra_text=extra_allow_text)
    decisions = decision_log(name)
    Path(f"{decisions}.1").unlink(missing_ok=True)
    decisions.write_text("")

    mitm_port = _free_loopback_port()
    env_extra = {
        "OWNENV_ALLOWLIST": str(allow_file),
        "OWNENV_SERVICES": json.dumps(
            {s.host: s.connect for s in services if not s.is_direct}
        ),
        "OWNENV_LOG": str(decisions),
        "OWNENV_PASSTHROUGH": json.dumps(passthrough or []),
    }

    outer = nesting.outer()
    if outer:
        env_extra["OWNENV_UPSTREAM"] = outer.proxy_spec
    env = _mitm_env({**env_extra, **({} if outer else cache.session_env())})

    ca_dir = DATA_DIR / "ca"
    for override in ("config.yaml", "config.yml"):
        if (ca_dir / override).exists():
            raise RuntimeError(
                f"{ca_dir / override} would override the egress proxy's "
                f"settings; remove it"
            )
    for required in ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem"):
        if not (ca_dir / required).is_file():
            raise RuntimeError(
                f"{ca_dir / required} is missing; run `ownenv setup`"
            )

    launch = secrets.token_hex(8)
    env["OWNENV_LAUNCH"] = launch
    addons = [_stage_addon(SHARE / "mitm" / "allowlist.py", LOG_DIR / f"{name}.addon.{launch}.py")]
    if not outer:
        # Must load after allowlist.py so cache_route only sees allowlisted flows.
        addons.append(_stage_addon(
            SHARE / "mitm" / "cache_route.py",
            LOG_DIR / f"{name}.cache_route.{launch}.py",
        ))

    nested_opts = [
        "--set", "connection_strategy=lazy",
        "--set", f"ssl_verify_upstream_trusted_ca={outer.ca}",
    ] if outer else []

    unit_hint = f"journalctl --user -u {mitm_unit(name)}"
    mitm: _UserUnit | None = None
    listener: _UserUnit | None = None
    secret_file: Path | None = None
    expected: list[Path] = []
    exposed_ports = list(expose or [])
    try:
        mitm = _start_mitm(
            name,
            [
                _tool("mitmdump"),
                "--listen-host", "127.0.0.1",
                "--listen-port", str(mitm_port),
                "--set", f"confdir={ca_dir}",
                "--set", "rawtcp=false",  # refuse non-HTTP(S) tunnels
                "--set", "http3=false",   # guest forwarder is TCP-only; skip QUIC/aioquic
                *nested_opts,
                *[arg for a in addons for arg in ("-s", str(a))],
                "-q",
            ],
            env,
        )

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if mitm.poll() is not None:
                raise RuntimeError(f"mitmdump exited during startup (see: {unit_hint})")
            try:
                with socket.create_connection(("127.0.0.1", mitm_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError(
                f"mitmdump did not listen on {mitm_port} within 30s (see: {unit_hint})"
            )

        # Verify our addon actually loaded (mitmproxy fails open if an addon fails to import).
        while (loaded := _load_line(decisions, launch)) is None:
            if mitm.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(
                    f"the egress addon did not load (see {LOG_DIR} and `{unit_hint}`); "
                    f"refusing to run an unfiltered proxy"
                )
            time.sleep(0.2)
        if mitm.poll() is not None:
            raise RuntimeError(f"mitmdump exited during startup (see: {unit_hint})")
        owner = _loopback_listener_uid(mitm_port)
        if owner != os.getuid():
            raise RuntimeError(f"127.0.0.1:{mitm_port} is held by uid {owner}, not mitmdump")
        m = re.search(r"mitmproxy ((\d+)\.[0-9.]+)", loaded)
        if not m or int(m.group(2)) < MIN_MITMPROXY:
            raise RuntimeError(
                f"{_tool('mitmdump')} is mitmproxy {m.group(1) if m else '(unknown version)'}; "
                f"ownenv needs mitmproxy {MIN_MITMPROXY} or newer"
            )

        vsock_argv = [
            _tool("ownenv-vsock"),
            "--vsock-socket", vsock_socket,
            "--forward", f"{vsock_port}:127.0.0.1:{mitm_port}",
        ]
        expected = [Path(f"{vsock_socket}_{vsock_port}")]

        active_services: list[str] = []
        ports = service_ports or {}
        for svc in services:
            if not svc.is_direct:
                continue
            port = ports.get(svc.name)
            if port is None:
                print(f"ownenv: no vsock port allocated for service {svc.name!r}; skipping")
                continue
            target = f"unix:{svc.unix_path}" if svc.unix_path else f"{svc.tcp[0]}:{svc.tcp[1]}"
            vsock_argv += ["--forward", f"{port}:{target}"]
            expected.append(Path(f"{vsock_socket}_{port}"))
            active_services.append(svc.name)

        if exposed_ports:
            secret_file = runtime_dir(name) / "expose.secret"
            _write_secret_file(secret_file, expose_secret or "")
            vsock_argv += [
                "--expose-secret-file", str(secret_file),
                "--expose-vsock-port", str(GUEST_EXPOSE_VSOCK_PORT),
            ]
            for port in exposed_ports:
                sock = expose_socket(name, port)
                vsock_argv += ["--expose", f"{sock}:{port}"]
                expected.append(sock)

        listener = _start_vsock(name, vsock_argv, expected)
        if secret_file is not None:
            secret_file.unlink(missing_ok=True)

        yield Egress(
            mitm=mitm,
            listener=listener,
            port=mitm_port,
            log=decisions,
            services=active_services,
            exposed=exposed_ports,
        )
    finally:
        # Stop vsock before mitmdump so the guest doesn't see half-torn-down proxy errors,
        # and remove staged addon files only after mitmdump exits.
        if secret_file is not None:
            secret_file.unlink(missing_ok=True)
        if listener is not None:
            listener.stop()
        if mitm is not None:
            mitm.stop()
        for a in addons:
            a.unlink(missing_ok=True)
        for sock in expected:
            sock.unlink(missing_ok=True)
        for port in exposed_ports:
            expose_socket(name, port).unlink(missing_ok=True)
