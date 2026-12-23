"""Host-side egress proxy (`mitmdump`), multiplexed vsock forwarder, and allowlist management."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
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
)

MIN_MITMPROXY = 12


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
    log = decision_log(name)
    if not log.exists():
        return
    lines = [printable(l) for l in log.read_text(errors="replace").split("\n")]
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


def _start_vsock(
    argv: list[str],
    log: Path,
    expected_sockets: list[Path],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 10,
) -> subprocess.Popen:
    for sock in expected_sockets:
        sock.unlink(missing_ok=True)
    log.parent.mkdir(parents=True, exist_ok=True)
    handle = log.open("w")
    proc = subprocess.Popen(argv, stdout=handle, stderr=subprocess.STDOUT, env=env)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            handle.close()
            detail = log.read_text().strip() or f"exited {proc.returncode} with no output"
            raise RuntimeError(
                f"ownenv-vsock failed to start:\n  {detail}\n"
                f"  Check for stale listeners with `pgrep -af ownenv-vsock`."
            )
        if all(sock.exists() for sock in expected_sockets):
            return proc
        time.sleep(0.05)
    systemd.stop_all([proc])
    handle.close()
    raise RuntimeError(f"ownenv-vsock did not bind all sockets within {timeout:.0f}s")


def _stage_addon(src: Path, dest: Path) -> Path:
    """Copy a mitmproxy addon to a per-launch read-only file so upgrades don't reload it."""
    shutil.copyfile(src, dest)
    dest.chmod(0o444)
    return dest


@dataclass
class Egress:
    mitm: subprocess.Popen
    listener: subprocess.Popen
    port: int
    log: Path
    services: list[str] = field(default_factory=list)
    exposed: list[int] = field(default_factory=list)

    @property
    def procs(self) -> list[subprocess.Popen]:
        return [self.mitm, self.listener]

    def denials(self, limit: int = 20) -> list[str]:
        if not self.log.exists():
            return []
        lines = (printable(l) for l in self.log.read_text(errors="replace").split("\n"))
        return [l for l in lines if " DENY " in l][-limit:]


def _loopback_listener_uid(port: int) -> int | None:
    want = f"0100007F:{port:04X}"
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        f = line.split()
        if f[1] == want and f[3] == "0A":
            return int(f[7])
    return None


def _load_line(decisions: Path, launch: str) -> str | None:
    for line in decisions.read_text(errors="replace").splitlines():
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
    env = {**os.environ, **env_extra, **({} if outer else cache.session_env())}

    for override in ("config.yaml", "config.yml"):
        if (DATA_DIR / "ca" / override).exists():
            raise RuntimeError(
                f"{DATA_DIR / 'ca' / override} would override the egress proxy's "
                f"settings; remove it"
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

    started: list[subprocess.Popen] = []
    exposed_ports = list(expose or [])
    try:
        mitm = subprocess.Popen(
            [
                _tool("mitmdump"),
                "--listen-host", "127.0.0.1",
                "--listen-port", str(mitm_port),
                "--set", f"confdir={DATA_DIR / 'ca'}",
                "--set", "rawtcp=false",  # refuse non-HTTP(S) tunnels
                *nested_opts,
                *[arg for a in addons for arg in ("-s", str(a))],
                "-q",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        started.append(mitm)

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if mitm.poll() is not None:
                raise RuntimeError("mitmdump exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", mitm_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError(f"mitmdump did not listen on {mitm_port} within 30s")

        # Verify our addon actually loaded (mitmproxy fails open if an addon fails to import).
        while (loaded := _load_line(decisions, launch)) is None:
            if mitm.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(
                    f"the egress addon did not load (see {LOG_DIR}); refusing to run an "
                    f"unfiltered proxy"
                )
            time.sleep(0.2)
        if mitm.poll() is not None:
            raise RuntimeError("mitmdump exited during startup")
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

        vsock_env = dict(os.environ)
        if exposed_ports:
            vsock_env["OWNENV_EXPOSE_SECRET"] = expose_secret or ""
            vsock_argv += ["--expose-vsock-port", str(GUEST_EXPOSE_VSOCK_PORT)]
            for port in exposed_ports:
                sock = expose_socket(name, port)
                vsock_argv += ["--expose", f"{sock}:{port}"]
                expected.append(sock)

        listener = _start_vsock(
            vsock_argv,
            LOG_DIR / f"{name}.listener.log",
            expected,
            env=vsock_env,
        )
        started.append(listener)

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
        systemd.stop_all(started[1:])
        systemd.stop_all(started[:1])
        for a in addons:
            a.unlink(missing_ok=True)
        for port in exposed_ports:
            expose_socket(name, port).unlink(missing_ok=True)
