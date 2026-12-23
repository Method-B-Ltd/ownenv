"""One-time per-user setup (`ownenv setup`) and system setup instructions (`--system`)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import access, cache, completion, systemd
from .config import (
    CACHE_DIR,
    CONFIG_DIR,
    DATA_DIR,
    FROM_CHECKOUT,
    LOG_DIR,
    MODULES_DIR,
    PROJECTS_DIR,
    SESSION_START_TIMEOUT_S,
    SHARE,
    TEMPLATES_DIR,
    find_tool,
)

PACKAGED_UNITS = Path("/usr/lib/systemd/user")
PACKAGED_COMPLETIONS = Path("/usr/share/bash-completion/completions")

DEFAULT_CONFIG = """\
# ownenv global settings.
default_template = "ubuntu"
vsock_port_range = [5000, 5999]

# Modules enabled for every project unless overridden per project.
# Run `ownenv modules` to list everything available (agents, toolchains,
# containers, egress bundles, and host services).
modules = [
    "dev-tools",
    "python",
    "node",
    "github",
]

# Optional custom host services (or overrides for module-defined services such
# as `llamadillo`). Proxied services set `host = "name.host"` (TCP only);
# direct services set `guest_port = N` (TCP or `unix:/path`).
# [services.example]
# connect = "unix:/run/example/service.sock"
# guest_port = 8082
"""

DEFAULT_ALLOWLIST = """\
# Extra hosts reachable from every sandbox, on top of active modules.
# Exact names or `*.example.com` (matches subdomains and example.com itself).
# Host-local addresses are always blocked; use [services] in config.toml.
"""

SESSION_UNIT = """\
[Unit]
Description=ownenv session for %i

[Service]
Type=notify
NotifyAccess=main
RuntimeDirectory=ownenv/%i
ExecStartPre={bin} session-prepare %i
ExecStart={bin} session-run %i
# ExecStopPost runs even if ExecStart is SIGKILLed.
ExecStopPost={bin} session-teardown %i
TimeoutStopSec=60
TimeoutStartSec={start_timeout}
LimitNOFILE=131072
LogRateLimitIntervalSec=0
"""


def _write(path: Path, content: str, *, force: bool = False) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        return f"  kept     {path}"
    path.write_text(content)
    return f"  wrote    {path}"


def render_units(bin_path: str) -> dict[str, str]:
    """Render systemd user unit files (shared by `ownenv setup` and `debian/rules`)."""
    return {
        "ownenv@.service": SESSION_UNIT.format(
            bin=bin_path, start_timeout=SESSION_START_TIMEOUT_S,
        ),
    }


def user_setup(force: bool = False) -> int:
    print("ownenv setup (unprivileged)")

    for d in (
        CONFIG_DIR, PROJECTS_DIR, TEMPLATES_DIR, MODULES_DIR,
        DATA_DIR, CACHE_DIR, LOG_DIR, DATA_DIR / "ca",
    ):
        d.mkdir(parents=True, exist_ok=True)
    print(f"  ready    {CONFIG_DIR}")
    print(f"  ready    {DATA_DIR}, {CACHE_DIR}, {LOG_DIR.parent}")

    print(_write(CONFIG_DIR / "config.toml", DEFAULT_CONFIG, force=force))
    print(_write(CONFIG_DIR / "egress-allow.list", DEFAULT_ALLOWLIST, force=force))

    addon = SHARE / "mitm" / "allowlist.py"
    print(f"  {'ready   ' if addon.exists() else 'MISSING '} {addon} (the egress addon)")

    shipped = sorted(d.name for d in (SHARE / "templates").iterdir() if d.is_dir())
    if shipped:
        print(f"\nBase images you can build: {', '.join(shipped)}")
        for name in shipped:
            print(f"  ownenv build {name}")

    ca = DATA_DIR / "ca" / "mitmproxy-ca-cert.pem"
    if ca.exists() and not force:
        print(f"  kept     {ca}")
    else:
        mitmdump = find_tool("mitmdump")
        if not mitmdump:
            print("  MISSING  mitmdump -- install ownenv-mitmproxy, or: uv tool install mitmproxy")
        else:
            proc = subprocess.Popen(
                [mitmdump, "--set", f"confdir={DATA_DIR / 'ca'}", "-p", "0", "-n", "-q"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(60):
                    if ca.exists():
                        break
                    time.sleep(0.5)
            finally:
                systemd.stop_all([proc])
            print(f"  {'wrote   ' if ca.exists() else 'FAILED  '} {ca}")

    unit_dir = Path.home() / ".config/systemd/user"
    unit = "ownenv@.service"
    if not FROM_CHECKOUT and (PACKAGED_UNITS / unit).exists():
        print(f"  packaged {unit} ({PACKAGED_UNITS})")
        if (unit_dir / unit).exists():
            print(f"  WARNING  {unit_dir / unit} overrides the packaged unit; delete it")
    else:
        bin_path = shutil.which("ownenv") or str(Path.home() / ".local/bin/ownenv")
        print(_write(unit_dir / unit, render_units(bin_path)[unit], force=True))
    systemd.systemctl("daemon-reload", check=False)

    comp_dir = DATA_DIR.parent / "bash-completion/completions"
    if not FROM_CHECKOUT and (PACKAGED_COMPLETIONS / "ownenv").exists():
        print(f"  packaged bash completion ({PACKAGED_COMPLETIONS / 'ownenv'})")
    else:
        print(_write(comp_dir / "ownenv", completion.render_bash(str(SHARE)), force=True))

    ready = _ch_setup() and _access_report()
    print("\nStill to do:")
    _git_advice()
    print("  ownenv build" if ready else "  fix the MISSING items above, then re-run ownenv setup")
    return 0


def _ch_setup() -> bool:
    from .vmm.ch import cloud_hypervisor_binary, cloudhv_firmware, virtiofsd_binary

    ok = True
    for what, locate in (
        ("cloud-hypervisor", cloud_hypervisor_binary),
        ("CLOUDHV firmware", cloudhv_firmware),
        ("virtiofsd", virtiofsd_binary),
    ):
        try:
            print(f"  ready    {what} ({locate()})")
        except Exception as exc:
            print(f"  MISSING  {what}: {exc}")
            ok = False
    return ok


def _access_report() -> bool:
    found = access.problems()
    if not found and (why := cache.problem()):
        found.append(f"the package cache: {why}")
    for problem in found:
        print(f"  MISSING  {problem}")
    if not found:
        detail = (
            f"no package cache needed ({cache.NESTED})"
            if cache.nested() else f"the package cache ({cache.UNIT}) answering"
        )
        print(f"  ready    the {access.GROUP} group, and {detail}")
    return not found


def _cache_system_steps() -> None:
    print("\nPackage-download cache (shared host Squid):")
    if not cache.installed():
        print("  NOT INSTALLED: sudo apt install ownenv-cache")
        return
    st = cache.unit_state()
    if st.get("UnitFileState") != "enabled" or st.get("ActiveState") != "active":
        print(f"  sudo systemctl enable --now {cache.UNIT}")
    else:
        print(f"  ready    {cache.UNIT} (enabled, active)")
    print(f"  Serves members of `{access.GROUP}` automatically via {cache.MEMBERS_PATH}.")
    print(f"  Size cap (default 2 GB): /etc/ownenv-cache/storage.conf, then "
          f"sudo systemctl restart {cache.UNIT}")
    print(f"  AppArmor profile: on by default (disable via: sudo {cache.HELPER} apparmor off)")


def _git_advice() -> None:
    # Prevent git on the host from implicitly treating a guest-created bare repo as a repo.
    bare = (
        subprocess.run(
            ["git", "config", "--global", "--get", "safe.bareRepository"],
            capture_output=True, text=True,
        ).stdout.strip()
        if shutil.which("git") else ""
    )
    if bare != "explicit":
        print("  git config --global safe.bareRepository explicit   # see README.Debian")


def system_setup() -> int:
    """Print once-per-machine setup instructions (users, KVM, package cache)."""
    print("ownenv setup --system")
    print(f"\nUsers (members of `{access.GROUP}` with {access.KVM} access):")
    print(f"  sudo gpasswd -a USER {access.GROUP}")
    print(f"  sudo gpasswd -a USER {access.KVM_GROUP}   # then log in again")
    _cache_system_steps()
    return 0


def main(argv: list[str]) -> int:
    if "--system" in argv:
        return system_setup()
    return user_setup(force="--force" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
