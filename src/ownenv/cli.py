"""Command-line entry point for `ownenv`."""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from . import access, cache, chimage, egress, image, modules, session, setup, shells, systemd
from .config import (
    CONFIG_DIR,
    GUEST_HOME,
    GUEST_PATH,
    GUEST_UID,
    GUEST_USER,
    NAME_RE,
    PROJECTS_DIR,
    READONLY_NAMES,
    WORKSPACE,
    ConfigError,
    Project,
    Settings,
    Template,
    allocate_ports,
    effective_services,
    expose_socket,
    resolve_project_modules,
)
from .egress import (
    live_allowlist,
    project_allow_files,
    project_allow_text,
    project_allowlist,
    write_allowlist,
)
from .vmm import VmmError, backend


def _warn_if_pending(project: Project) -> None:
    if backend().state(project.name) != "RUNNING":
        return
    if pending := session.pending_changes(project):
        print(
            f"warning: {project.name}: the running VM does not have {'; '.join(pending)}",
            file=sys.stderr,
        )
        print(f"         applied on its next start: ownenv down {project.name}", file=sys.stderr)


def _preflight() -> None:
    access.require()
    cache.require()


def _resolve(name: str | None) -> Project:
    return Project.load(name) if name else Project.for_cwd()


def cmd_init(args: argparse.Namespace) -> int:
    roots = [Path(p).expanduser().resolve() for p in (args.path or [Path.cwd()])]
    for root in roots:
        if not root.is_dir():
            raise ConfigError(f"{root} is not a directory")
    name = args.name or (roots[0].name if len(roots) == 1 else None)
    if not name:
        raise ConfigError("a project with several roots needs an explicit name")
    if not NAME_RE.match(name):
        raise ConfigError(
            f"invalid project name {name!r}: use letters, digits, '.', '-' or '_'"
        )
    project = Project(
        name=name,
        roots=roots,
        template=args.template or "",
        modules=args.module if args.module else None,
    )
    if project.config_path.exists() and not args.force:
        raise ConfigError(f"{project.config_path} already exists (use --force)")
    project.check()
    settings = Settings.load()
    allocate_ports(project, settings)
    project.save()
    tmpl, resolved = resolve_project_modules(project, settings)
    print(f"created {project.config_path}")
    print(f"  template        {tmpl.name}")
    print(f"  modules         {', '.join(resolved.names) or 'none'}")
    for mount in project.mounts:
        print(f"  root            {mount.path} -> {mount.guest_path}")
    for ref in project.references:
        print(f"  reference       {ref.path} -> {ref.guest_path} (ro)")
    print(f"  readonly        {project.readonly}, and every {', '.join(READONLY_NAMES)}")
    print(f"  vsock egress    {project.vsock_egress_port}")
    print(f"\nStart a session with: ownenv up {name}")
    return 0


def cmd_modules(_: argparse.Namespace) -> int:
    settings = Settings.load()
    tmpl = Template.load(settings.default_template)
    avail = modules.Module.available()
    if not avail:
        print("no modules found")
        return 0
    defaults = set(settings.modules)
    width = max(len(n) for n in avail)
    for name, mod in avail.items():
        kind = "build  " if mod.has_build_step(tmpl.os_family, tmpl.pkg_manager) else "runtime"
        mark = "*" if name in defaults else " "
        print(f"{mark} {name:<{width}}  [{kind}]  {mod.description}")
    print("\n* enabled in config.toml defaults")
    return 0


def _session_summary(project: Project, state: str, *, verbose: bool) -> str:
    if not systemd.session_active(project.name):
        if state == "RUNNING":
            return (
                "none -- VM running with no session; reap it with: ownenv clean"
                if verbose else "  [ORPHAN: VM running with no session -- ownenv clean]"
            )
        return "none" if verbose else ""
    attached = shells.attached(project.name)
    if not attached:
        return (
            "active, no shell attached (left running by --keep, or its shell was killed)"
            if verbose else "  (session, no shell attached)"
        )
    if verbose:
        return "active, " + "; ".join(f"shell pid {pid} in {cwd}" for pid, cwd in attached)
    pids = ", ".join(f"pid {pid}" for pid, _ in attached)
    return f"  (session, {len(attached)} shell{'s' if len(attached) > 1 else ''}: {pids})"


def cmd_list(_: argparse.Namespace) -> int:
    projects, unloadable = Project.scan()
    if not projects and not unloadable:
        print(f"no projects yet ({PROJECTS_DIR})")
        return 0
    width = max(len(n) for n in [p.name for p in projects] + list(unloadable))
    vm = backend()
    for p in projects:
        state = vm.state(p.name)
        bad = "  [WILL NOT START]" if p.problems() else ""
        roots = ", ".join(str(r) for r in p.roots)
        print(f"{p.name:<{width}}  {state:<8}  {roots}{bad}"
              f"{_session_summary(p, state, verbose=False)}")
    for name, why in unloadable.items():
        print(f"{name:<{width}}  {'?':<8}  [CANNOT LOAD: {why}]")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    project = _resolve(args.project)
    settings = Settings.load()
    print(f"project   {project.name}")
    for i, mount in enumerate(project.mounts):
        print(f"{'roots' if i == 0 else '':<10}{mount.path} -> {mount.guest_path}")
    state = backend().state(project.name)
    print(f"instance  {state}")
    print(f"session   {_session_summary(project, state, verbose=True)}")
    try:
        tmpl, resolved = resolve_project_modules(project, settings)
        print(f"template  {tmpl.name}")
        print(f"modules   {', '.join(resolved.names) or 'none'}")
        need = resolved.build_modules(tmpl.os_family, tmpl.pkg_manager)
        default_build = session._default_build_modules(tmpl, settings)
        try:
            boot = chimage.resolve_boot_inputs(
                tmpl.name, need, default_build, project_name=project.name,
            )
            print(f"image     {boot.base.parent.name}")
        except FileNotFoundError as exc:
            print(f"image     MISSING ({str(exc).splitlines()[0]})")
        wanted_svcs, _ = effective_services(project, settings, resolved)
    except ConfigError:
        wanted_svcs = project.host_services
    nested_note = ", nested" if project.nested else ""
    print(f"limits    memory {project.memory}, cpu {project.cpu}, disk {project.disk}{nested_note}")
    if pending := session.pending_changes(project):
        print(f"pending   {'; '.join(pending)}")
        suffix = f", after: ownenv down {project.name}" if state == "RUNNING" else ""
        print(f"          applied on its next start{suffix}")
    for i, ref in enumerate(project.references):
        missing = "" if ref.path.is_dir() else "  [MISSING -- WILL NOT START]"
        print(f"{'reference' if i == 0 else '':<10}{ref.path} -> {ref.guest_path} (ro){missing}")
    print(f"readonly  {project.readonly}, and every {', '.join(READONLY_NAMES)} at any depth")
    print(f"hidden    {project.hidden}")
    print(f"services  {wanted_svcs}")
    for i, port in enumerate(project.expose):
        print(f"{'expose' if i == 0 else '':<10}guest :{port} -> {expose_socket(project.name, port)}")
    for i, (host, port) in enumerate(project.hostnames.items()):
        print(f"{'hostnames' if i == 0 else '':<10}{host} -> guest :{port}")
    active = systemd.session_active(project.name)
    pkg = (
        cache.session_state(egress.decision_log(project.name))
        if active else ""
    )
    default_pkg = cache.NESTED if cache.nested() else "a session started now fetches through it"
    print(f"pkgcache  {pkg or cache.problem() or default_pkg}")
    live = live_allowlist(project.name)
    if active and live.exists():
        want = egress.allowlist_hosts(project_allowlist(project.name, settings))
        have = egress.allowlist_hosts(live.read_text())
        if want != have:
            print(f"allowlist STALE - {egress.host_diff(want, have)}\n"
                  f"          apply it with: ownenv reload {project.name}")
    for problem in project.problems():
        print(f"\nWILL NOT START: {problem}", file=sys.stderr)
    egress.print_report(project.name)
    return 0


def _guest_cwd(project: Project) -> str:
    mount = project.root_for(Path.cwd())
    if mount is None and len(project.mounts) == 1:
        mount = project.mounts[0]
    return mount.guest_path if mount else WORKSPACE


def _attach(project: Project, command: list[str] | None) -> int:
    """Attach a shell or run COMMAND inside the guest as GUEST_USER with supplementary groups."""
    env = {"HOME": GUEST_HOME, "USER": GUEST_USER, "LOGNAME": GUEST_USER, "PATH": GUEST_PATH}
    for var in ("TERM", "COLORTERM"):
        if val := os.environ.get(var):
            env[var] = val
    argv = ["setpriv", "--reuid", str(GUEST_UID), "--regid", str(GUEST_UID), "--init-groups"]
    if command:
        argv += ["bash", "-lc", 'exec "$@"', "ownenv", *command]
    else:
        argv += ["bash", "-l"]
    return backend().shell(project.name, cwd=_guest_cwd(project), env=env, command=argv)


def _write_title(seq: str) -> None:
    term = os.environ.get("TERM", "")
    if not (term and term != "dumb" and sys.stdout.isatty()):
        return
    try:
        sys.stdout.write(seq)
        sys.stdout.flush()
    except OSError:
        pass


def _ensure_base_image(project: Project) -> None:
    """Build PROJECT's base image interactively if absent or missing required modules."""
    settings = Settings.load()
    tmpl, resolved = resolve_project_modules(project, settings)
    need = resolved.build_modules(tmpl.os_family, tmpl.pkg_manager)
    default_build = session._default_build_modules(tmpl, settings)
    try:
        chimage.resolve_boot_inputs(
            tmpl.name, need, default_build, project_name=project.name,
        )
    except FileNotFoundError as exc:
        print(f"{str(exc).splitlines()[0].rstrip('.')}; building base image for {project.name}")
        image.build(project.name)


def cmd_up(args: argparse.Namespace) -> int:
    access.require()
    project = _resolve(args.project)
    was_running = systemd.session_active(project.name)
    if not was_running:
        if project.nested:
            access.require(nested=True)
        cache.require()
    project.check()
    if not was_running:
        _ensure_base_image(project)
    _warn_if_pending(project)
    unit = systemd.session_unit(project.name)
    _write_title(f"\x1b[22;0t\x1b]0;{project.name}: starting\x07")
    try:
        print(f"starting {unit}")
        proc = systemd.systemctl("start", unit, check=False)
        if proc.returncode != 0:
            print(proc.stderr.strip(), file=sys.stderr)
            print(f"\nlogs: journalctl --user -u {unit} -n 40", file=sys.stderr)
            return 1
        try:
            with shells.registered(project.name):
                return _attach(project, args.command)
        finally:
            others = shells.attached(project.name)
            if args.keep:
                print(f"\nsession left running; stop with: ownenv down {project.name}")
            elif was_running:
                print(
                    f"\nsession left running (it was running before this `up`); "
                    f"stop it with: ownenv down {project.name}"
                )
            elif others:
                pids = ", ".join(f"pid {pid}" for pid, _ in others)
                print(f"\nsession left running: {len(others)} other shell(s) attached ({pids})")
                print(f"stop it anyway with: ownenv down {project.name} --force")
            else:
                _write_title(f"\x1b]0;{project.name}: stopping\x07")
                print(f"stopping {unit}")
                systemd.systemctl("stop", unit, check=False)
    finally:
        _write_title("\x1b[23;0t")


def cmd_shell(args: argparse.Namespace) -> int:
    access.require()
    project = _resolve(args.project)
    if backend().state(project.name) != "RUNNING":
        raise ConfigError(f"{project.name} is not running; start it with: ownenv up {project.name}")
    with shells.registered(project.name):
        return _attach(project, args.command)


def _reload_project(project: Project, settings: Settings) -> tuple[set[str], set[str]]:
    live = live_allowlist(project.name)
    before = egress.allowlist_hosts(live.read_text()) if live.exists() else set()
    after = egress.allowlist_hosts(
        write_allowlist(
            project.name,
            project_allow_files(project.name),
            extra_text=project_allow_text(project.name, settings),
        )
    )
    return before, after


def _reload_active_sessions(settings: Settings) -> list[str]:
    reloaded: list[str] = []
    for project in Project.all():
        if systemd.session_active(project.name):
            _reload_project(project, settings)
            reloaded.append(project.name)
    return reloaded


def cmd_reload(args: argparse.Namespace) -> int:
    if args.all:
        targets = [p for p in Project.all() if systemd.session_active(p.name)]
        if not targets:
            print("no sessions running")
            return 0
    else:
        targets = [_resolve(args.project)]

    settings = Settings.load()
    for project in targets:
        before, after = _reload_project(project, settings)
        if after != before:
            print(f"{project.name}: {egress.host_diff(after, before)}")
        else:
            print(f"{project.name}: no change ({len(after)} hosts)")
        if not systemd.session_active(project.name):
            print("  (not running -- its next `ownenv up` would have done this)", file=sys.stderr)
    return 0


def _editor_argv() -> list[str]:
    for var in ("VISUAL", "EDITOR"):
        if raw := os.environ.get(var, "").strip():
            if argv := shlex.split(raw):
                return argv
    for candidate in ("sensible-editor", "nano", "vi"):
        if found := shutil.which(candidate):
            return [found]
    raise ConfigError("no editor found; set $VISUAL or $EDITOR")


def cmd_edit(args: argparse.Namespace) -> int:
    if args.project:
        name = args.project
        path = PROJECTS_DIR / f"{name}.toml"
        if not path.exists():
            raise ConfigError(f"no such project {name!r} ({path} does not exist)")
    else:
        proj = Project.for_cwd()
        name, path = proj.name, proj.config_path

    editor = _editor_argv()
    before = path.read_bytes()
    try:
        proc = subprocess.run([*editor, str(path)])
    except OSError as exc:
        raise ConfigError(f"cannot run editor {editor[0]!r}: {exc}") from None
    if proc.returncode != 0:
        return proc.returncode

    project = Project.load(name)
    project.check()
    print(f"no changes to {path}" if path.read_bytes() == before else f"saved {path}")
    _warn_if_pending(project)
    return 0


def cmd_host(args: argparse.Namespace) -> int:
    if args.is_global and args.project:
        raise ConfigError("cannot combine --global with a project name")
    host = egress.normalize_host_pattern(args.host)
    project = None if args.is_global else _resolve(args.project)
    settings = Settings.load()

    if args.host_action == "mute":
        path = (
            CONFIG_DIR / "egress-mute.list"
            if args.is_global else PROJECTS_DIR / f"{project.name}.mute.list"
        )
        if egress.add_list_entry(path, host):
            print(f"muted {host} in {path} (still denied; hidden from status recent denials)")
        else:
            print(f"{host} is already muted in {path}")
        return 0

    path = (
        CONFIG_DIR / "egress-allow.list"
        if args.is_global else PROJECTS_DIR / f"{project.name}.allow.list"
    )

    if args.host_action == "allow":
        if egress.add_list_entry(path, host):
            print(f"allowed {host} in {path}")
        else:
            print(f"{host} is already in {path}")
        if args.is_global:
            if reloaded := _reload_active_sessions(settings):
                print(f"reloaded running session(s): {', '.join(reloaded)}")
        elif systemd.session_active(project.name):
            before, after = _reload_project(project, settings)
            detail = egress.host_diff(after, before) or "no change"
            print(f"{project.name}: reloaded ({detail})")
        return 0

    # args.host_action == "deny"
    removed = egress.remove_list_entry(path, host)
    if args.is_global:
        if removed:
            print(f"removed {host} from {path}")
            if reloaded := _reload_active_sessions(settings):
                print(f"reloaded running session(s): {', '.join(reloaded)}")
        if path.exists():
            still = sorted(
                p for p in egress.allowlist_hosts(path.read_text(encoding="utf-8"))
                if egress.host_matches(host, p)
            )
            if still:
                print(
                    f"ownenv: {host} is still matched in {path} by: {', '.join(still)}",
                    file=sys.stderr,
                )
                return 1
        if not removed:
            print(f"{host} is not in {path}")
        return 0

    if removed:
        print(f"removed {host} from {path}")
        if systemd.session_active(project.name):
            before, after = _reload_project(project, settings)
            detail = egress.host_diff(after, before) or "no change"
            print(f"{project.name}: reloaded ({detail})")
    if remaining := egress.allow_sources(host, project.name, settings):
        print(f"ownenv: {host} is still allowed for {project.name} by:", file=sys.stderr)
        for src in remaining:
            print(f"  {src}", file=sys.stderr)
        return 1
    if not removed:
        print(f"{host} is already denied for {project.name}")
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    project = _resolve(args.project)
    attached = shells.attached(project.name)
    if attached and not args.force:
        print(f"ownenv: {project.name} has {len(attached)} shell(s) attached:", file=sys.stderr)
        for pid, cwd in attached:
            print(f"  pid {pid}  {cwd}", file=sys.stderr)
        print(
            f"stopping the session takes the VM with it.\n"
            f"  stop it anyway with: ownenv down {project.name} --force",
            file=sys.stderr,
        )
        return 1
    systemd.systemctl("stop", systemd.session_unit(project.name), check=False)
    print(f"stopped {project.name}")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    vm = backend()
    if args.project == image.BUILD_INSTANCE:
        egress.stop_vsock("build")
        egress.stop_mitm("build")
        if vm.exists(image.BUILD_INSTANCE):
            vm.destroy(image.BUILD_INSTANCE)
            print(f"deleted the build VM {image.BUILD_INSTANCE}")
        else:
            vm.stop(image.BUILD_INSTANCE)
            print(f"no {image.BUILD_INSTANCE} VM")
        return 0
    project = _resolve(args.project)
    systemd.systemctl("stop", systemd.session_unit(project.name), check=False)
    egress.stop_vsock(project.name)
    egress.stop_mitm(project.name)
    if vm.exists(project.name):
        vm.destroy(project.name)
        print(f"deleted VM {project.name} (project config kept)")
    else:
        print(f"no VM for {project.name}")
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    project = _resolve(args.project)
    vm = backend()
    if not vm.exists(project.name):
        print(f"{project.name} has no VM yet; `ownenv up` will create a fresh one")
        return 0
    systemd.systemctl("stop", systemd.session_unit(project.name), check=False)
    vm.reset(project.name)
    print(
        f"{project.name} reset to pristine (the workspace on the host is untouched); "
        f"`ownenv up {project.name}` boots the fresh overlay"
    )
    return 0


def cmd_clean(_: argparse.Namespace) -> int:
    cleaned = 0
    vm = backend()
    for project in Project.all():
        if systemd.session_active(project.name):
            continue
        if vm.state(project.name) == "RUNNING":
            print(f"  stopping orphaned VM {project.name}")
            vm.stop(project.name)
            cleaned += 1
    if vm.state(image.BUILD_INSTANCE) == "RUNNING":
        print(
            f"  stopping the build VM {image.BUILD_INSTANCE} "
            f"(remove it with: ownenv rm {image.BUILD_INSTANCE})"
        )
        vm.stop(image.BUILD_INSTANCE)
        cleaned += 1
    for name in egress.vsock_units():
        if name != "build" and systemd.session_active(name):
            continue
        kind = "build vsock forwarder" if name == "build" else "vsock forwarder"
        print(f"  stopping orphaned {kind} {egress.vsock_unit(name)}")
        egress.stop_vsock(name)
        cleaned += 1
    for name in egress.mitm_units():
        if name != "build" and systemd.session_active(name):
            continue
        kind = "build egress proxy" if name == "build" else "egress proxy"
        print(f"  stopping orphaned {kind} {egress.mitm_unit(name)}")
        egress.stop_mitm(name)
        cleaned += 1
    print(f"cleaned {cleaned} orphan(s)" if cleaned else "nothing to clean")
    return 0


def cmd_cache(args: argparse.Namespace) -> int:
    if args.action == "clear":
        if os.geteuid() != 0:
            print(
                f"The cache is shared by every ownenv user on this machine; clearing it "
                f"needs root:\n  sudo {cache.HELPER} clear",
                file=sys.stderr,
            )
            return 1
        return subprocess.run([str(cache.HELPER), "clear"]).returncode
    return _cache_status()


def _cache_status() -> int:
    if not cache.installed():
        print(
            "package cache: NOT INSTALLED -- ownenv requires the ownenv-cache package; "
            "no session starts without it"
        )
        return 1
    st = cache.unit_state()
    active = st.get("ActiveState", "?")
    sub = st.get("SubState")
    sub_text = f" ({sub})" if sub not in (None, "", active) else ""
    print(f"service   {cache.UNIT}: {active}{sub_text}, {st.get('UnitFileState', '?')}")
    print(f"listens   {cache.ADDR[0]}:{cache.ADDR[1]}")
    print(f"listener  {cache.listener_rule(active)}")
    if active == "active":
        print(f"apparmor  {cache.apparmor_state(cache.confinement(st.get('MainPID', '')))}")
        if not cache.members_watched():
            print(
                f"members   {cache.MEMBERS_PATH} is not running: after a change to the "
                f"{cache.GROUP} group, sudo systemctl reload {cache.UNIT}"
            )
    if os.geteuid() != 0 and cache.nested():
        print(f"you       {cache.NESTED}")
    elif os.geteuid() != 0:
        why = cache.setup_problem()
        print(f"you       {why or 'a client (your sessions and builds fetch through it)'}")
        if not why:
            problem = cache.probe(cache.read_token())
            print(f"health    {'ok: squid answers a client request' if not problem else 'FAILING: ' + problem}")
            if problem:
                print(
                    f"          sessions will not start, and running ones fail their downloads, "
                    f"until it answers:\n          {cache.failing(st)}"
                )
        print(f"sessions  {cache.usage(cache.session_logs()).summary()}  (your logs since each started)")
    size = cache.store_size()
    if size is not None:
        print(f"store     {size / 1e6:.0f} MB in {cache.STORE}")
    total = cache.access_log_summary()
    if total is not None:
        print(f"all users {total}  ({cache.ACCESS_LOG})")
    elif os.geteuid() != 0:
        print("          store size and every user's figures: sudo ownenv cache status")
    return 0


INTERNAL_VERBS = ("session-prepare", "session-run", "session-teardown")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ownenv", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="one-time installation")
    s.add_argument("--system", action="store_true", help="print once-per-machine steps")
    s.add_argument("--force", action="store_true", help="overwrite existing config files")
    s.set_defaults(func=lambda a: setup.system_setup() if a.system
                   else setup.user_setup(a.force))

    i = sub.add_parser("init", help="register a project")
    i.add_argument("name", nargs="?", help="defaults to the directory name")
    i.add_argument(
        "--path", action="append",
        help="workspace root (repeatable; defaults to cwd; mounts at /workspace/<basename>)",
    )
    i.add_argument("--template", default="", help="template name (defaults to config.toml)")
    i.add_argument(
        "--module", action="append",
        help="module to enable (repeatable; bare names override defaults, +name/-name adjust them)",
    )
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    f = sub.add_parser("fetch", help="fetch or build a template's source cloud image")
    f.add_argument("template", nargs="?", default=None, help="template name (defaults to config.toml)")
    f.add_argument("--force", action="store_true", help="re-fetch even if the source image exists")
    f.set_defaults(func=lambda a: (image.fetch_source(a.template, force=a.force), 0)[1])

    b = sub.add_parser("build", help="build and publish a base image")
    b.add_argument("target", nargs="?", default=None, help="template or project name")
    b.add_argument(
        "--modules", default=None,
        help="comma-separated modules (bare names or +name/-name deltas)",
    )
    b.add_argument("--keep", action="store_true", help="keep the build VM for inspection")
    b.set_defaults(func=lambda a: _preflight() or image.build(
        a.target,
        a.keep,
        module_names=[m.strip() for m in a.modules.split(",") if m.strip()]
        if a.modules is not None else None,
    ))

    sub.add_parser("modules", help="list available feature modules").set_defaults(func=cmd_modules)

    sub.add_parser("list", help="registered projects and their state").set_defaults(func=cmd_list)

    st = sub.add_parser("status", help="detail for one project")
    st.add_argument("project", nargs="?")
    st.set_defaults(func=cmd_status)

    up = sub.add_parser(
        "up", help="start a session and attach a shell",
        epilog="anything after -- runs instead of an interactive shell",
    )
    up.add_argument("project", nargs="?")
    up.add_argument("--keep", action="store_true", help="leave the session running on exit")
    up.add_argument("command", nargs="*", help=argparse.SUPPRESS)
    up.set_defaults(func=cmd_up)

    sh = sub.add_parser("shell", help="attach another shell in a running session")
    sh.add_argument("project", nargs="?")
    sh.add_argument("command", nargs="*", help=argparse.SUPPRESS)
    sh.set_defaults(func=cmd_shell)

    rl = sub.add_parser("reload", help="re-read the egress allowlist without restarting")
    rl.add_argument("project", nargs="?")
    rl.add_argument("--all", action="store_true", help="every running session")
    rl.set_defaults(func=cmd_reload)

    ed = sub.add_parser("edit", help="edit a project's config in $EDITOR and validate it")
    ed.add_argument("project", nargs="?")
    ed.set_defaults(func=cmd_edit)

    ho = sub.add_parser("host", help="manage egress host allow/mute rules")
    ho_sub = ho.add_subparsers(dest="host_action", required=True)
    for action, help_text in (
        ("allow", "allow egress to a host (and reload if running)"),
        ("deny", "remove a host from the allowlist (and reload if running)"),
        ("mute", "hide a denied host from status recent denials"),
    ):
        ha = ho_sub.add_parser(action, help=help_text)
        ha.add_argument("host", help="hostname or wildcard (e.g. api.example.com or *.example.com)")
        ha.add_argument("project", nargs="?")
        ha.add_argument(
            "--global", "-g", dest="is_global", action="store_true",
            help="edit the global list instead of one project's",
        )
        ha.set_defaults(func=cmd_host)

    dn = sub.add_parser("down", help="stop a session")
    dn.add_argument("project", nargs="?")
    dn.add_argument("--force", "-f", action="store_true", help="stop even with a shell attached")
    dn.set_defaults(func=cmd_down)

    rm = sub.add_parser("rm", help="delete a project's VM (keeps its config)")
    rm.add_argument("project", nargs="?")
    rm.set_defaults(func=cmd_rm)

    rs = sub.add_parser("reset", help="restore a project's VM to its state at creation")
    rs.add_argument("project", nargs="?")
    rs.set_defaults(func=cmd_reset)

    ca = sub.add_parser("cache", help="package-download cache status / clear")
    ca.add_argument("action", nargs="?", default="status", choices=("status", "clear"))
    ca.set_defaults(func=cmd_cache)

    sub.add_parser("clean", help="reap VMs left running without a session").set_defaults(
        func=cmd_clean
    )

    for verb in INTERNAL_VERBS:
        sp = sub.add_parser(verb, help="(internal; invoked by ownenv@.service)")
        sp.add_argument("name")
        sp.set_defaults(func=lambda a, v=verb: getattr(
            session, v.split("-", 1)[1].replace("-", "_"))(a.name))

    return p


def main(argv: list[str] | None = None) -> int:
    # Split on "--" manually so `ownenv up -- cmd` doesn't bind `cmd` as `project`.
    raw = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in raw:
        i = raw.index("--")
        raw, command = raw[:i], raw[i + 1:]

    args = build_parser().parse_args(raw)
    if command:
        if not hasattr(args, "command"):
            print(f"ownenv: {args.cmd} takes no command after '--'", file=sys.stderr)
            return 2
        args.command = command
    try:
        return args.func(args)
    except (ConfigError, VmmError) as exc:
        print(f"ownenv: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
