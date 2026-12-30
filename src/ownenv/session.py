"""Session lifecycle for `ownenv@<project>.service` (prepare, run, teardown)."""

from __future__ import annotations

import json
import os
import secrets
import shlex
import signal
import sys
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from . import access, cache, chimage, image, modules, systemd
from .agent_sync import StateSync
from .config import (
    AGENT_WAIT_S,
    GUEST_EXPOSE_VSOCK_PORT,
    GUEST_PATH,
    GUEST_UID,
    READONLY_NAMES,
    SHARE,
    WORKSPACE,
    Mount,
    Project,
    Settings,
    Template,
    allocate_ports,
    direct_services,
    effective_services,
    expose_socket,
    resolve_project_modules,
    runtime_dir,
)
from .egress import egress, project_allow_files, route_note, stop_mitm, stop_vsock
from .vmm import RUNNING, VmSpec, WorkspaceMount, backend
from .vmm.ch import ch_memory

GUEST_CID = 3
# Must stay well below SESSION_UNIT's TimeoutStopSec (60s).
SHUTDOWN_GRACE_S = 20


@dataclass
class SessionInfo:
    """Per-session metadata stored in the unit's RuntimeDirectory."""

    cid: int
    egress: int
    mounts: list[dict] = field(default_factory=list)
    services: dict[str, int] = field(default_factory=dict)
    expose: list[int] = field(default_factory=list)
    expose_secret: str | None = None
    hostnames: dict[str, int] = field(default_factory=dict)
    references: list[str] | None = None
    modules: list[str] | None = None
    nested: bool | None = None

    @staticmethod
    def path(project: str) -> Path:
        return runtime_dir(project) / "session.json"

    @classmethod
    def load(cls, project: str) -> SessionInfo | None:
        try:
            raw = json.loads(cls.path(project).read_text())
        except FileNotFoundError:
            return None
        return cls(**{f.name: raw[f.name] for f in fields(cls) if f.name in raw})

    def save(self, project: str) -> None:
        self.path(project).parent.mkdir(parents=True, exist_ok=True)
        self.path(project).write_text(json.dumps(asdict(self)))


def _ws_tag(mount: Mount) -> str:
    return f"ws-{mount.name}"


def _resolved(project: Project, settings: Settings | None = None) -> tuple[Template, modules.ResolvedModules]:
    return resolve_project_modules(project, settings)


def _devices(
    project: Project,
    resolved: modules.ResolvedModules | None = None,
) -> list[tuple[str, Path, str]]:
    """Persistent state and package-cache virtiofs mounts as (tag, host_src, guest_path)."""
    if resolved is None:
        _, resolved = _resolved(project)
    return [
        (mt.tag, mt.host_path(project.name, isolated=project.isolated_agent_data), mt.guest)
        for mt in resolved.mounts
    ]


def _ensure_mount_dirs(project: Project, resolved: modules.ResolvedModules) -> None:
    for mt in resolved.mounts:
        mt.host_path(project.name, isolated=project.isolated_agent_data).mkdir(
            parents=True, exist_ok=True,
        )
        if shared := mt.shared_sync_path():
            shared.mkdir(mode=0o700, parents=True, exist_ok=True)


def _effective_local(project: Project, resolved: modules.ResolvedModules) -> list[str]:
    out: list[str] = []
    for p in [*resolved.local, *project.local]:
        if p not in out:
            out.append(p)
    return out


def _guest_mount_script(project: Project) -> str:
    """Shell snippet run in the guest to mount every workspace root via virtiofs."""
    lines = ["set -e", f"export PATH={GUEST_PATH}"]
    for mount in project.mounts:
        gp = shlex.quote(mount.guest_path)
        tag = shlex.quote(_ws_tag(mount))
        lines.append(f"mkdir -p {gp}")
        lines.append(f"mountpoint -q {gp} || mount -t virtiofs {tag} {gp}")
    return "\n".join(lines)


def _extra_mount_script(
    project: Project,
    resolved: modules.ResolvedModules | None = None,
) -> str:
    """Shell snippet run in the guest to mount module state/cache dirs, binds, and references."""
    if resolved is None:
        _, resolved = _resolved(project)
    lines = ["set -e", f"export PATH={GUEST_PATH}"]
    for mt in resolved.mounts:
        gp = shlex.quote(mt.guest)
        qt = shlex.quote(mt.tag)
        lines.append(f"mkdir -p {gp}")
        lines.append(f"mountpoint -q {gp} || mount -t virtiofs {qt} {gp}")

    for mt in resolved.mounts:
        for bind in mt.binds:
            src = shlex.quote(f"{mt.guest}/{bind.src}")
            dst = shlex.quote(bind.dst)
            parent = shlex.quote(str(Path(bind.dst).parent))
            mode = shlex.quote(bind.mode)
            lines += [
                f"[ ! -L {src} ] || rm -f {src}",
                f"mkdir -p {src} && chmod {mode} {src}",
                f"[ -d {parent} ] || install -d -m 0750 -o {GUEST_UID} -g {GUEST_UID} {parent}",
                f"[ -d {dst} ] || install -d -m {mode} -o {GUEST_UID} -g {GUEST_UID} {dst}",
                f"mountpoint -q {dst} || mount --bind {src} {dst}",
            ]

    for ref in project.references:
        gp = shlex.quote(ref.guest_path)
        qt = shlex.quote(f"rf-{ref.name}")
        lines.append(f"mkdir -p {gp}")
        lines.append(f"mountpoint -q {gp} || mount -t virtiofs -o ro {qt} {gp}")
    return "\n".join(lines)


def _state_syncs(project: Project, resolved: modules.ResolvedModules) -> list[StateSync]:
    out: list[StateSync] = []
    for mt in resolved.mounts:
        if shared := mt.shared_sync_path():
            out.append(StateSync(
                mt.host_path(project.name, isolated=project.isolated_agent_data),
                shared,
                mt.sync_files,
                enabled=not project.isolated_agent_data,
            ))
    return out


def _module_env_text(resolved: modules.ResolvedModules) -> str:
    return "".join(f"export {k}={shlex.quote(v)}\n" for k, v in resolved.env.items())


def _render_about(
    project: Project,
    tmpl: Template,
    resolved: modules.ResolvedModules,
) -> str:
    """Compose `/etc/ownenv/ABOUT-YOUR-ENVIRONMENT.md` from core, template, and active modules."""
    parts: list[str] = []
    core = SHARE / "guest" / "ABOUT-YOUR-ENVIRONMENT.md"
    if core.is_file():
        parts.append(core.read_text().strip())

    local_dirs = _effective_local(project, resolved)
    summary = [
        "## Configured for this session",
        f"- **Template**: `{tmpl.name}`",
        f"- **Modules**: {', '.join(f'`{n}`' for n in resolved.names) or 'none'}",
    ]
    if local_dirs:
        summary.append(f"- **VM-local paths**: {', '.join(f'`{d}`' for d in local_dirs)}")
    if project.nested:
        summary.append("- **Nested virtualisation**: enabled (`/dev/kvm`)")
    parts.append("\n".join(summary))

    if tmpl.about:
        parts.append(tmpl.about.read_text().strip())
    for _name, text in resolved.about_sections():
        parts.append(text)
    return "\n\n".join(p for p in parts if p) + "\n"


def _check_references(project: Project) -> None:
    for ref in project.references:
        if not ref.path.is_dir():
            raise FileNotFoundError(f"{project.config_path}: reference {ref.path} does not exist")


def _cpu_count(cpu: str) -> int:
    try:
        return max(1, int(str(cpu).strip()))
    except ValueError:
        return 2


def _default_build_modules(tmpl: Template, settings: Settings) -> list[str]:
    names = modules.select_names(
        None, settings.modules, template_requires=tmpl.requires, keep_template_requires=True,
    )
    return modules.resolve(names).build_modules(tmpl.os_family, tmpl.pkg_manager)


def _vm_spec(
    project: Project,
    tmpl: Template,
    resolved: modules.ResolvedModules,
    settings: Settings,
) -> VmSpec:
    need = resolved.build_modules(tmpl.os_family, tmpl.pkg_manager)
    default_build = _default_build_modules(tmpl, settings)
    boot = chimage.resolve_boot_inputs(
        tmpl.name, need, default_build, project_name=project.name,
    )
    mounts = [
        WorkspaceMount(
            name=m.name,
            host_path=m.path,
            guest_path=m.guest_path,
            tag=_ws_tag(m),
            readonly=project.rules_for(m, project.readonly),
            hidden=project.rules_for(m, project.hidden),
            readonly_names=list(READONLY_NAMES),
        )
        for m in project.mounts
    ]
    return VmSpec(
        name=project.name,
        base_image=boot.base,
        disk=project.disk,
        vcpus=_cpu_count(project.cpu),
        nested=project.nested,
        memory=ch_memory(project.memory, default="8G"),
        cid=GUEST_CID,
        workspace=mounts,
        extra_disks=_devices(project, resolved),
        references=[(f"rf-{r.name}", r.path, r.guest_path) for r in project.references],
    )


def pending_changes(project: Project) -> list[str]:
    """Config changes that differ from the running session's recorded state."""
    recorded = SessionInfo.load(project.name)
    if recorded is None:
        return []
    pending = []
    if recorded.references is not None:
        want = [str(r.path) for r in project.references]
        if recorded.references != want:
            pending.append(f"reference = {want} (session has {recorded.references})")
    if sorted(recorded.expose) != sorted(project.expose):
        pending.append(f"expose = {project.expose} (session has {recorded.expose})")
    if recorded.hostnames != project.hostnames:
        pending.append("hostnames (the agent and its egress proxy have the old ones)")
    if recorded.modules is not None:
        try:
            _, resolved = _resolved(project)
            if sorted(recorded.modules) != sorted(resolved.names):
                pending.append(f"modules = {resolved.names} (session has {recorded.modules})")
        except Exception:
            pass
    if recorded.nested is not None and recorded.nested != project.nested:
        pending.append(f"nested = {project.nested} (session has {recorded.nested})")
    return pending


def prepare(name: str) -> int:
    """Create/boot the VM and push session configuration (ExecStartPre)."""
    project = Project.load(name)
    project.check()
    access.require(manager=False, nested=project.nested)
    cache.require()
    settings = Settings.load()
    if allocate_ports(project, settings):
        project.save()

    for root in project.roots:
        if not root.is_dir():
            raise FileNotFoundError(f"{root} does not exist")
    _check_references(project)

    tmpl, resolved = _resolved(project, settings)
    _ensure_mount_dirs(project, resolved)

    vm = backend()
    spec = _vm_spec(project, tmpl, resolved, settings)
    vm.create(spec)
    if vm.state(name) != RUNNING:
        vm.boot(name)
    vm.wait_ready(name, timeout=AGENT_WAIT_S)
    image.grow_root_filesystem(name)
    vm.exec(
        name, "/bin/sh", "-c",
        f"export PATH={GUEST_PATH}; hostname {shlex.quote(project.name)}",
        check=False,
    )
    if project.nested:
        # Ensure UID 1000 can open /dev/kvm even on pre-existing base images.
        vm.exec(name, "/bin/sh", "-c", f"[ ! -c /dev/kvm ] || chown {GUEST_UID} /dev/kvm", check=False)
    cid = spec.cid

    if project.hostnames and (proxy := systemd.ensure_proxy()).returncode != 0:
        raise RuntimeError(
            f"could not start or reload {systemd.proxy_unit()}: {proxy.stderr.strip()}\n"
            f"If you were added to the ownenv group recently, restart your user manager: "
            f"sudo systemctl restart user@{os.getuid()}. "
            f"Otherwise see: journalctl -u {systemd.proxy_unit()}"
        )

    mounts = project.mounts
    forwards = [
        (svc, project.vsock_service_ports[svc.name])
        for svc in direct_services(project, settings)
        if svc.name in project.vsock_service_ports
    ]
    expose_secret = secrets.token_hex(16)
    SessionInfo(
        cid=cid,
        egress=project.vsock_egress_port,
        mounts=[{"name": m.name, "path": str(m.path)} for m in mounts],
        services={svc.name: port for svc, port in forwards},
        expose=project.expose,
        expose_secret=expose_secret,
        hostnames=project.hostnames,
        references=[str(r.path) for r in project.references],
        modules=resolved.names,
        nested=project.nested,
    ).save(name)

    forward_args = [f"--forward {svc.guest_port}:{port}" for svc, port in forwards]
    if project.expose:
        forward_args.append(f"--expose-vsock-port {GUEST_EXPOSE_VSOCK_PORT}")
        forward_args.append(f"--expose-secret {expose_secret}")
        forward_args += [f"--expose-port {port}" for port in project.expose]

    image.push_session_env(
        name,
        vsock_port=project.vsock_egress_port,
        ca_path=tmpl.ca_path,
        MOUNT_NAMES=":".join(m.name for m in mounts),
        WORKSPACE=WORKSPACE,
        LOCAL_PATHS=":".join(_effective_local(project, resolved)),
        GUEST_UID=str(GUEST_UID),
        FORWARD_ARGS=" ".join(forward_args),
        EXPOSED_PORTS=",".join(str(p) for p in project.expose),
        HOSTNAMES=",".join(f"{h}={p}" for h, p in project.hostnames.items()),
    )
    vm.push(name, _module_env_text(resolved), "/etc/ownenv/module.env", mode="0644")
    image.push_runtime_files(name)
    image.push_units(name, tmpl)
    vm.push(
        name,
        _render_about(project, tmpl, resolved),
        "/etc/ownenv/ABOUT-YOUR-ENVIRONMENT.md",
        mode="0644",
    )
    vm.exec(name, "systemctl", "daemon-reload")
    vm.exec(name, "systemctl", "restart", "ownenv-egress.service")
    print(f"ownenv: {name} ready (CID {cid})", file=sys.stderr)
    return 0


def run(name: str) -> int:
    """Run the egress proxy, mount the workspace, and supervise the session (ExecStart)."""
    project = Project.load(name)
    settings = Settings.load()
    info = SessionInfo.load(name)
    if info is None:
        raise RuntimeError(f"{SessionInfo.path(name)} is missing; session-prepare did not finish")

    _, resolved = _resolved(project, settings)
    _ensure_mount_dirs(project, resolved)

    vm = backend()
    vsock_socket = str(vm.vsock_path(name))

    wanted_svcs, svc_defs = effective_services(project, settings, resolved)
    services = [svc_defs[s] for s in wanted_svcs if s in svc_defs]
    if missing := [s for s in wanted_svcs if s not in svc_defs]:
        print(f"ownenv: unknown host services {missing}", file=sys.stderr)

    with egress(
        name=name,
        vsock_port=info.egress,
        vsock_socket=vsock_socket,
        services=services,
        service_ports=project.vsock_service_ports,
        expose=info.expose,
        expose_secret=info.expose_secret,
        passthrough=list(info.hostnames),
        extra_allow=project_allow_files(name),
        extra_allow_text=resolved.allow_text(for_build=False),
        settings=settings,
    ) as eg:
        print(f"ownenv: egress up for {name} ({route_note()})", file=sys.stderr)
        for svc_name in eg.services:
            svc = svc_defs[svc_name]
            print(
                f"ownenv: service {svc_name} on vsock {project.vsock_service_ports[svc_name]} "
                f"-> {svc.connect} (guest 127.0.0.1:{svc.guest_port})",
                file=sys.stderr,
            )
        names = {p: h for h, p in info.hostnames.items()}
        for port in eg.exposed:
            suffix = f" ({names[port]})" if port in names else ""
            print(f"ownenv: guest port {port} at {expose_socket(name, port)}{suffix}",
                  file=sys.stderr)

        vm.exec(name, "bash", "-c", _guest_mount_script(project))

        syncs = _state_syncs(project, resolved)
        for s in syncs:
            s.seed()
        vm.exec(name, "bash", "-c", _extra_mount_script(project, resolved))
        vm.exec(name, "systemctl", "restart", "ownenv-local-dirs.service", check=False)
        print(f"ownenv: workspace mounted for {name}", file=sys.stderr)
        systemd.notify_ready(
            f"egress on vsock {info.egress}, " + ", ".join(m["name"] for m in info.mounts)
        )

        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            stop_reason = None
            while True:
                if (rc := eg.mitm.poll()) is not None:
                    stop_reason = f"egress proxy (mitmdump) exited with {rc}"
                    break
                if (rc := eg.listener.poll()) is not None:
                    stop_reason = f"vsock forwarder (ownenv-vsock) exited with {rc}"
                    break
                if (st := vm.state(name)) != RUNNING:
                    stop_reason = f"VM {name} is no longer running (state={st})"
                    break
                for s in syncs:
                    s.step()
                time.sleep(1)
            print(f"ownenv: a session process or the VM stopped ({stop_reason}); stopping", file=sys.stderr)
        finally:
            for s in syncs:
                s.step()
    return 0


def _release_hostnames(name: str) -> None:
    SessionInfo.path(name).unlink(missing_ok=True)
    systemd.reload_proxy()


def teardown(name: str) -> int:
    """Stop the VM, egress proxy unit, and release hostname claims (ExecStopPost)."""
    vm = backend()
    try:
        vm.stop(name, grace=SHUTDOWN_GRACE_S)
    finally:
        stop_vsock(name)
        stop_mitm(name)
        _release_hostnames(name)
    return 0
