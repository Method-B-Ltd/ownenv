"""Base image builder (`ownenv build`).

Boots a stock self-booting cloud image with no NIC, installs `ownenv-guest agent`
via a one-shot cloud-init NoCloud seed, runs the template's `provision.sh`
through the same vsock egress proxy sessions use, and publishes a flattened
qcow2 base image.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import shlex
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import chimage, modules
from .config import (
    DATA_DIR,
    GUEST_PATH,
    GUEST_PROXY_PORT,
    PROJECTS_DIR,
    SHARE,
    Project,
    Settings,
    Template,
    built_binary,
    resolve_project_modules,
    runtime_dir,
    user_port_range,
)
from .egress import egress, route_note
from .vmm import VmmError, VmSpec, backend
from .vmm.ch import ch_memory

BUILD_INSTANCE = "ownenv-build"
BUILD_CID = 42
GUEST_LIB = "/usr/local/lib/ownenv"
GUEST_BIN = f"{GUEST_LIB}/ownenv-guest"
GUEST_UNITS = (
    "ownenv-egress.service",
    "ownenv-local-dirs.service",
)
REQUIRED_GUEST_VERBS = ("agent", "forward")
NEEDRESTART_CONF_PATH = "/etc/needrestart/conf.d/90-ownenv.conf"
NEEDRESTART_CONF = (
    "# ownenv: never restart ownenv-ch-agent.service or ownenv-egress.service automatically.\n"
    "# Interactive session shells run inside ownenv-ch-agent.service's cgroup, so restarting\n"
    "# it kills the active session.\n"
    "$nrconf{override_rc}{qr(^ownenv-ch-agent\\.service$)} = 0;\n"
    "$nrconf{override_rc}{qr(^ownenv-egress\\.service$)} = 0;\n"
)


def _build_vsock_port(settings: Settings) -> int:
    return user_port_range(settings)[1]


def guest_binary() -> Path:
    return Path(built_binary(
        "ownenv-guest",
        "guest/target/release/ownenv-guest",
        "run: cargo build --release (in guest/)",
    ))


def _check_guest_binary(path: Path) -> None:
    """Verify ownenv-guest supports every subcommand the guest units invoke."""
    try:
        r = subprocess.run([str(path)], capture_output=True, text=True, timeout=10)
        out = r.stdout + r.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        raise VmmError(f"cannot run {path} to check it: {exc}") from None
    missing = [v for v in REQUIRED_GUEST_VERBS if f"ownenv-guest {v}" not in out]
    if missing:
        raise VmmError(
            f"{path} is too old for this ownenv: missing {', '.join(missing)} subcommand(s).\n"
            f"Build the current binary (cargo build --release in guest/) or set OWNENV_GUEST."
        )


def _guest_sha256(name: str, paths: list[str]) -> dict[str, str]:
    """Return `{path: sha256_hex}` for existing files in the guest (best-effort)."""
    quoted = " ".join(shlex.quote(p) for p in paths)
    res = backend().exec(
        name, "/bin/sh", "-c",
        f"export PATH={GUEST_PATH}; sha256sum {quoted} 2>/dev/null || true",
        check=False,
    )
    hashes: dict[str, str] = {}
    for line in res.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            hashes[parts[1].lstrip("*")] = parts[0]
    return hashes


def push_runtime_files(name: str) -> None:
    """Push `ownenv-guest` and `local-dirs.sh` into the guest when missing or changed.

    Skipping identical binaries preserves the running agent's inode so
    `/proc/<pid>/exe` does not become `(deleted)` on every session start.
    """
    binary = guest_binary()
    _check_guest_binary(binary)
    vm = backend()
    local_dirs = f"{GUEST_LIB}/local-dirs.sh"
    items = [
        (GUEST_BIN, binary.read_bytes()),
        (local_dirs, (SHARE / "guest" / "ownenv-local-dirs.sh").read_bytes()),
    ]
    current = _guest_sha256(name, [p for p, _ in items])
    pushed: list[str] = []
    for dest, data in items:
        if current.get(dest) != hashlib.sha256(data).hexdigest():
            vm.push(name, data, dest, mode="0755")
            pushed.append(dest)
    if pushed:
        quoted = " ".join(shlex.quote(p) for p in pushed)
        vm.exec(
            name, "/bin/sh", "-c",
            f"export PATH={GUEST_PATH}; "
            f"[ -d /sys/fs/selinux ] && chcon -t bin_t {quoted} 2>/dev/null || true",
            check=False,
        )


def push_units(name: str, template: Template) -> None:
    """Push guest systemd units unless the template declares them itself."""
    if template.declarative_units:
        return
    for unit in GUEST_UNITS:
        _push_unit(name, template, unit)
    if template.pkg_manager == "apt":
        vm = backend()
        has_nr = vm.exec(
            name, "/bin/sh", "-c", "[ -d /etc/needrestart/conf.d ]", check=False,
        )
        if has_nr.returncode == 0:
            vm.push(name, NEEDRESTART_CONF, NEEDRESTART_CONF_PATH, mode="0644")


def _push_unit(name: str, template: Template, unit: str) -> None:
    backend().push(name, (SHARE / "guest" / unit).read_text(), f"{template.unit_dir}/{unit}")


def push_ca(name: str, template: Template) -> None:
    ca = DATA_DIR / "ca" / "mitmproxy-ca-cert.pem"
    if not ca.exists():
        raise FileNotFoundError(f"{ca} missing; run `ownenv setup`")
    backend().push(name, ca.read_text(), template.ca_path)


def _push_runtime(name: str, template: Template) -> None:
    push_runtime_files(name)
    push_ca(name, template)
    if template.declarative_units:
        # Bootstrap egress for the initial build before declarative units exist.
        _push_unit(name, template, "ownenv-egress.service")
        return
    push_units(name, template)


def push_session_env(name: str, *, vsock_port: int, ca_path: str, **values: str) -> None:
    """Write `/etc/ownenv/session.env` with `OWNENV_<KEY>` entries."""
    env = {
        "LISTEN_HOST": "0.0.0.0",
        "LISTEN_PORT": str(GUEST_PROXY_PORT),
        "VSOCK_PORT": str(vsock_port),
        "FORWARD_ARGS": "",
        "EGRESS_PROXY": f"127.0.0.1:{GUEST_PROXY_PORT}",
        "EGRESS_CA": ca_path,
        **values,
    }
    backend().push(
        name,
        "".join(f"OWNENV_{k}={v}\n" for k, v in env.items()),
        "/etc/ownenv/session.env",
    )


def _start_guest_egress(name: str, vsock_port: int, ca_path: str) -> None:
    vm = backend()
    push_session_env(name, vsock_port=vsock_port, ca_path=ca_path)
    vm.exec(name, "systemctl", "daemon-reload")
    vm.exec(name, "systemctl", "start", "ownenv-egress.service")
    for _ in range(20):
        if vm.exec(name, "systemctl", "is-active", "ownenv-egress.service",
                   check=False).stdout == "active":
            return
        time.sleep(0.5)
    raise VmmError("guest egress forwarder did not start")


@contextmanager
def _build_lock():
    d = runtime_dir()
    d.mkdir(parents=True, exist_ok=True)
    fh = (d / "build.lock").open("w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        raise VmmError("another `ownenv build` is already running") from None
    try:
        yield
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def build(
    target: str | None = None,
    keep: bool = False,
    *,
    module_names: list[str] | None = None,
) -> int:
    with _build_lock():
        return _build(target, keep, module_names=module_names)


def grow_root_filesystem(name: str) -> None:
    """Expand the root partition and filesystem to fill the resized overlay."""
    backend().exec(name, "/bin/sh", "-c", f"""
        export PATH={GUEST_PATH}
        src=$(findmnt -no SOURCE /)
        dev=${{src%%\\[*}}
        fstype=$(findmnt -no FSTYPE /)
        disk=/dev/$(lsblk -no PKNAME "$dev" | head -1)
        part=${{dev##*[!0-9]}}
        if command -v growpart >/dev/null 2>&1; then
            growpart "$disk" "$part" || true
        elif command -v sfdisk >/dev/null 2>&1; then
            printf ', +\\n' | sfdisk --no-reread -N "$part" "$disk" && partx -u "$disk" || true
        fi
        case "$fstype" in
            btrfs) btrfs filesystem resize max / || true ;;
            xfs)   xfs_growfs / || true ;;
            *)     resize2fs "$dev" || true ;;
        esac
        df -h /
    """, check=False)


def _push_files(name: str, tree: Path) -> None:
    if not tree.is_dir():
        return
    vm = backend()
    for src in sorted(p for p in tree.rglob("*") if p.is_file()):
        dest = "/" + str(src.relative_to(tree))
        mode = "0755" if src.stat().st_mode & 0o111 else "0644"
        vm.push(name, src.read_bytes(), dest, mode=mode)
        print(f"  file {dest}")


def source_disk_path(template: str) -> Path:
    return chimage.cache_dir(f"{template}-source") / "base.qcow2"


def fetch_source(template: str | None = None, *, force: bool = False) -> Path:
    """Fetch or build TEMPLATE's source qcow2 using its `fetch.sh` script."""
    settings = Settings.load()
    tmpl = Template.load(template or settings.default_template)
    dest = source_disk_path(tmpl.name)
    if dest.exists() and not force:
        print(f"source image for {tmpl.name} already present: {dest} (use --force to re-fetch)")
        return dest
    if tmpl.fetch is None:
        raise VmmError(
            f"template {tmpl.name!r} has no fetch.sh.\n"
            f"Place a self-booting {tmpl.source_image} cloud image at {dest}."
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(["bash", str(tmpl.fetch), str(dest)])
    if res.returncode != 0:
        raise VmmError(
            f"fetching source image for {tmpl.name!r} failed ({tmpl.fetch} exited {res.returncode})"
        )
    if not dest.is_file():
        raise VmmError(f"{tmpl.fetch} exited 0 but did not create {dest}")
    print(f"source image ready: {dest}")
    return dest


def _source_disk(template: str, tmpl: Template) -> Path:
    disk = source_disk_path(template)
    if disk.exists():
        return disk
    if tmpl.fetch is not None:
        print(f"no source image for template {template!r}; fetching via {tmpl.fetch}")
        return fetch_source(template)
    raise VmmError(
        f"no source image for template {template!r} (looked for {disk}).\n"
        f"Place a self-booting {tmpl.source_image} cloud image there."
    )


def _bootstrap_seed_files(tmpl: Template) -> tuple[str, str, str]:
    """Return `(user_data, meta_data, network_config)` for the NoCloud build seed."""
    guest_b64 = base64.b64encode(guest_binary().read_bytes()).decode()
    unit_b64 = base64.b64encode(
        (SHARE / "guest" / "ownenv-ch-agent.service").read_bytes()
    ).decode()
    unit_path = f"{tmpl.unit_dir}/ownenv-ch-agent.service"
    # Label ownenv-guest as bin_t on SELinux-enforcing guests (e.g. Fedora) so
    # systemd (init_t) can execute it under /usr/local/lib/ownenv/.
    selinux_relabel = (
        f"[ -d /sys/fs/selinux ] && "
        f"{{ chcon -t bin_t {GUEST_BIN} 2>/dev/null || true; "
        f"restorecon {unit_path} 2>/dev/null || true; }} || true"
    )
    # --no-block avoids deadlocking cloud-final against multi-user.target,
    # which ownenv-ch-agent is ordered after (e.g. NixOS and Arch cloud-init).
    start_lines = (
        f'  - [ sh, -c, "{selinux_relabel}" ]\n'
        "  - [ systemctl, daemon-reload ]\n"
        "  - [ systemctl, start, --no-block, ownenv-ch-agent.service ]\n"
        if tmpl.declarative_units else
        f'  - [ sh, -c, "{selinux_relabel}" ]\n'
        "  - [ systemctl, daemon-reload ]\n"
        "  - [ systemctl, enable, --now, --no-block, ownenv-ch-agent.service ]\n"
    )
    # Disable cloud-init's growpart/resize_rootfs so it does not race our
    # grow_root_filesystem() and trigger ext4 errors=remount-ro.
    # Run NoCloud in local mode (`dsmode: local`) so bootcmd executes during
    # cloud-init-local (Before=network-pre.target, before networkd/NM wait-online
    # start): touching .skip-network prevents cloud-init-network from waiting
    # 120s for a non-existent NIC, and masking --now --no-block cancels queued
    # wait-online and time-wait-sync jobs (with --runtime fallback for read-only
    # /etc/systemd/system on declarative images like NixOS).
    skip_wait_online = (
        "touch /run/cloud-init/.skip-network 2>/dev/null || true; "
        "for u in systemd-networkd-wait-online.service "
        "NetworkManager-wait-online.service "
        "systemd-time-wait-sync.service; do "
        "systemctl mask --now --no-block $u 2>/dev/null "
        "|| systemctl mask --runtime --now --no-block $u 2>/dev/null || true; "
        "done"
    )
    user_data = (
        "#cloud-config\n"
        "growpart:\n"
        "  mode: 'off'\n"
        "resize_rootfs: false\n"
        "bootcmd:\n"
        f'  - [ cloud-init-per, once, ownenv-nomask, sh, -c, "{skip_wait_online}" ]\n'
        "write_files:\n"
        f"  - path: {GUEST_BIN}\n"
        "    encoding: b64\n"
        f"    content: {guest_b64}\n"
        "    permissions: '0755'\n"
        "    owner: root:root\n"
        f"  - path: {unit_path}\n"
        "    encoding: b64\n"
        f"    content: {unit_b64}\n"
        "    permissions: '0644'\n"
        "runcmd:\n"
        + start_lines
    )
    meta_data = (
        "instance-id: ownenv-build\n"
        "local-hostname: ownenv-build\n"
        "dsmode: local\n"
    )
    network_config = "network:\n  config: disabled\n"
    return user_data, meta_data, network_config


def _bootstrap_seed(tmpl: Template, *, dest: Path | None = None) -> Path:
    """Build a read-only CIDATA seed image that installs and starts the guest agent."""
    for tool in ("mkfs.vfat", "mcopy"):
        if shutil.which(tool) is None:
            raise VmmError(
                f"`ownenv build` needs {tool} to create the cloud-init seed "
                f"(install mtools and dosfstools)."
            )
    user_data, meta_data, network_config = _bootstrap_seed_files(tmpl)

    seed = dest if dest is not None else runtime_dir() / "build-seed.img"
    seed.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        (tdp / "user-data").write_text(user_data)
        (tdp / "meta-data").write_text(meta_data)
        (tdp / "network-config").write_text(network_config)
        seed.unlink(missing_ok=True)
        subprocess.run(
            ["dd", "if=/dev/zero", f"of={seed}", "bs=1M", "count=8", "status=none"],
            check=True,
        )
        subprocess.run(["mkfs.vfat", "-n", "CIDATA", str(seed)], check=True, capture_output=True)
        for f in ("meta-data", "user-data", "network-config"):
            subprocess.run(
                ["mcopy", "-i", str(seed), str(tdp / f), f"::{f}"],
                check=True, capture_output=True,
            )
    return seed


def _resolve_build_target(
    target: str | None,
    settings: Settings,
    module_names: list[str] | None,
) -> tuple[Template, modules.ResolvedModules, list[str]]:
    """Resolve build target (template name or project name) into `(template, resolved, default_build_mods)`."""
    if target is None:
        tmpl = Template.load(settings.default_template)
        chosen = module_names
    elif Template.exists(target) or target == "default":
        tmpl = Template.load(target)
        chosen = module_names
    elif (PROJECTS_DIR / f"{target}.toml").is_file():
        project = Project.load(target)
        tmpl, resolved = resolve_project_modules(project, settings, for_build=True)
        if module_names is not None:
            names = modules.select_names(
                module_names, settings.modules,
                template_requires=tmpl.requires, keep_template_requires=True,
            )
            resolved = modules.resolve(names)
        default_names = modules.select_names(
            None, settings.modules, template_requires=tmpl.requires, keep_template_requires=True,
        )
        default_build = modules.resolve(default_names).build_modules(tmpl.os_family, tmpl.pkg_manager)
        return tmpl, resolved, default_build
    else:
        tmpl = Template.load(target)
        chosen = module_names

    names = modules.select_names(
        chosen, settings.modules, template_requires=tmpl.requires, keep_template_requires=True,
    )
    resolved = modules.resolve(names)
    default_names = modules.select_names(
        None, settings.modules, template_requires=tmpl.requires, keep_template_requires=True,
    )
    default_build = modules.resolve(default_names).build_modules(tmpl.os_family, tmpl.pkg_manager)
    return tmpl, resolved, default_build


def _push_module_stage(name: str, tmpl: Template, resolved: modules.ResolvedModules) -> None:
    """Push module files, module list, packages, Nix modules, env, and provision scripts."""
    vm = backend()
    for mod in resolved.modules:
        if mod.files_dir:
            _push_files(name, mod.files_dir)
    vm.push(name, "".join(f"{n}\n" for n in resolved.names), "/run/ownenv-build/modules.txt")
    pkgs = resolved.packages(tmpl.pkg_manager)
    vm.push(name, "".join(f"{p}\n" for p in pkgs), "/run/ownenv-build/packages.txt")
    env_lines = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in resolved.env.items())
    vm.push(name, env_lines, "/run/ownenv-build/env.sh")
    if tmpl.pkg_manager == "nix":
        for mod in resolved.modules:
            if mod.nix_file:
                vm.push(name, mod.nix_file.read_text(), f"/run/ownenv-build/nix/{mod.name}.nix")
    idx = 0
    for mod in resolved.modules:
        for script in mod.provision_scripts(tmpl.os_family):
            dest = f"/run/ownenv-build/scripts/{idx:02d}-{mod.name}.sh"
            vm.push(name, script.read_text(), dest, mode="0755")
            idx += 1


def _build(
    target: str | None = None,
    keep: bool = False,
    *,
    module_names: list[str] | None = None,
) -> int:
    settings = Settings.load()
    tmpl, resolved, default_build = _resolve_build_target(target, settings, module_names)
    if problems := resolved.compatibility_problems(tmpl.os_family, tmpl.pkg_manager):
        raise VmmError("incompatible module(s):\n  " + "\n  ".join(problems))

    build_mods = resolved.build_modules(tmpl.os_family, tmpl.pkg_manager)
    key = modules.image_key(tmpl.name, build_mods, default_build)

    vm = backend()
    src = _source_disk(tmpl.name, tmpl)
    seed = _bootstrap_seed(tmpl)

    if vm.exists(BUILD_INSTANCE):
        print(f"removing stale {BUILD_INSTANCE}")
        vm.destroy(BUILD_INSTANCE)

    print(
        f"creating {BUILD_INSTANCE} from {tmpl.name} source image "
        f"(modules: {', '.join(resolved.names) or 'none'})"
    )
    vm.create(VmSpec(
        name=BUILD_INSTANCE,
        base_image=src,
        seed_disk=seed,
        disk=tmpl.build_disk,
        cid=BUILD_CID,
        memory=ch_memory(tmpl.build_memory),
    ))
    vm.boot(BUILD_INSTANCE)
    print("  booting source + cloud-init bootstrap")
    try:
        vm.wait_ready(BUILD_INSTANCE, timeout=300)
    except VmmError as exc:
        hint = (
            "\nThe source must be a cloud-init image so the seed can install the agent."
            if tmpl.declarative_units else ""
        )
        raise VmmError(f"{exc}{hint}") from None
    print(f"  agent up, CID {BUILD_CID}")

    grow_root_filesystem(BUILD_INSTANCE)

    port = _build_vsock_port(settings)
    try:
        _push_runtime(BUILD_INSTANCE, tmpl)
        if tmpl.ca_path.startswith("/usr/local/share/ca-certificates/"):
            vm.exec(BUILD_INSTANCE, "update-ca-certificates")
        elif tmpl.ca_path.startswith((
            "/etc/pki/ca-trust/source/anchors/",
            "/etc/ca-certificates/trust-source/anchors/",
        )):
            vm.exec(BUILD_INSTANCE, "update-ca-trust")
        _start_guest_egress(BUILD_INSTANCE, port, tmpl.ca_path)
        print("  guest egress forwarder active")

        with egress(
            name="build",
            vsock_port=port,
            vsock_socket=str(vm.vsock_path(BUILD_INSTANCE)),
            services=[],
            extra_allow=tmpl.allow_files,
            extra_allow_text=resolved.allow_text(for_build=True),
            settings=settings,
        ) as eg:
            print(f"  egress proxy up (loopback {eg.port}, {route_note()}); provisioning")
            _push_files(BUILD_INSTANCE, tmpl.files)
            _push_module_stage(BUILD_INSTANCE, tmpl, resolved)
            if tmpl.declarative_units:
                guest = guest_binary()
                _check_guest_binary(guest)
                vm.push(BUILD_INSTANCE, guest.read_bytes(), "/etc/nixos/ownenv-guest", mode="0755")
            vm.push(BUILD_INSTANCE, tmpl.provision.read_text(), "/root/provision.sh", mode="0755")
            result = vm.exec_streaming(
                BUILD_INSTANCE, "/bin/sh", "-c",
                f"export PATH={GUEST_PATH}; exec /root/provision.sh",
                prefix="  | ",
            )
            if result.returncode != 0:
                for line in eg.denials():
                    print(f"  denied: {line}")
                keep = True
                raise VmmError(
                    "provisioning failed (denials above, if any)\n"
                    f"  build VM kept for inspection: ownenv shell {BUILD_INSTANCE}\n"
                    f"  remove it with: ownenv rm {BUILD_INSTANCE}"
                )

        print("cleaning instance-specific state")
        vm.exec(
            BUILD_INSTANCE, "/bin/sh", "-c",
            f"export PATH={GUEST_PATH}; "
            "rm -rf /root/provision.sh /etc/ownenv/session.env /run/ownenv-build; "
            ": > /etc/machine-id; rm -f /etc/ssh/ssh_host_*; "
            "touch /etc/cloud/cloud-init.disabled 2>/dev/null || true; "
            "rm -rf /var/lib/cloud/instances /var/lib/cloud/instance; "
            "sync",
        )

        vm.stop(BUILD_INSTANCE)
        print(f"publishing image {key} (template {tmpl.name})")
        chimage.publish(
            key, vm.overlay_path(BUILD_INSTANCE),
            template=tmpl.name, modules=build_mods,
        )
        print(f"done: {chimage.cache_dir(key)}")
        return 0
    finally:
        seed.unlink(missing_ok=True)
        if not keep and vm.exists(BUILD_INSTANCE):
            vm.destroy(BUILD_INSTANCE)
