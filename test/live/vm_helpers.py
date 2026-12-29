"""Shared helpers for live Cloud Hypervisor VM tests under `test/live/`."""

from __future__ import annotations

import json
import shlex
import subprocess
from contextlib import contextmanager
from pathlib import Path

from ownenv import config, egress, image, modules
from ownenv.vmm import VmSpec, backend

BOOTSTRAP_TIMEOUT_S = 90
SESSION_BOOT_TIMEOUT_S = 90
LIVE_EGRESS_PORT = 5989

MIB = 1 << 20
GIB = 1 << 30


def sh(vm, vm_name: str, script: str, *, check: bool = True):
    """Run a `/bin/sh` snippet in the guest with `config.GUEST_PATH` exported."""
    return vm.exec(
        vm_name, "/bin/sh", "-c", f"export PATH={config.GUEST_PATH}\n{script}", check=check,
    )


def setpriv_prefix() -> str:
    uid = config.GUEST_UID
    return f"setpriv --reuid {uid} --regid {uid} --init-groups"


def as_guest_login(vm, vm_name: str, script: str, *, check: bool = True):
    """Run SCRIPT in a login `bash` shell as the unprivileged guest user."""
    return sh(
        vm, vm_name,
        f"{setpriv_prefix()} "
        f"env HOME={config.GUEST_HOME} USER={config.GUEST_USER} LOGNAME={config.GUEST_USER} "
        f"PATH={config.GUEST_PATH} bash -lc {shlex.quote(script)}",
        check=check,
    )


@contextmanager
def running_vm(spec: VmSpec, *, timeout: int = SESSION_BOOT_TIMEOUT_S):
    """Create, boot, and wait for a disposable VM, destroying it unconditionally on exit."""
    vm = backend()
    try:
        if vm.exists(spec.name):
            vm.destroy(spec.name)
        vm.create(spec)
        vm.boot(spec.name)
        vm.wait_ready(spec.name, timeout=timeout)
        yield vm
    finally:
        if vm.exists(spec.name):
            vm.destroy(spec.name)


@contextmanager
def guest_egress(
    vm,
    vm_name: str,
    tmpl: config.Template,
    resolved: modules.ResolvedModules,
    *,
    vsock_port: int = LIVE_EGRESS_PORT,
    extra_env: dict[str, str] | None = None,
):
    """Push session env, restart `ownenv-egress.service`, and run the host egress proxy."""
    image.push_session_env(
        vm_name,
        vsock_port=vsock_port,
        ca_path=tmpl.ca_path,
        **(extra_env or {}),
    )
    vm.exec(vm_name, "systemctl", "daemon-reload")
    vm.exec(vm_name, "systemctl", "restart", "ownenv-egress.service")
    with egress.egress(
        name=vm_name,
        vsock_port=vsock_port,
        vsock_socket=str(vm.vsock_path(vm_name)),
        services=[],
        extra_allow=[],
        extra_allow_text=resolved.allow_text(for_build=False),
        settings=config.Settings.load(),
    ) as eg:
        yield eg


def check_selinux(vm, vm_name: str, *bin_paths: str) -> None:
    """On SELinux guests, assert Enforcing mode and `bin_t` on each path."""
    ls_cmd = f" ls -Z {' '.join(shlex.quote(p) for p in bin_paths)};" if bin_paths else ""
    lines = sh(
        vm, vm_name,
        f"if [ -d /sys/fs/selinux ]; then getenforce;{ls_cmd} else echo NONE; fi",
    ).stdout.splitlines()
    if not lines or lines[0].strip() == "NONE":
        return
    assert lines[0].strip() == "Enforcing", f"expected SELinux Enforcing, got {lines}"
    labels = "\n".join(lines[1:])
    for path in bin_paths:
        assert any(path in line and "bin_t" in line for line in lines[1:]), (
            f"{path} missing bin_t label:\n{labels}"
        )


def find_built_image(template: str) -> tuple[Path, list[str]]:
    """Locate the richest built base image for TEMPLATE under `ch/base/`."""
    base_root = config.DATA_DIR / "ch" / "base"
    if not base_root.is_dir():
        raise FileNotFoundError(f"no base images directory at {base_root}")

    candidates: list[tuple[int, Path, list[str]]] = []
    for entry in sorted(base_root.iterdir()):
        if not entry.is_dir() or entry.name.endswith("-source"):
            continue
        qcow2 = entry / "base.qcow2"
        if not qcow2.is_file():
            continue
        manifest = entry / "base.json"
        if manifest.is_file():
            meta = json.loads(manifest.read_text())
            if meta.get("template") != template:
                continue
            mods = list(meta.get("modules") or [])
            candidates.append((len(mods), qcow2, mods))
        elif entry.name == template:
            candidates.append((0, qcow2, []))

    if not candidates:
        raise FileNotFoundError(
            f"no built base image found for template {template!r} under {base_root} "
            f"(build one with: ownenv build {template})"
        )
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, qcow2, mods = candidates[0]
    return qcow2, mods


def discover_built_templates() -> list[str]:
    found: list[str] = []
    templates_dir = config.SHARE / "templates"
    for entry in sorted(templates_dir.iterdir()):
        if not (entry / "provision.sh").is_file():
            continue
        try:
            find_built_image(entry.name)
        except FileNotFoundError:
            continue
        found.append(entry.name)
    return found


def pick_built_image(*, prefer_modules: tuple[str, ...] = ()) -> tuple[str, Path]:
    """Pick a single built base image, preferring ones matching PREFER_MODULES."""
    templates = discover_built_templates()
    if not templates:
        raise FileNotFoundError("no built base images found under ch/base/")

    chosen = max(
        templates,
        key=lambda name: sum(1 for m in prefer_modules if m in find_built_image(name)[1]),
    )
    qcow2, _ = find_built_image(chosen)
    return chosen, qcow2


def virtual_size_bytes(qcow2: Path) -> int:
    r = subprocess.run(
        ["qemu-img", "info", "--output=json", str(qcow2)],
        check=True, capture_output=True, text=True,
    )
    return int(json.loads(r.stdout)["virtual-size"])
