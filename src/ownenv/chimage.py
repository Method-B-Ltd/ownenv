"""Per-template Cloud Hypervisor base images (read-only self-booting qcow2 disks)."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import DATA_DIR
from .modules import image_key


@dataclass(frozen=True)
class BootInputs:
    base: Path


def cache_dir(key: str) -> Path:
    return DATA_DIR / "ch" / "base" / key


def _qemu_img() -> str:
    return os.environ.get("OWNENV_QEMU_IMG", "qemu-img")


def manifest_path(key: str) -> Path:
    return cache_dir(key) / "base.json"


def baked_modules(key: str) -> list[str] | None:
    """Sorted build-time module names recorded for KEY, or None for unmanifested images."""
    path = manifest_path(key)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    mods = raw.get("modules")
    return list(mods) if isinstance(mods, list) else None


def publish(
    key: str,
    overlay: Path,
    *,
    template: str | None = None,
    modules: list[str] | None = None,
) -> BootInputs:
    """Flatten a stopped VM's overlay into a standalone base image under KEY."""
    d = cache_dir(key)
    d.mkdir(parents=True, exist_ok=True)
    base = d / "base.qcow2"
    tmp = d / "base.qcow2.new"
    tmp.unlink(missing_ok=True)
    try:
        subprocess.run(
            [_qemu_img(), "convert", "-O", "qcow2", str(overlay), str(tmp)],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(
            f"qemu-img convert failed for image {key!r}: "
            f"{(exc.stderr or exc.stdout or '').strip() or exc}"
        ) from None
    os.replace(tmp, base)
    if template is not None or modules is not None:
        meta = {"template": template or key, "modules": sorted(set(modules or []))}
        manifest_path(key).write_text(json.dumps(meta, indent=2) + "\n")
    return BootInputs(base)


def boot_inputs(key: str) -> BootInputs:
    """Return the prepared base image for KEY, or raise FileNotFoundError."""
    base = cache_dir(key) / "base.qcow2"
    if not base.exists():
        raise FileNotFoundError(
            f"base image {key!r} is not built (missing {base}).\n"
            f"Build it with: ownenv build {key}"
        )
    return BootInputs(base)


def resolve_boot_inputs(
    template: str,
    need_modules: list[str],
    default_build_modules: list[str],
    *,
    project_name: str | None = None,
) -> BootInputs:
    """Locate a built base image covering NEED_MODULES (reusing TEMPLATE when it is a superset)."""
    want = set(need_modules)
    exact_key = image_key(template, need_modules, default_build_modules)
    exact = cache_dir(exact_key) / "base.qcow2"
    if exact.exists():
        have = baked_modules(exact_key)
        if have is None or want <= set(have):
            return BootInputs(exact)

    default_base = cache_dir(template) / "base.qcow2"
    if default_base.exists():
        have = baked_modules(template)
        if have is None or want <= set(have):
            return BootInputs(default_base)
        missing = sorted(want - set(have))
        hint = (
            f"ownenv build {project_name}" if project_name
            else f"ownenv build {template}"
        )
        raise FileNotFoundError(
            f"base image {template!r} is missing module(s): {', '.join(missing)}.\n"
            f"Build an image for this project with: {hint}\n"
            f"(or add them to config.toml and run: ownenv build {template})"
        )

    target = project_name if exact_key != template and project_name else template
    raise FileNotFoundError(
        f"base image for template {template!r} is not built (missing {default_base}).\n"
        f"Build it with: ownenv build {target}"
    )
