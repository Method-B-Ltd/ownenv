"""Pluggable feature modules: loading, validation, dependency resolution, and merging."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import (
    CACHE_DIR,
    DATA_DIR,
    GUEST_HOME,
    MODULES_DIR,
    NAME_RE,
    SHARE,
    SYSTEM_MODULES_DIR,
    ConfigError,
    Service,
    _read_toml,
    parse_service,
)

_ALLOWED_KEYS = frozenset({
    "description",
    "requires",
    "allow",
    "build_allow",
    "cacheable_hosts",
    "local",
    "host_services",
    "packages",
    "env",
    "services",
    "mounts",
})
_ALLOWED_MOUNT_KEYS = frozenset({
    "tag", "kind", "host", "guest", "scope", "shared_host", "sync_files", "binds",
})
_ALLOWED_BIND_KEYS = frozenset({"src", "dst", "mode"})
_DSTDOMAIN_RE = re.compile(
    r"^\.?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$"
)


def _check_dstdomain(value: str, path: Path) -> str:
    host = value.strip().lower()
    if not _DSTDOMAIN_RE.match(host):
        raise ConfigError(
            f"{path}: invalid cacheable_hosts entry {value!r} "
            f"(expected a Squid dstdomain such as 'pypi.org' or '.archive.ubuntu.com')"
        )
    return host


def _check_rel_path(value: str, label: str, path: Path) -> str:
    if not isinstance(value, str) or not value or value.startswith("/"):
        raise ConfigError(f"{path}: {label} {value!r} must be a non-empty relative path")
    parts = Path(value).parts
    if not parts or any(p in (".", "..") for p in parts):
        raise ConfigError(f"{path}: {label} {value!r} must not contain '.' or '..'")
    return value


def _expand_guest(value: str, label: str, path: Path) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{path}: {label} must be a non-empty path")
    expanded = value.replace("$HOME", GUEST_HOME)
    if not expanded.startswith("/"):
        raise ConfigError(f"{path}: {label} {value!r} must be an absolute guest path")
    return expanded


def _str_list(raw: dict, key: str, path: Path) -> tuple[str, ...]:
    val = raw.get(key, [])
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ConfigError(f"{path}: '{key}' must be a list of strings")
    return tuple(val)


@dataclass(frozen=True)
class GuestBind:
    """Bind mount inside the guest from `<mount.guest>/<src>` to `<dst>`."""

    src: str
    dst: str
    mode: str = "0700"


@dataclass(frozen=True)
class ModuleMount:
    """Host-backed virtiofs state or cache mount declared by a module."""

    tag: str
    kind: str
    host: str
    guest: str
    scope: str = "shared"
    shared_host: str | None = None
    sync_files: tuple[str, ...] = ()
    binds: tuple[GuestBind, ...] = ()

    def host_path(self, project_name: str, *, isolated: bool = False) -> Path:
        if self.kind == "cache":
            return CACHE_DIR / self.host
        if self.scope == "per-project" or isolated:
            return DATA_DIR / "agents" / project_name / self.host
        return DATA_DIR / "agents" / self.host

    def shared_sync_path(self) -> Path | None:
        if not self.sync_files:
            return None
        return DATA_DIR / "agents" / (self.shared_host or f"{self.host}-shared")


def _parse_mount(spec: object, mod_name: str, idx: int, path: Path) -> ModuleMount:
    if not isinstance(spec, dict):
        raise ConfigError(f"{path}: mounts[{idx}] must be a table")
    if unknown := set(spec) - _ALLOWED_MOUNT_KEYS:
        raise ConfigError(f"{path}: mounts[{idx}] has unknown key(s) {', '.join(sorted(unknown))}")
    kind = spec.get("kind")
    if kind not in ("state", "cache"):
        raise ConfigError(f"{path}: mounts[{idx}].kind must be 'state' or 'cache'")
    scope = spec.get("scope", "shared")
    if scope not in ("shared", "per-project"):
        raise ConfigError(f"{path}: mounts[{idx}].scope must be 'shared' or 'per-project'")
    if kind == "cache" and scope != "shared":
        raise ConfigError(f"{path}: mounts[{idx}] cache mounts must use scope = 'shared'")
    host = _check_rel_path(spec.get("host", ""), f"mounts[{idx}].host", path)
    guest = _expand_guest(spec.get("guest", ""), f"mounts[{idx}].guest", path)
    tag = spec.get("tag") or f"mod-{mod_name}-{idx}"
    if not isinstance(tag, str) or not tag:
        raise ConfigError(f"{path}: mounts[{idx}].tag must be a non-empty string")
    shared_host = spec.get("shared_host")
    if shared_host is not None:
        shared_host = _check_rel_path(shared_host, f"mounts[{idx}].shared_host", path)
    sync_files = tuple(
        _check_rel_path(f, f"mounts[{idx}].sync_files", path)
        for f in _str_list(spec, "sync_files", path)
    )
    binds_raw = spec.get("binds", [])
    if not isinstance(binds_raw, list):
        raise ConfigError(f"{path}: mounts[{idx}].binds must be a list")
    binds: list[GuestBind] = []
    for b_idx, b in enumerate(binds_raw):
        if not isinstance(b, dict):
            raise ConfigError(f"{path}: mounts[{idx}].binds[{b_idx}] must be a table")
        if unknown := set(b) - _ALLOWED_BIND_KEYS:
            raise ConfigError(
                f"{path}: mounts[{idx}].binds[{b_idx}] unknown key(s) {', '.join(sorted(unknown))}"
            )
        src = _check_rel_path(b.get("src", ""), f"mounts[{idx}].binds[{b_idx}].src", path)
        dst = _expand_guest(b.get("dst", ""), f"mounts[{idx}].binds[{b_idx}].dst", path)
        mode = str(b.get("mode", "0700"))
        binds.append(GuestBind(src=src, dst=dst, mode=mode))
    return ModuleMount(
        tag=tag, kind=kind, host=host, guest=guest, scope=scope,
        shared_host=shared_host, sync_files=sync_files, binds=tuple(binds),
    )


@dataclass(frozen=True)
class Module:
    """One pluggable feature module loaded from a module directory."""

    name: str
    dir: Path
    description: str = ""
    requires: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()
    build_allow: tuple[str, ...] = ()
    cacheable_hosts: tuple[str, ...] = ()
    local: tuple[str, ...] = ()
    host_services: tuple[str, ...] = ()
    packages: dict[str, tuple[str, ...]] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    services: dict[str, Service] = field(default_factory=dict)
    mounts: tuple[ModuleMount, ...] = ()

    @classmethod
    def search_dirs(cls) -> tuple[Path, ...]:
        return (MODULES_DIR, SYSTEM_MODULES_DIR, SHARE / "modules")

    @classmethod
    def load(cls, name: str) -> Module:
        if not NAME_RE.match(name):
            raise ConfigError(f"invalid module name {name!r}")
        for base in cls.search_dirs():
            d = base / name
            if (d / "module.toml").is_file():
                return cls._from_dir(name, d)
        searched = ", ".join(str(b / name) for b in cls.search_dirs())
        raise ConfigError(f"no such module {name!r} (looked in {searched})")

    @classmethod
    def available(cls) -> dict[str, Module]:
        """All discoverable modules, with user/system overrides taking precedence."""
        found: dict[str, Module] = {}
        for base in reversed(cls.search_dirs()):
            if not base.is_dir():
                continue
            for entry in sorted(base.iterdir()):
                if entry.is_dir() and (entry / "module.toml").is_file():
                    found[entry.name] = cls._from_dir(entry.name, entry)
        return dict(sorted(found.items()))

    @classmethod
    def _from_dir(cls, name: str, d: Path) -> Module:
        manifest = d / "module.toml"
        raw = _read_toml(manifest)
        if unknown := set(raw) - _ALLOWED_KEYS:
            raise ConfigError(f"{manifest}: unknown key(s) {', '.join(sorted(unknown))}")
        desc = raw.get("description", "")
        if not isinstance(desc, str):
            raise ConfigError(f"{manifest}: 'description' must be a string")

        pkgs_raw = raw.get("packages", {})
        if not isinstance(pkgs_raw, dict):
            raise ConfigError(f"{manifest}: 'packages' must be a table")
        packages: dict[str, tuple[str, ...]] = {}
        for mgr, items in pkgs_raw.items():
            if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
                raise ConfigError(f"{manifest}: packages.{mgr} must be a list of strings")
            packages[mgr] = tuple(items)

        env_raw = raw.get("env", {})
        if not isinstance(env_raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env_raw.items()
        ):
            raise ConfigError(f"{manifest}: 'env' must be a table of strings")

        services_raw = raw.get("services", {})
        if not isinstance(services_raw, dict):
            raise ConfigError(f"{manifest}: 'services' must be a table")
        services = {
            sname: parse_service(sname, spec, manifest)
            for sname, spec in services_raw.items()
        }

        mounts_raw = raw.get("mounts", [])
        if not isinstance(mounts_raw, list):
            raise ConfigError(f"{manifest}: 'mounts' must be a list of tables")
        mounts = tuple(_parse_mount(m, name, i, manifest) for i, m in enumerate(mounts_raw))

        return cls(
            name=name,
            dir=d,
            description=desc,
            requires=_str_list(raw, "requires", manifest),
            allow=_str_list(raw, "allow", manifest),
            build_allow=_str_list(raw, "build_allow", manifest),
            cacheable_hosts=tuple(
                _check_dstdomain(h, manifest) for h in _str_list(raw, "cacheable_hosts", manifest)
            ),
            local=_str_list(raw, "local", manifest),
            host_services=_str_list(raw, "host_services", manifest),
            packages=packages,
            env=dict(env_raw),
            services=services,
            mounts=mounts,
        )

    @property
    def files_dir(self) -> Path | None:
        d = self.dir / "files"
        return d if d.is_dir() else None

    @property
    def about_file(self) -> Path | None:
        f = self.dir / "about.md"
        return f if f.is_file() else None

    @property
    def nix_file(self) -> Path | None:
        f = self.dir / "module.nix"
        return f if f.is_file() else None

    def provision_scripts(self, os_family: str) -> list[Path]:
        candidates = (
            (self.dir / f"provision.{os_family}.sh",)
            if os_family == "nixos" else
            (self.dir / "provision.sh", self.dir / f"provision.{os_family}.sh")
        )
        return [p for p in candidates if p.is_file()]

    def all_provision_scripts(self) -> list[Path]:
        return sorted(self.dir.glob("provision*.sh"))

    def has_build_step(self, os_family: str, pkg_manager: str) -> bool:
        return bool(
            self.packages.get(pkg_manager)
            or self.provision_scripts(os_family)
            or self.files_dir is not None
            or (pkg_manager == "nix" and self.nix_file is not None)
        )

    def compatibility_problem(self, os_family: str, pkg_manager: str) -> str | None:
        if (
            self.packages
            and pkg_manager not in self.packages
            and not (pkg_manager == "nix" and self.nix_file is not None)
        ):
            return f"module {self.name!r} has no packages for {pkg_manager!r}"
        if (
            pkg_manager != "nix"
            and self.all_provision_scripts()
            and not self.provision_scripts(os_family)
        ):
            return f"module {self.name!r} has no provision script for {os_family!r}"
        return None


def _dedupe(items) -> list:
    seen: set = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def select_names(
    configured: list[str] | None,
    defaults: list[str],
    *,
    template_requires: list[str] = (),
    keep_template_requires: bool = False,
) -> list[str]:
    """Combine template requirements, global defaults, and a project's module list."""
    base = _dedupe([*template_requires, *defaults])
    if configured is None:
        return base
    modifiers = [x for x in configured if x.startswith(("+", "-"))]
    if modifiers and len(modifiers) != len(configured):
        raise ConfigError(
            "modules: cannot mix bare names with '+'/'-' modifiers; "
            "use either a full list or only '+name'/'-name' deltas"
        )
    if modifiers:
        selected = list(base)
        req_set = set(template_requires)
        for item in configured:
            op, name = item[0], item[1:]
            if not NAME_RE.match(name):
                raise ConfigError(f"modules: invalid module name {item!r}")
            if op == "+":
                if name not in selected:
                    selected.append(name)
            elif name in selected and not (keep_template_requires and name in req_set):
                selected.remove(name)
        return selected
    for name in configured:
        if not NAME_RE.match(name):
            raise ConfigError(f"modules: invalid module name {name!r}")
    return _dedupe([*template_requires, *configured])


@dataclass(frozen=True)
class ResolvedModules:
    """Topologically ordered, merged result of a module selection."""

    modules: tuple[Module, ...]

    @property
    def names(self) -> list[str]:
        return [m.name for m in self.modules]

    @property
    def local(self) -> list[str]:
        return _dedupe(p for m in self.modules for p in m.local)

    @property
    def env(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for m in self.modules:
            out.update(m.env)
        return out

    @property
    def services(self) -> dict[str, Service]:
        out: dict[str, Service] = {}
        for m in self.modules:
            out.update(m.services)
        return out

    @property
    def host_services(self) -> list[str]:
        return _dedupe(
            s for m in self.modules for s in (*m.services.keys(), *m.host_services)
        )

    @property
    def mounts(self) -> list[ModuleMount]:
        return [mt for m in self.modules for mt in m.mounts]

    def packages(self, pkg_manager: str) -> list[str]:
        return _dedupe(p for m in self.modules for p in m.packages.get(pkg_manager, ()))

    def build_modules(self, os_family: str, pkg_manager: str) -> list[str]:
        return sorted(m.name for m in self.modules if m.has_build_step(os_family, pkg_manager))

    def allow_text(self, *, for_build: bool = False) -> str:
        parts: list[str] = []
        for m in self.modules:
            hosts = _dedupe((*m.allow, *m.build_allow)) if for_build else list(m.allow)
            if hosts:
                parts.append(f"\n# module: {m.name}\n" + "\n".join(hosts) + "\n")
        return "".join(parts)

    def compatibility_problems(self, os_family: str, pkg_manager: str) -> list[str]:
        return [
            p for m in self.modules
            if (p := m.compatibility_problem(os_family, pkg_manager)) is not None
        ]

    def about_sections(self) -> list[tuple[str, str]]:
        out = []
        for m in self.modules:
            if m.about_file:
                out.append((m.name, m.about_file.read_text().strip()))
        return out


def resolve(names: list[str]) -> ResolvedModules:
    """Load NAMES and their transitive `requires` in topological dependency order."""
    ordered: list[Module] = []
    state: dict[str, int] = {}  # 1 = visiting, 2 = done

    def visit(name: str, trail: list[str]) -> None:
        st = state.get(name, 0)
        if st == 2:
            return
        if st == 1:
            cycle = " -> ".join([*trail, name])
            raise ConfigError(f"cyclic module dependency: {cycle}")
        state[name] = 1
        mod = Module.load(name)
        for dep in mod.requires:
            visit(dep, [*trail, name])
        state[name] = 2
        ordered.append(mod)

    for name in _dedupe(names):
        visit(name, [])
    return ResolvedModules(tuple(ordered))


def image_key(template: str, build_mods: list[str], default_build_mods: list[str]) -> str:
    """Directory name under `ch/base/` for TEMPLATE with BUILD_MODS."""
    want = sorted(set(build_mods))
    if want == sorted(set(default_build_mods)):
        return template
    digest = hashlib.sha256("\n".join(want).encode()).hexdigest()[:12]
    return f"{template}-{digest}"
