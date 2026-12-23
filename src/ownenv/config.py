"""Configuration, templates, and project lookup.

All configuration lives under XDG directories outside any sandboxed tree so an
agent cannot widen its own egress or filesystem rules. Each project root mounts
at `/workspace/<basename>`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tomllib
from dataclasses import MISSING, dataclass, field, fields
from pathlib import Path

APP = "ownenv"


def _xdg(var: str, default: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / default) / APP


CONFIG_DIR = _xdg("XDG_CONFIG_HOME", ".config")
DATA_DIR = _xdg("XDG_DATA_HOME", ".local/share")
CACHE_DIR = _xdg("XDG_CACHE_HOME", ".cache")
STATE_DIR = _xdg("XDG_STATE_HOME", ".local/state")

PROJECTS_DIR = CONFIG_DIR / "projects"
TEMPLATES_DIR = CONFIG_DIR / "templates"
MODULES_DIR = CONFIG_DIR / "modules"
SYSTEM_MODULES_DIR = Path("/etc/ownenv/modules")
LOG_DIR = STATE_DIR / "log"
DEFAULT_TEMPLATE = "ubuntu"

_SOURCE = Path(__file__).resolve().parent.parent.parent
FROM_CHECKOUT = (_SOURCE / "pyproject.toml").is_file() and (_SOURCE / "share").is_dir()

SHARE = _SOURCE / "share" if FROM_CHECKOUT else Path("/usr/share/ownenv")
LIBDIR = Path("/usr/lib/ownenv")


def find_tool(name: str) -> str | None:
    """Locate a user- or package-installed tool (`~/.local/bin`, LIBDIR, then PATH)."""
    for found in (Path.home() / ".local/bin" / name, LIBDIR / name, shutil.which(name)):
        if found and Path(found).exists():
            return str(found)
    return None


def built_binary(
    name: str,
    checkout_path: str,
    how: str,
    *,
    on_path: bool = True,
    env_var: str | None = None,
) -> str:
    """Locate a built binary via env override, PATH (optional), checkout, or LIBDIR."""
    if env_var and (override := os.environ.get(env_var)):
        if not Path(override).exists():
            raise FileNotFoundError(f"{env_var}={override} does not exist")
        return override
    if on_path and (found := shutil.which(name)):
        return found
    candidates = [_SOURCE / checkout_path] if FROM_CHECKOUT else []
    candidates.append(LIBDIR / name)
    for path in candidates:
        if path.is_file():
            return str(path)
    raise FileNotFoundError(
        f"{name} not built; {how}" if FROM_CHECKOUT
        else f"{LIBDIR / name} is missing; reinstall the ownenv package"
    )


# Guest-side vsock port for `expose` (guest port space is per-VM).
GUEST_EXPOSE_VSOCK_PORT = 7000
# Guest loopback proxy port baked into base images (/etc/environment, apt, docker).
GUEST_PROXY_PORT = 8080


def runtime_dir(project: str | None = None) -> Path:
    """Per-session runtime directory (managed by systemd RuntimeDirectory=)."""
    base = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / APP
    return base / project if project else base


def expose_socket(project: str, port: int) -> Path:
    """Host unix socket path for an exposed guest port."""
    return runtime_dir(project) / "expose" / f"{port}.sock"


class ConfigError(Exception):
    """Malformed or missing configuration."""


@dataclass(frozen=True)
class Service:
    """Host service reachable from a guest.

    Proxied (`host = "name.host"`, TCP only): routed via mitmproxy.
    Direct (`guest_port = N`, TCP or `unix:/path`): dedicated vsock forwarder.
    """

    name: str
    connect: str
    host: str | None = None
    guest_port: int | None = None

    @property
    def is_direct(self) -> bool:
        return self.guest_port is not None

    @property
    def unix_path(self) -> str | None:
        return self.connect[5:] if self.connect.startswith("unix:") else None

    @property
    def tcp(self) -> tuple[str, int] | None:
        if self.unix_path:
            return None
        addr, _, port = self.connect.rpartition(":")
        return addr, int(port)


def parse_service(name: str, spec: object, path: Path) -> Service:
    """Validate and construct a `Service` from a TOML table."""
    if not isinstance(spec, dict):
        raise ConfigError(f"{path}: service {name!r} must be a table")
    if "connect" not in spec:
        raise ConfigError(f"{path}: service {name!r} is missing 'connect'")
    svc = Service(
        name=name,
        connect=spec["connect"],
        host=spec.get("host"),
        guest_port=spec.get("guest_port"),
    )
    if bool(svc.host) == bool(svc.is_direct):
        raise ConfigError(
            f"{path}: service {name!r} needs exactly one of 'host' "
            f"(proxied) or 'guest_port' (direct vsock forwarder)"
        )
    if svc.unix_path and not svc.is_direct:
        raise ConfigError(
            f"{path}: service {name!r} has a unix socket for 'connect', "
            f"which the proxy cannot target; give it a 'guest_port' instead"
        )
    return svc


@dataclass(frozen=True)
class Template:
    """Base image recipe loaded from a template directory."""

    name: str = DEFAULT_TEMPLATE
    dir: Path | None = None
    source_image: str = "Ubuntu 26.04"
    os_family: str = "debian"
    pkg_manager: str = "apt"
    requires: list[str] = field(default_factory=list)
    # NixOS keeps /etc/systemd/system read-only, so bootstrap units go under /run.
    unit_dir: str = "/etc/systemd/system"
    # True when the guest image declares ownenv's units itself (e.g. NixOS).
    declarative_units: bool = False
    ca_path: str = "/usr/local/share/ca-certificates/ownenv-egress.crt"
    build_disk: str = ""
    build_memory: str = "4GiB"

    @classmethod
    def exists(cls, name: str) -> bool:
        return any((d / "provision.sh").exists() for d in (TEMPLATES_DIR / name, SHARE / "templates" / name))

    @classmethod
    def load(cls, name: str = DEFAULT_TEMPLATE) -> Template:
        shipped = SHARE / "templates" / name
        for d in (TEMPLATES_DIR / name, shipped):
            if (d / "provision.sh").exists():
                return cls._from_dir(name, d)
        raise ConfigError(
            f"no such template {name!r}\n"
            f"  looked for provision.sh in {TEMPLATES_DIR / name} and {shipped}"
        )

    @classmethod
    def _from_dir(cls, name: str, d: Path) -> Template:
        manifest = d / "template.toml"
        raw = _read_toml(manifest) if manifest.exists() else {}
        defaults = cls()
        allowed = {f for f in defaults.__dataclass_fields__ if f not in ("name", "dir")}
        if unknown := set(raw) - allowed:
            raise ConfigError(f"{manifest}: unknown key(s) {', '.join(sorted(unknown))}")
        req = raw.get("requires", [])
        if not isinstance(req, list) or not all(isinstance(x, str) for x in req):
            raise ConfigError(f"{manifest}: 'requires' must be a list of strings")
        return cls(
            name=name,
            dir=d,
            source_image=raw.get("source_image", defaults.source_image),
            os_family=raw.get("os_family", defaults.os_family),
            pkg_manager=raw.get("pkg_manager", defaults.pkg_manager),
            requires=list(req),
            unit_dir=raw.get("unit_dir", defaults.unit_dir),
            declarative_units=bool(raw.get("declarative_units", defaults.declarative_units)),
            ca_path=raw.get("ca_path", defaults.ca_path),
            build_disk=raw.get("build_disk", defaults.build_disk),
            build_memory=raw.get("build_memory", defaults.build_memory),
        )

    @property
    def provision(self) -> Path:
        assert self.dir is not None
        return self.dir / "provision.sh"

    @property
    def fetch(self) -> Path | None:
        """Optional host script that fetches or builds this template's source qcow2."""
        if self.dir is None:
            return None
        f = self.dir / "fetch.sh"
        return f if f.is_file() else None

    @property
    def files(self) -> Path:
        """Tree copied into the guest before provisioning."""
        assert self.dir is not None
        return self.dir / "files"

    @property
    def about(self) -> Path | None:
        if self.dir is None:
            return None
        f = self.dir / "about.md"
        return f if f.is_file() else None

    @property
    def session_allow_files(self) -> list[Path]:
        return [
            TEMPLATES_DIR / self.name / "allow.list",
            SHARE / "templates" / self.name / "allow.list",
        ]

    @property
    def allow_files(self) -> list[Path]:
        """Build-time allowlist additions (user overrides and shipped defaults)."""
        return [
            TEMPLATES_DIR / self.name / "build-allow.list",
            SHARE / "templates" / self.name / "build-allow.list",
        ]


@dataclass
class Settings:
    """Global settings from config.toml."""

    default_template: str = DEFAULT_TEMPLATE
    modules: list[str] = field(default_factory=list)
    vsock_port_range: tuple[int, int] = (5000, 5999)
    services: dict[str, Service] = field(default_factory=dict)

    @classmethod
    def load(cls) -> Settings:
        path = CONFIG_DIR / "config.toml"
        if not path.exists():
            return cls()
        raw = _read_toml(path)
        default_template = raw.get("default_template", DEFAULT_TEMPLATE)
        if not isinstance(default_template, str) or not default_template:
            raise ConfigError(f"{path}: 'default_template' must be a non-empty string")
        mods = raw.get("modules", [])
        if not isinstance(mods, list) or not all(isinstance(x, str) for x in mods):
            raise ConfigError(f"{path}: 'modules' must be a list of strings")
        services = {
            name: parse_service(name, spec, path)
            for name, spec in (raw.get("services") or {}).items()
        }
        lo, hi = raw.get("vsock_port_range", [5000, 5999])
        return cls(
            default_template=default_template,
            modules=list(mods),
            vsock_port_range=(lo, hi),
            services=services,
        )


RESERVED_NAMES = frozenset({"build"})

# Read-only at any depth in every workspace: writable git config/hooks would let
# a sandboxed agent trigger arbitrary commands on the host.
READONLY_NAMES = (".git",)


def rule_problem(rule: str) -> str | None:
    """Validate a relative readonly/hidden rule (matching patched virtiofsd)."""
    if rule.startswith("/"):
        return "is absolute; rules are relative to the root, e.g. config/secrets.env"
    parts = [p for p in rule.split("/") if p]
    if not parts:
        return "names no path; a rule covering a whole root is refused"
    if "." in parts or ".." in parts:
        return "has a `.` or `..` component, which the rule would not match; name the path directly"
    return None


NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)

WORKSPACE = "/workspace"
REFERENCE_ROOT = "/mnt/reference"

# Keep systemd's TimeoutStartSec strictly above session-prepare's own agent wait.
AGENT_WAIT_S = 120
PREPARE_OVERHEAD_S = 180
SESSION_START_TIMEOUT_S = AGENT_WAIT_S + PREPARE_OVERHEAD_S

GUEST_USER = "user"
GUEST_UID = 1000
GUEST_HOME = f"/home/{GUEST_USER}"

# Includes NixOS profile paths alongside standard FHS directories.
GUEST_PATH = (
    "/run/current-system/sw/bin:/run/wrappers/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


@dataclass(frozen=True)
class Mount:
    path: Path

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def guest_path(self) -> str:
        return f"{WORKSPACE}/{self.name}"


@dataclass(frozen=True)
class Reference:
    """Read-only host directory mounted outside /workspace."""

    path: Path

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def guest_path(self) -> str:
        return f"{REFERENCE_ROOT}/{self.name}"


@dataclass
class Project:
    """Sandboxed project configuration."""

    name: str
    roots: list[Path]
    # Empty inherits `Settings.default_template`; `modules = None` inherits `Settings.modules`.
    template: str = ""
    modules: list[str] | None = None
    host_services: list[str] = field(default_factory=list)
    readonly: list[str] = field(default_factory=list)
    hidden: list[str] = field(default_factory=list)
    # Extra paths kept on VM-local disk (on top of active modules' `local` entries).
    local: list[str] = field(default_factory=list)
    reference: list[Path] = field(default_factory=list)
    expose: list[int] = field(default_factory=list)
    hostnames: dict[str, int] = field(default_factory=dict)
    memory: str = "8GiB"
    cpu: str = "4"
    disk: str = "30GiB"
    nested: bool = False
    isolated_agent_data: bool = False
    vsock_egress_port: int | None = None
    vsock_service_ports: dict[str, int] = field(default_factory=dict)
    # Unknown TOML keys; kept for validation reporting, never written back.
    unknown_keys: list[str] = field(default_factory=list, compare=False, repr=False)

    def effective_template(self, settings: Settings | None = None) -> str:
        if self.template:
            return self.template
        return (settings or Settings.load()).default_template

    @property
    def mounts(self) -> list[Mount]:
        return [Mount(path=p) for p in self.roots]

    @property
    def references(self) -> list[Reference]:
        return [Reference(path=p) for p in self.reference]

    def rules_for(self, mount: Mount, entries: list[str]) -> list[str]:
        """Return rules applicable to MOUNT, stripping a leading `<root>/` scope."""
        names = {m.name for m in self.mounts}
        out = []
        for entry in entries:
            head, _, rest = entry.partition("/")
            if rest and head in names:
                if head == mount.name:
                    out.append(rest)
            else:
                out.append(entry)
        return out

    def problems(self) -> list[str]:
        """Validation errors that prevent starting this project."""
        out = []
        if self.unknown_keys:
            out.append(
                f"unknown key(s) {', '.join(self.unknown_keys)}; "
                f"a misspelled setting is not applied"
            )
        if not self.roots:
            out.append("no roots; `paths` must list at least one directory")
        if self.name in RESERVED_NAMES:
            out.append(f"the project name {self.name!r} is reserved; rename the project file")
        seen: dict[str, Path] = {}
        for root in self.roots:
            name = root.name
            if name in ("", ".", "..") or "/" in name:
                out.append(f"{root} has no usable basename to mount as")
            elif name in seen:
                out.append(
                    f"two roots would both mount at {WORKSPACE}/{name}:\n"
                    f"  {seen[name]}\n  {root}\n"
                    f"  rename one of the directories, or give them separate projects"
                )
            else:
                seen[name] = root
        return (
            out + self._module_problems() + self._rule_problems()
            + self._reference_problems(seen) + self._expose_problems()
            + self._overlap_problems()
            + [f"hostnames {c}; a name must belong to one project only"
               for c in self.hostname_clashes()]
        )

    def _module_problems(self) -> list[str]:
        try:
            tmpl, resolved = resolve_project_modules(self)
        except ConfigError as exc:
            return [str(exc)]
        return resolved.compatibility_problems(tmpl.os_family, tmpl.pkg_manager)

    def _rule_problems(self) -> list[str]:
        out = []
        for key in ("readonly", "hidden"):
            for entry in getattr(self, key):
                for mount in self.mounts:
                    for rule in self.rules_for(mount, [entry]):
                        if why := rule_problem(rule):
                            where = "" if rule == entry else f" (for {mount.name}, {rule!r})"
                            msg = f"{key}: {entry!r}{where} {why}"
                            if msg not in out:
                                out.append(msg)
        return out

    def _overlap_problems(self) -> list[str]:
        """Reject roots or references that expose ownenv's own config, CA, or host binaries."""
        mine = {
            "configuration": CONFIG_DIR,
            "data": DATA_DIR,
            "state": STATE_DIR,
            "session state": runtime_dir(),
            "programs (~/.local/bin)": Path.home() / ".local/bin",
            "programs (uv tools)": Path.home() / ".local/share/uv",
        }
        if FROM_CHECKOUT:
            mine["source checkout"] = _SOURCE
        for tool in ("mitmdump", "ownenv-vsock"):
            if found := find_tool(tool):
                mine[f"programs ({tool})"] = Path(found).resolve().parent
        out = []
        all_paths = [(r, "root") for r in self.roots] + [(r, "reference") for r in self.reference]
        for path, kind in all_paths:
            r = path.resolve()
            for what, d in mine.items():
                d = d.resolve()
                if r == d or r in d.parents or d in r.parents:
                    action = "change" if kind == "root" else "read"
                    out.append(
                        f"{kind} {path} overlaps ownenv's own {what} ({d}); "
                        f"an agent could {action} its own sandbox through it"
                    )
        return out

    def _expose_problems(self) -> list[str]:
        out = []
        seen: set[int] = set()
        for port in self.expose:
            if type(port) is not int or not 1 <= port <= 65535:
                out.append(f"expose: {port!r} is not a TCP port number")
            elif port in seen:
                out.append(f"expose: {port} is listed twice")
            else:
                seen.add(port)
        for host, port in self.hostnames.items():
            if not HOSTNAME_RE.match(host):
                out.append(
                    f"hostnames: {host!r} is not a usable hostname: it must be "
                    f"lowercase, contain a dot (e.g. myproj.example.com), and "
                    f"have no wildcards"
                )
            elif type(port) is not int or port not in seen:
                out.append(f"hostnames: {host} -> {port!r}, but that port is not in `expose`")
        return out

    def _reference_problems(self, roots_by_name: dict[str, Path]) -> list[str]:
        out = []
        resolved_roots = {r.resolve() for r in self.roots}
        seen: dict[str, Path] = {}
        for ref in self.references:
            if ref.name in ("", ".", "..") or not NAME_RE.match(ref.name):
                out.append(f"reference {ref.path} has no basename usable as a mount point")
                continue
            if ref.path.resolve() in resolved_roots:
                out.append(
                    f"reference {ref.path} is already a root of this project; "
                    f"remove it from `reference` or from `paths`"
                )
            elif ref.name in roots_by_name:
                out.append(
                    f"reference {ref.path} has the same name as the root "
                    f"{roots_by_name[ref.name]}; rename one of the directories"
                )
            elif ref.name in seen:
                out.append(
                    f"two references would both mount at {ref.guest_path}:\n"
                    f"  {seen[ref.name]}\n  {ref.path}"
                )
            else:
                seen[ref.name] = ref.path
        return out

    def hostname_clashes(self) -> list[str]:
        out = []
        for other in Project.all():
            if other.name == self.name:
                continue
            if shared := sorted(self.hostnames.keys() & other.hostnames.keys()):
                out.append(f"{', '.join(shared)} also claimed by project {other.name!r}")
        return out

    def check(self) -> None:
        if problems := self.problems():
            raise ConfigError(f"{self.config_path}:\n  " + "\n  ".join(problems))

    @property
    def config_path(self) -> Path:
        return PROJECTS_DIR / f"{self.name}.toml"

    @classmethod
    def load(cls, name: str) -> Project:
        path = PROJECTS_DIR / f"{name}.toml"
        if not path.exists():
            raise ConfigError(f"no such project {name!r} ({path} does not exist)")
        raw = _read_toml(path)
        known = (
            {f.name for f in fields(cls)} - {"name", "roots", "unknown_keys"}
            | {"paths"}
        )
        unknown = sorted(set(raw) - known)
        raw_paths = raw.pop("paths", None)
        if not raw_paths:
            raise ConfigError(f"{path}: missing required key 'paths'")
        if isinstance(raw_paths, str):
            raise ConfigError(f"{path}: 'paths' must be a list, not a string")
        values = {
            f.name: _coerce(f, raw[f.name], path)
            for f in fields(cls)
            if f.name in raw and f.name not in ("name", "roots", "unknown_keys")
        }
        return cls(
            name=name,
            roots=[Path(p).expanduser() for p in raw_paths],
            unknown_keys=unknown,
            **values,
        )

    @classmethod
    def scan(cls) -> tuple[list[Project], dict[str, str]]:
        """Load every project file, returning (loaded, {name: error})."""
        projects: list[Project] = []
        failed: dict[str, str] = {}
        for f in sorted(PROJECTS_DIR.glob("*.toml")) if PROJECTS_DIR.exists() else []:
            try:
                projects.append(cls.load(f.stem))
            except ConfigError as exc:
                failed[f.stem] = str(exc).removeprefix(f"{f}: ")
        return projects, failed

    @classmethod
    def unloadable(cls) -> dict[str, str]:
        return cls.scan()[1]

    @classmethod
    def all(cls) -> list[Project]:
        return cls.scan()[0]

    def root_for(self, cwd: Path) -> Mount | None:
        """Deepest mount whose root contains cwd, or None."""
        cwd = cwd.resolve()
        inside = [
            m for m in self.mounts
            if cwd == m.path.resolve() or m.path.resolve() in cwd.parents
        ]
        return max(inside, key=lambda m: len(m.path.resolve().parts), default=None)

    @classmethod
    def for_cwd(cls, cwd: Path | None = None) -> Project:
        """Find the project whose root contains cwd (deepest match wins)."""
        cwd = (cwd or Path.cwd()).resolve()
        matches = [(p, m) for p in cls.all() if (m := p.root_for(cwd))]
        if not matches:
            raise ConfigError(
                f"no ownenv project covers {cwd}\n"
                f"create one with: ownenv init <name> --path {cwd}"
            )
        return max(matches, key=lambda pm: len(pm[1].path.resolve().parts))[0]

    def save(self) -> None:
        """Write project TOML (omits unset optional fields and unallocated vsock_* fields)."""
        PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
        lines = [f"# ownenv project: {self.name}"]
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name in ("name", "unknown_keys"):
                continue
            if f.name == "template" and not value:
                continue
            if f.name == "modules" and value is None:
                continue
            if f.name.startswith("vsock_") and not value:
                continue
            key = "paths" if f.name == "roots" else f.name
            lines.append(f"{key} = {_toml_value(value)}")
        self.config_path.write_text("\n".join(lines) + "\n")


def _read_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    except (OSError, UnicodeDecodeError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) else exc
        raise ConfigError(f"{path}: cannot read: {detail}") from None


def _coerce(f, value, path: Path):
    """Validate a TOML value against its dataclass field type."""
    def wrong(kind: str) -> ConfigError:
        return ConfigError(f"{path}: '{f.name}' must be {kind}, not {type(value).__name__}")

    if f.name == "modules":
        if not isinstance(value, list):
            raise wrong("a list")
        if not all(isinstance(v, str) for v in value):
            raise wrong("a list of strings")
        return list(value)
    default = f.default_factory() if f.default_factory is not MISSING else f.default
    if isinstance(default, bool):
        if not isinstance(value, bool):
            raise wrong("true or false")
        return value
    if isinstance(default, str):
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise wrong("a string")
        return str(value)
    if isinstance(default, list):
        if not isinstance(value, list):
            raise wrong("a list")
        if f.name in ("host_services", "readonly", "hidden", "local", "reference") \
                and not all(isinstance(v, str) for v in value):
            raise wrong("a list of strings")
        if f.name == "reference":
            return [Path(p).expanduser() for p in value]
        return list(value)
    if isinstance(default, dict):
        if not isinstance(value, dict):
            raise wrong("a table")
        return dict(value)
    return value


def _toml_str(s: str) -> str:
    # ensure_ascii=False avoids UTF-16 surrogate pairs outside the BMP, which TOML rejects;
    # DEL (0x7f) must still be escaped explicitly.
    return json.dumps(s, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_value(value) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (str, Path)):
        return _toml_str(str(value))
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_toml_str(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    return str(value)


def resolve_project_modules(
    project: Project,
    settings: Settings | None = None,
    *,
    for_build: bool = False,
):
    """Return `(Template, ResolvedModules)` for PROJECT."""
    from . import modules as mod

    settings = settings or Settings.load()
    tmpl = Template.load(project.effective_template(settings))
    names = mod.select_names(
        project.modules,
        settings.modules,
        template_requires=tmpl.requires,
        keep_template_requires=for_build,
    )
    return tmpl, mod.resolve(names)


def effective_services(
    project: Project,
    settings: Settings,
    resolved=None,
) -> tuple[list[str], dict[str, Service]]:
    """Return `(wanted_names, all_service_defs)` merging active modules with `settings.services`."""
    if resolved is None:
        try:
            _, resolved = resolve_project_modules(project, settings)
        except ConfigError:
            resolved = None
    defs = {**(resolved.services if resolved else {}), **settings.services}
    wanted: list[str] = []
    for name in [*(resolved.host_services if resolved else ()), *project.host_services]:
        if name not in wanted:
            wanted.append(name)
    return wanted, defs


def direct_services(project: Project, settings: Settings) -> list[Service]:
    """Direct (per-service vsock) host services enabled for PROJECT."""
    wanted, defs = effective_services(project, settings)
    return [
        svc
        for n in wanted
        if (svc := defs.get(n)) and svc.is_direct
    ]


def _used_ports(project: Project) -> set[int]:
    ports = set(project.vsock_service_ports.values())
    if project.vsock_egress_port is not None:
        ports.add(project.vsock_egress_port)
    return ports


def allocate_ports(project: Project, settings: Settings) -> bool:
    """Ensure stable vsock ports are allocated for PROJECT; return True if changed."""
    wanted = [s.name for s in direct_services(project, settings)]
    lo, hi = user_port_range(settings)

    if project.vsock_egress_port is not None and not lo <= project.vsock_egress_port <= hi:
        project.vsock_egress_port = None
    for svc_name, p in list(project.vsock_service_ports.items()):
        if not lo <= p <= hi:
            del project.vsock_service_ports[svc_name]

    if project.vsock_egress_port and all(n in project.vsock_service_ports for n in wanted):
        return False

    taken = _used_ports(project)
    for other in Project.all():
        if other.name != project.name:
            taken |= _used_ports(other)
    free = (p for p in range(lo, hi + 1) if p not in taken)

    def take() -> int:
        port = next(free, None)
        if port is None:
            raise ConfigError(f"no free vsock ports left in range {lo}-{hi}")
        return port

    if project.vsock_egress_port is None:
        project.vsock_egress_port = take()
    for svc_name in wanted:
        if svc_name not in project.vsock_service_ports:
            project.vsock_service_ports[svc_name] = take()
    return True


# Per-UID port blocks keep concurrent users' vsock ports disjoint on the host.
USER_BLOCK = 1000
_PORT_BASE = 100_000
_UID_SPAN = 1_000_000


def user_port_range(settings: Settings) -> tuple[int, int]:
    """This user's vsock port block, or a custom sub-range from config.toml."""
    lo = _PORT_BASE + (os.getuid() % _UID_SPAN) * USER_BLOCK
    hi = lo + USER_BLOCK - 1
    want_lo, want_hi = settings.vsock_port_range
    if (want_lo, want_hi) != (5000, 5999) and lo <= want_lo <= want_hi <= hi:
        return want_lo, want_hi
    return lo, hi
