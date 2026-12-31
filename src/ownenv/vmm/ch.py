"""Unprivileged Cloud Hypervisor VMM backend.

Each VM has:
- Runtime dir `$XDG_RUNTIME_DIR/ownenv-ch/<name>` (0700): `vsock`, `api.sock`,
  and `fs-*.sock` sockets for virtiofsd (serial output goes to the VM unit's
  systemd journal rather than an unbounded file on tmpfs).
- State dir `$XDG_DATA_HOME/ownenv/ch/state/<name>` (0700): `overlay.qcow2`
  backed onto the template's read-only base image, and `spec.json` (kept on
  persistent disk so `reset` / `boot` work after a host reboot).
- Transient `systemd --user` units for Cloud Hypervisor and each `virtiofsd` daemon.

Guests boot UEFI via `CLOUDHV.fd` (a PVH ELF passed to `--kernel`). Memory is
bounded with an always-on virtio-balloon (`free_page_reporting=on,deflate_on_oom=on`)
so idle pages are punched back out of the MAP_SHARED memfd.
"""

from __future__ import annotations

import fcntl
import http.client
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import syslog
import termios
import time
import tty
from dataclasses import dataclass, replace
from pathlib import Path

from .. import access, landlock, systemd
from ..config import LIBDIR, built_binary
from . import ABSENT, RUNNING, STOPPED, Result, VmmError, VmSpec, WorkspaceMount, chagent

# Framed PTY protocol: 1-byte type + uint32 big-endian payload length.
PTY_FRAME = struct.Struct(">BI")
PTY_DATA = 0
PTY_RESIZE = 1
PTY_EXIT = 2
MAX_PTY_FRAME = 1 << 20
MAX_TITLE_BYTES = 1024

_CH_HARDENING = (
    "NoNewPrivileges=yes",
    "UMask=0077",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "MemoryDenyWriteExecute=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "SystemCallArchitectures=native",
    "RestrictSUIDSGID=yes",
    "LimitCORE=0",
)

# `UMask=0077` is intentionally omitted so guest-created workspace files retain
# their permissions; `RestrictSUIDSGID=yes` deliberately blocks guests from
# creating SUID/SGID files on host workspaces; `RestrictNamespaces=` is chosen
# per sandbox mode.
_VIRTIOFSD_HARDENING = (
    "NoNewPrivileges=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "MemoryDenyWriteExecute=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "SystemCallArchitectures=native",
    "RestrictSUIDSGID=yes",
    "LimitCORE=0",
)

_USERNS_RESTRICT_SYSCTL = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
_USERNS_CLONE_SYSCTL = Path("/proc/sys/kernel/unprivileged_userns_clone")
_MAX_USERNS_SYSCTL = Path("/proc/sys/user/max_user_namespaces")
_SYSTEMD_CONTAINER = Path("/run/systemd/container")
_VIRTIOFSD_APPARMOR_LINK = Path("/etc/apparmor.d/ownenv-virtiofsd")
_VIRTIOFSD_APPARMOR_DISABLE = Path("/etc/apparmor.d/disable/ownenv-virtiofsd")


def _read_sysctl(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _virtiofsd_sandbox_mode(vfsd: str) -> str:
    """Use `namespace` when unprivileged userns is permitted for VFSD, else `none`."""
    if _read_sysctl(_USERNS_CLONE_SYSCTL) == "0" or _read_sysctl(_MAX_USERNS_SYSCTL) == "0":
        return "none"
    if _read_sysctl(_USERNS_RESTRICT_SYSCTL) != "1":
        return "namespace"
    if (
        Path(vfsd).resolve() == (LIBDIR / "virtiofsd").resolve()
        and _VIRTIOFSD_APPARMOR_LINK.exists()
        and not (_VIRTIOFSD_APPARMOR_DISABLE.exists() or _VIRTIOFSD_APPARMOR_DISABLE.is_symlink())
        and not _SYSTEMD_CONTAINER.exists()
        and shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    ):
        return "namespace"
    return "none"

_TITLE_PUSH = b"\x1b[22;0t"
_TITLE_POP = b"\x1b[23;0t"


@dataclass(frozen=True)
class _Fs:
    """Unified descriptor for workspace, state/cache, and reference virtiofs mounts."""

    tag: str
    host_dir: Path
    sock: Path
    unit: str
    readonly: list[str]
    hidden: list[str]
    readonly_names: list[str]
    create: bool
    readonly_all: bool = False


_SIZE_UNITS = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}


def size_bytes(size: str) -> int:
    """Parse a binary size string ('0', '512M', '2G', '8GiB') into bytes."""
    m = re.fullmatch(r"\s*(\d+)\s*([KMGT]?)i?[Bb]?\s*", str(size))
    if not m:
        raise VmmError(
            f"{size!r} is not a size; expected a number with an optional "
            f"K/M/G/T suffix, e.g. '0', '512M', '2G'"
        )
    return int(m.group(1)) * _SIZE_UNITS[m.group(2)]


def ch_memory(size: str | None, default: str = "4G") -> str:
    """Normalise a memory size string ('8GiB', '512MB') for Cloud Hypervisor ('8G', '512M')."""
    if not size:
        return default
    return re.sub(r"([KMGT])i?B$", r"\1", size.strip())


def _resolve_bin(var: str, name: str, checkout: str, how: str) -> str:
    try:
        return built_binary(name, checkout, how, on_path=False, env_var=var)
    except FileNotFoundError as exc:
        raise VmmError(str(exc)) from None


def cloud_hypervisor_binary() -> str:
    return _resolve_bin(
        "OWNENV_CLOUD_HYPERVISOR",
        "cloud-hypervisor",
        "cloud-hypervisor/vendor/cloud-hypervisor/target/release/cloud-hypervisor",
        "build cloud-hypervisor (cloud-hypervisor/vendor.sh) or set OWNENV_CLOUD_HYPERVISOR",
    )


def virtiofsd_binary() -> str:
    """Locate the patched ownenv-virtiofsd (distro virtiofsd lacks rule support)."""
    return _resolve_bin(
        "OWNENV_VIRTIOFSD",
        "virtiofsd",
        "virtiofsd/vendor/virtiofsd/target/release/virtiofsd",
        "build virtiofsd (virtiofsd/vendor.sh) or set OWNENV_VIRTIOFSD",
    )


def cloudhv_firmware() -> str:
    """Locate the CLOUDHV.fd UEFI firmware (PVH ELF loaded via `--kernel`)."""
    # When falling back to the packaged /usr/lib/ownenv/cloud-hypervisor from a
    # checkout, pair it with the packaged CLOUDHV.fd so its AppArmor profile
    # does not deny a vendored checkout firmware path.
    if not os.environ.get("OWNENV_CLOUDHV"):
        try:
            ch_bin = Path(cloud_hypervisor_binary())
        except VmmError:
            ch_bin = None
        packaged = LIBDIR / "CLOUDHV.fd"
        if ch_bin == LIBDIR / "cloud-hypervisor" and packaged.is_file():
            return str(packaged)
    return _resolve_bin(
        "OWNENV_CLOUDHV",
        "CLOUDHV.fd",
        "cloudhv/CLOUDHV.fd",
        "vendor CLOUDHV.fd (cloudhv/vendor.sh) or set OWNENV_CLOUDHV",
    )


def _tty_size(fd: int) -> tuple[int, int]:
    try:
        rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
        if rows > 0 and cols > 0:
            return rows, cols
    except OSError:
        pass
    return 24, 80


def _recv_exact_sock(sock: socket.socket, n: int) -> tuple[bytes | None, str | None]:
    """Read exactly N bytes from SOCK, returning `(data, None)` or `(None, reason)`."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError as exc:
            return None, f"vsock recv error after {len(buf)}/{n} bytes: {exc}"
        if not chunk:
            if not buf:
                return None, "vsock EOF from guest agent"
            return None, f"vsock EOF mid-frame ({len(buf)}/{n} bytes)"
        buf += chunk
    return bytes(buf), None


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write all of DATA to FD, handling short writes, EINTR, and EAGAIN."""
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        except BlockingIOError:
            select.select([], [fd], [])
            continue
        if written == 0:
            raise OSError("short write returned 0 bytes")
        view = view[written:]


def _supports_title(fd: int) -> bool:
    term = os.environ.get("TERM", "")
    return bool(term) and term != "dumb" and os.isatty(fd)


class _TitlePrefixer:
    """Streaming filter that prefixes guest OSC 0/2 terminal titles with `{name}: `."""

    _NORMAL = 0
    _HEADER = 1
    _TITLE = 2
    _TITLE_ESC = 3

    def __init__(self, name: str) -> None:
        safe = "".join(c for c in name if " " <= c <= "~")
        self.name = safe.encode("ascii")
        self._prefix = self.name + b": "
        self._state = self._NORMAL
        self._hdr = bytearray()
        self._code = b""
        self._title = bytearray()

    def _format(self, title: bytes, term: bytes) -> bytes:
        if not title:
            body = self.name
        elif title == self.name or title.startswith(self._prefix):
            body = title
        else:
            body = self._prefix + title
        return b"\x1b]" + self._code + b";" + body + term

    def feed(self, data: bytes) -> bytes:
        if not self.name or not data:
            return data
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            if self._state == self._NORMAL:
                esc = data.find(b"\x1b", i)
                if esc < 0:
                    out += data[i:]
                    break
                if esc > i:
                    out += data[i:esc]
                self._hdr = bytearray(b"\x1b")
                self._state = self._HEADER
                i = esc + 1
            elif self._state == self._HEADER:
                b = data[i]
                hlen = len(self._hdr)
                if (
                    (hlen == 1 and b == ord("]"))
                    or (hlen == 2 and b in (ord("0"), ord("2")))
                    or (hlen == 3 and b == ord(";"))
                ):
                    self._hdr.append(b)
                    i += 1
                    if len(self._hdr) == 4:
                        self._code = bytes(self._hdr[2:3])
                        self._hdr.clear()
                        self._title.clear()
                        self._state = self._TITLE
                else:
                    out += self._hdr
                    self._hdr.clear()
                    self._state = self._NORMAL
            elif self._state == self._TITLE:
                bel = data.find(b"\x07", i)
                esc = data.find(b"\x1b", i)
                stop = n
                if bel >= 0:
                    stop = bel
                if esc >= 0 and esc < stop:
                    stop = esc
                if stop > i:
                    self._title += data[i:stop]
                    if len(self._title) > MAX_TITLE_BYTES:
                        # Unterminated or oversized title: flush prefixed and pass through.
                        out += self._format(bytes(self._title), b"")
                        self._title.clear()
                        self._state = self._NORMAL
                        i = stop
                        continue
                if stop == n:
                    break
                if data[stop] == 0x07:
                    out += self._format(bytes(self._title), b"\x07")
                    self._title.clear()
                    self._state = self._NORMAL
                else:
                    self._state = self._TITLE_ESC
                i = stop + 1
            else:  # _TITLE_ESC
                b = data[i]
                if b == ord("\\"):
                    out += self._format(bytes(self._title), b"\x1b\\")
                    self._title.clear()
                    self._state = self._NORMAL
                    i += 1
                else:
                    out += b"\x1b]" + self._code + b";" + self._title
                    self._title.clear()
                    self._hdr = bytearray(b"\x1b")
                    self._state = self._HEADER
        return bytes(out)

    def flush(self) -> bytes:
        if self._state == self._HEADER:
            raw = bytes(self._hdr)
            self._hdr.clear()
        elif self._state == self._TITLE:
            raw = b"\x1b]" + self._code + b";" + bytes(self._title)
            self._title.clear()
        elif self._state == self._TITLE_ESC:
            raw = b"\x1b]" + self._code + b";" + bytes(self._title) + b"\x1b"
            self._title.clear()
        else:
            raw = b""
        self._state = self._NORMAL
        return raw


def _log_pty_disconnect(name: str, reason: str) -> None:
    msg = f"ownenv: {name}: PTY disconnected unexpectedly ({reason})"
    print(msg, file=sys.stderr, flush=True)
    try:
        syslog.syslog(syslog.LOG_WARNING, msg)
    except OSError:
        pass


class CloudHypervisor:
    name = "ch"
    UNIT_STOP_TIMEOUT_S = 10
    SYSTEMCTL_TIMEOUT_S = systemd.SYSTEMCTL_TIMEOUT_S

    def __init__(self) -> None:
        self._ch: str | None = None
        self._fw: str | None = None
        self._specs: dict[str, VmSpec] = {}

    def _rundir(self, name: str) -> Path:
        base = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
        return base / "ownenv-ch" / name

    def _statedir(self, name: str) -> Path:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        return base / "ownenv" / "ch" / "state" / name

    def _overlay(self, name: str) -> Path:
        return self._statedir(name) / "overlay.qcow2"

    def overlay_path(self, name: str) -> Path:
        return self._overlay(name)

    def _vsock(self, name: str) -> Path:
        return self._rundir(name) / "vsock"

    def _api(self, name: str) -> Path:
        return self._rundir(name) / "api.sock"

    def _fs_sock(self, name: str, mount: WorkspaceMount) -> Path:
        return self._rundir(name) / f"fs-{mount.name}.sock"

    def _vm_unit(self, name: str) -> str:
        return f"ownenv-chvm-{name}"

    def _fs_unit(self, name: str, mount: WorkspaceMount) -> str:
        return f"ownenv-chfs-{name}-{mount.name}"

    def ch_binary(self) -> str:
        if self._ch is None:
            self._ch = cloud_hypervisor_binary()
        return self._ch

    def firmware(self) -> str:
        if self._fw is None:
            self._fw = cloudhv_firmware()
        return self._fw

    @classmethod
    def _systemctl(
        cls,
        *args: str,
        check: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        return systemd.systemctl(*args, check=check, timeout=timeout or cls.SYSTEMCTL_TIMEOUT_S)

    def _unit_active(self, unit: str) -> bool:
        return self._systemctl("is-active", unit).stdout.strip() == "active"

    def _launch(
        self,
        unit: str,
        argv: list[str],
        *,
        nice: int | None = None,
        description: str = "",
        properties: tuple[str, ...] = (),
        clean_env: bool = False,
    ) -> None:
        self._systemctl("reset-failed", unit)
        cmd = [
            "systemd-run", "--user", f"--unit={unit}",
            "--service-type=simple", "--expand-environment=no",
        ]
        if description:
            cmd.append(f"--description={description}")
        if nice is not None:
            cmd += ["-p", f"Nice={nice}"]
        for prop in properties:
            cmd += ["-p", prop]
        launch_argv = (
            [shutil.which("env") or "/usr/bin/env", "-i", "--", *argv]
            if clean_env else argv
        )
        cmd += [
            "-p", "KillMode=mixed",
            "-p", f"TimeoutStopSec={self.UNIT_STOP_TIMEOUT_S}",
            "-p", "StandardOutput=journal",
            "-p", "StandardError=journal",
            "--", *launch_argv,
        ]
        r = subprocess.run(cmd, text=True, capture_output=True)
        if r.returncode != 0:
            raise VmmError(f"could not start {unit}: {r.stderr.strip() or r.stdout.strip()}")

    def _stop_unit(self, unit: str) -> None:
        r = self._systemctl("stop", unit)
        if r.returncode == 124:
            self._systemctl("kill", "-s", "KILL", unit, timeout=10)
        self._systemctl("reset-failed", unit)

    def create(self, spec: VmSpec) -> None:
        self._specs[spec.name] = spec
        for d in (self._rundir(spec.name), self._statedir(spec.name)):
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o700)
            d.parent.chmod(0o700)
        inputs = [spec.base_image] + ([spec.seed_disk] if spec.seed_disk else [])
        for p in inputs:
            if not Path(p).exists():
                raise VmmError(f"{spec.name}: boot input {p} does not exist")
        if not self._overlay(spec.name).exists() or self._base_rebuilt(spec):
            self._make_overlay(spec)
        self._grow_overlay(spec)
        self._save_spec(spec)

    def _base_rebuilt(self, spec: VmSpec) -> bool:
        """True if base_image was replaced more recently than the overlay."""
        try:
            return Path(spec.base_image).stat().st_mtime > self._overlay(spec.name).stat().st_mtime
        except OSError:
            return False

    def _make_overlay(self, spec: VmSpec) -> None:
        overlay = self._overlay(spec.name)
        overlay.unlink(missing_ok=True)
        r = subprocess.run(
            [
                "qemu-img", "create", "-q", "-f", "qcow2",
                "-F", "qcow2", "-b", str(Path(spec.base_image).resolve()), str(overlay),
            ],
            text=True, capture_output=True,
        )
        if r.returncode != 0:
            raise VmmError(f"{spec.name}: overlay create failed: {r.stderr.strip()}")
        self._grow_overlay(spec)

    def _grow_overlay(self, spec: VmSpec) -> None:
        if not spec.disk or self.state(spec.name) == RUNNING:
            return
        overlay = self._overlay(spec.name)
        want = size_bytes(spec.disk)
        r = subprocess.run(
            ["qemu-img", "info", "--output=json", str(overlay)],
            text=True, capture_output=True,
        )
        if r.returncode != 0:
            raise VmmError(f"{spec.name}: qemu-img info failed: {r.stderr.strip()}")
        if want <= json.loads(r.stdout)["virtual-size"]:
            return
        r = subprocess.run(
            ["qemu-img", "resize", "-q", str(overlay), str(want)],
            text=True, capture_output=True,
        )
        if r.returncode != 0:
            raise VmmError(f"{spec.name}: growing disk to {spec.disk} failed: {r.stderr.strip()}")

    def _spec_path(self, name: str) -> Path:
        return self._statedir(name) / "spec.json"

    def _save_spec(self, spec: VmSpec) -> None:
        d = {
            "name": spec.name,
            "base_image": str(spec.base_image),
            "seed_disk": str(spec.seed_disk) if spec.seed_disk else None,
            "disk": spec.disk,
            "vcpus": spec.vcpus,
            "nested": spec.nested,
            "memory": spec.memory,
            "balloon": spec.balloon,
            "cid": spec.cid,
            "workspace": [
                {
                    "name": m.name, "host_path": str(m.host_path), "guest_path": m.guest_path,
                    "tag": m.tag, "readonly": m.readonly, "hidden": m.hidden,
                    "readonly_names": m.readonly_names,
                }
                for m in spec.workspace
            ],
            "extra_disks": [[dev, str(src), guest] for dev, src, guest in spec.extra_disks],
            "references": [[tag, str(src), guest] for tag, src, guest in spec.references],
        }
        self._spec_path(spec.name).write_text(json.dumps(d))

    def _load_spec(self, name: str) -> VmSpec | None:
        path = self._spec_path(name)
        if not path.exists():
            return None
        d = json.loads(path.read_text())
        return VmSpec(
            name=d["name"],
            base_image=Path(d["base_image"]),
            seed_disk=Path(d["seed_disk"]) if d.get("seed_disk") else None,
            disk=d.get("disk", ""),
            vcpus=d["vcpus"],
            nested=bool(d.get("nested", False)),
            memory=d["memory"],
            balloon=d.get("balloon", "0"),
            cid=d["cid"],
            workspace=[
                WorkspaceMount(
                    name=m["name"], host_path=Path(m["host_path"]), guest_path=m["guest_path"],
                    tag=m["tag"], readonly=m["readonly"], hidden=m["hidden"],
                    readonly_names=m["readonly_names"],
                )
                for m in d["workspace"]
            ],
            extra_disks=[(x[0], Path(x[1]), x[2]) for x in d["extra_disks"]],
            references=[(x[0], Path(x[1]), x[2]) for x in d.get("references", [])],
        )

    def _spec(self, name: str) -> VmSpec:
        spec = self._specs.get(name)
        if spec is None:
            spec = self._load_spec(name)
            if spec is not None:
                self._specs[name] = spec
        if spec is None:
            raise VmmError(f"{name}: no spec on disk or in memory; call create() first")
        return spec

    def _clean_sockets(self, name: str) -> None:
        for p in (self._vsock(name), self._api(name)):
            p.unlink(missing_ok=True)
        for pattern in ("vsock_*", "fs-*"):
            for extra in self._rundir(name).glob(pattern):
                extra.unlink(missing_ok=True)

    def boot(self, name: str) -> None:
        spec = self._spec(name)
        if self._unit_active(self._vm_unit(name)):
            return
        if spec.nested and (why := access.nested_kvm_problem()):
            raise VmmError(f"{name}: {why}")
        rundir = self._rundir(name)
        rundir.mkdir(parents=True, exist_ok=True)
        rundir.chmod(0o700)
        rundir.parent.chmod(0o700)
        self._clean_sockets(name)
        self._start_virtiofsd(spec)
        self._launch(
            self._vm_unit(name),
            self._ch_argv(spec),
            nice=19,
            description=f"ownenv CH VM {name}",
            properties=_CH_HARDENING,
            clean_env=True,
        )
        self._wait_api(name)

    def _fs_mounts(self, spec: VmSpec) -> list[_Fs]:
        out: list[_Fs] = []
        for m in spec.workspace:
            out.append(_Fs(
                m.tag, Path(m.host_path).resolve(), self._fs_sock(spec.name, m),
                self._fs_unit(spec.name, m), list(m.readonly), list(m.hidden),
                list(m.readonly_names), create=False,
            ))
        for tag, src, _guest in spec.extra_disks:
            safe = "".join(c if c.isalnum() else "_" for c in tag)
            out.append(_Fs(
                tag, Path(src).resolve(),
                self._rundir(spec.name) / f"fs-state-{safe}.sock",
                f"ownenv-chfs-{spec.name}-state-{safe}", [], [], [], create=True,
            ))
        for tag, src, _guest in spec.references:
            safe = "".join(c if c.isalnum() else "_" for c in tag)
            out.append(_Fs(
                tag, Path(src).resolve(),
                self._rundir(spec.name) / f"fs-ref-{safe}.sock",
                f"ownenv-chfs-{spec.name}-ref-{safe}", [], [], [],
                create=False, readonly_all=True,
            ))
        return out

    def _start_virtiofsd(self, spec: VmSpec) -> None:
        mounts = self._fs_mounts(spec)
        vfsd = virtiofsd_binary() if mounts else None
        sandbox = _virtiofsd_sandbox_mode(vfsd) if vfsd else "none"
        ns_prop = (
            "RestrictNamespaces=user mnt pid net"
            if sandbox == "namespace" else "RestrictNamespaces=yes"
        )
        vfsd_props = (*_VIRTIOFSD_HARDENING, ns_prop)
        started: list[str] = []
        try:
            for fs in mounts:
                if fs.create:
                    fs.host_dir.mkdir(parents=True, exist_ok=True)
                argv = [
                    vfsd, "--socket-path", str(fs.sock), "--shared-dir", str(fs.host_dir),
                    "--cache", "auto",
                    "--sandbox", sandbox,
                ]
                if fs.readonly_all:
                    argv += ["--readonly"]
                for rel in fs.readonly:
                    argv += ["--readonly-path", rel]
                for rel in fs.hidden:
                    argv += ["--hidden-path", rel]
                for nm in fs.readonly_names:
                    argv += ["--readonly-name", nm]
                self._launch(
                    fs.unit,
                    argv,
                    description=f"ownenv-virtiofsd {spec.name}:{fs.tag}",
                    properties=vfsd_props,
                    clean_env=True,
                )
                started.append(fs.unit)

            # CH connects as a vhost-user client at attach time, so wait for all sockets.
            deadline = time.monotonic() + 30
            for fs in mounts:
                while not fs.sock.exists():
                    state = self._systemctl("is-active", fs.unit).stdout.strip()
                    if state in ("failed", "inactive", "deactivating"):
                        jlog = subprocess.run(
                            ["journalctl", "--user", "-u", fs.unit, "--no-pager", "-n", "15", "-o", "cat"],
                            text=True, capture_output=True,
                        ).stdout.strip()
                        detail = f"\n{jlog}" if jlog else ""
                        raise VmmError(f"{spec.name}: virtiofsd for {fs.tag} exited during startup ({state}){detail}")
                    if time.monotonic() > deadline:
                        raise VmmError(f"{spec.name}: virtiofsd for {fs.tag} did not listen within 30s")
                    time.sleep(0.1)
        except BaseException:
            for unit in started:
                self._stop_unit(unit)
            raise

    def _ch_argv(self, spec: VmSpec) -> list[str]:
        name = spec.name
        mem = spec.memory + (",shared=on" if self._fs_mounts(spec) else "")
        cpus = f"boot={spec.vcpus}" + (",nested=on" if spec.nested else "")
        argv = [
            self.ch_binary(),
            "--kernel", self.firmware(),  # CLOUDHV.fd is a PVH ELF, not a flash image
            "--disk", f"path={self._overlay(name)},backing_files=on,image_type=qcow2",
            "--cpus", cpus,
            "--memory", f"size={mem}",
            "--balloon", f"size={spec.balloon},free_page_reporting=on,deflate_on_oom=on",
            "--vsock", f"cid={spec.cid},socket={self._vsock(name)}",
            "--serial", "tty",
            "--console", "off",
            "--api-socket", f"path={self._api(name)}",
        ]
        if spec.seed_disk:
            argv += ["--disk", f"path={Path(spec.seed_disk).resolve()},readonly=on,image_type=raw"]
        for fs in self._fs_mounts(spec):
            argv += ["--fs", f"tag={fs.tag},socket={fs.sock}"]
        if landlock.abi_version() is not None:
            # CH's --landlock pins its configured paths automatically, but does
            # not inspect qcow2 backing headers beforehand, so grant read-only
            # access to the resolved base image explicitly.
            argv += [
                "--landlock",
                "--landlock-rules", f"path={Path(spec.base_image).resolve()},access=r",
            ]
        return argv

    def _wait_api(self, name: str, timeout: int = 30) -> None:
        deadline = time.monotonic() + timeout
        while not self._api(name).exists():
            if not self._unit_active(self._vm_unit(name)):
                raise VmmError(f"{name}: CH exited during boot.\n{self._serial_tail(name)}")
            if time.monotonic() > deadline:
                raise VmmError(f"{name}: CH API socket did not appear within {timeout}s")
            time.sleep(0.1)

    def _serial_tail(self, name: str, lines: int = 20) -> str:
        if lines <= 0:
            return "(no VM journal output)"
        unit = self._vm_unit(name)
        cmd = ["journalctl", "--user", "-u", unit, "--no-pager", "-n", str(lines), "-o", "cat"]
        try:
            inv_r = self._systemctl("show", unit, "-p", "InvocationID", "--value", timeout=5)
        except OSError:
            inv_r = None
        if inv_r is not None and inv_r.returncode == 0:
            inv = inv_r.stdout.strip()
            if re.fullmatch(r"[0-9a-fA-F]{32}", inv) and inv.strip("0"):
                # Match both unit stdout/stderr (_SYSTEMD_INVOCATION_ID) and
                # systemd --user manager messages such as 203/EXEC / OOM kills
                # (USER_INVOCATION_ID).
                cmd += [f"_SYSTEMD_INVOCATION_ID={inv}", "+", f"USER_INVOCATION_ID={inv}"]
        try:
            r = subprocess.run(
                cmd, text=True, encoding="utf-8", errors="replace",
                capture_output=True, timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "(no VM journal output)"
        if r.returncode != 0:
            return "(no VM journal output)"
        text = r.stdout.splitlines()
        if not text:
            return "(no VM journal output)"
        safe: list[str] = []
        for raw in text[-lines:]:
            clean = "".join(
                c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii")
                for c in raw[:513]
            )
            if len(clean) > 512:
                clean = clean[:509] + "..."
            safe.append(clean)
        return "  vm log: " + "\n  vm log: ".join(safe)

    def stop(self, name: str, grace: int = 20) -> None:
        spec = self._specs.get(name) or self._load_spec(name)
        if self._unit_active(self._vm_unit(name)):
            poweroff_err: str | None = None
            try:
                rc, out = chagent.Agent(str(self._vsock(name))).exec(
                    [
                        "/bin/sh", "-c",
                        "PATH=/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin; "
                        "exec systemctl poweroff --no-block",
                    ],
                    timeout=5,
                )
                if rc != 0:
                    detail = out.decode(errors="replace").strip()
                    poweroff_err = f"systemctl poweroff exited {rc}" + (
                        f": {detail}" if detail else ""
                    )
            except Exception as exc:
                poweroff_err = str(exc)
            if poweroff_err is not None:
                print(
                    f"ownenv: {name}: guest poweroff via agent failed ({poweroff_err}); "
                    f"sending ACPI power button",
                    file=sys.stderr,
                )
                try:
                    self._api_request(name, "PUT", "vm.power-button")
                except Exception as pb_exc:
                    print(
                        f"ownenv: {name}: ACPI power button failed ({pb_exc})",
                        file=sys.stderr,
                    )
            deadline = time.monotonic() + grace
            while self._api(name).exists() and time.monotonic() < deadline:
                if not self._unit_active(self._vm_unit(name)):
                    break
                time.sleep(0.5)
            if self._unit_active(self._vm_unit(name)):
                print(
                    f"ownenv: {name}: VM did not power off within {grace}s; force-stopping",
                    file=sys.stderr,
                )

        self._stop_unit(self._vm_unit(name))
        if spec:
            for fs in self._fs_mounts(spec):
                self._stop_unit(fs.unit)
        self._clean_sockets(name)

    def destroy(self, name: str) -> None:
        self.stop(name)
        shutil.rmtree(self._rundir(name), ignore_errors=True)
        shutil.rmtree(self._statedir(name), ignore_errors=True)
        self._specs.pop(name, None)

    def reset(self, name: str) -> None:
        if self._unit_active(self._vm_unit(name)):
            raise VmmError(f"{name}: stop the VM before reset")
        self._make_overlay(self._spec(name))

    def state(self, name: str) -> str:
        if self._unit_active(self._vm_unit(name)):
            return RUNNING
        if self._overlay(name).exists():
            return STOPPED
        return ABSENT

    def exists(self, name: str) -> bool:
        return self._overlay(name).exists()

    def vsock_cid(self, name: str) -> int:
        return self._spec(name).cid

    def vsock_path(self, name: str) -> Path:
        return self._vsock(name)

    def wait_ready(self, name: str, timeout: int = 90) -> None:
        try:
            chagent.wait_ready(str(self._vsock(name)), timeout=timeout)
        except chagent.AgentError as exc:
            raise VmmError(f"{name}: {exc}\n{self._serial_tail(name)}") from None

    def _api_request(
        self,
        name: str,
        method: str,
        endpoint: str,
        body: dict | None = None,
        timeout: float = 10,
    ) -> dict | None:
        sock_path = self._api(name)
        if not sock_path.exists():
            raise VmmError(f"{name}: no CH control socket at {sock_path}; the VM is not running")

        class _UnixConnection(http.client.HTTPConnection):
            def connect(self) -> None:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(timeout)
                self.sock.connect(str(sock_path))

        conn = _UnixConnection("localhost", timeout=timeout)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json"} if payload else {}
            conn.request(method, f"/api/v1/{endpoint}", body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                detail = raw.decode(errors="replace").strip()
                raise VmmError(
                    f"{name}: CH API {method} {endpoint} returned "
                    f"{resp.status} {resp.reason}" + (f": {detail}" if detail else "")
                )
            return json.loads(raw) if raw else None
        except (OSError, http.client.HTTPException) as exc:
            raise VmmError(f"{name}: CH API {method} {endpoint} failed: {exc}") from None
        finally:
            conn.close()

    def set_balloon(self, name: str, size: str) -> None:
        spec = self._spec(name)
        want = size_bytes(size)
        if want >= size_bytes(spec.memory):
            raise VmmError(
                f"{name}: balloon {size} must be smaller than VM memory {spec.memory}"
            )
        if self.state(name) == RUNNING:
            self._api_request(name, "PUT", "vm.resize", {"desired_balloon": want})
        self._specs[name] = replace(spec, balloon=size)
        self._save_spec(self._specs[name])

    def balloon_stats(self, name: str) -> dict:
        if self.state(name) != RUNNING:
            raise VmmError(f"{name}: balloon statistics need a running VM")
        # Note: CH serves cached stats and triggers an async refresh; check `last_update`.
        return self._api_request(name, "GET", "vm.balloon-stats") or {}

    def _agent(self, name: str) -> chagent.Agent:
        return chagent.Agent(str(self._vsock(name)))

    def exec(self, name: str, *cmd: str, check: bool = True, timeout: int = 600) -> Result:
        exit_code, out = self._agent(name).exec(list(cmd), timeout=timeout)
        result = Result(out.decode(errors="replace").rstrip("\n"), "", exit_code)
        if check and exit_code != 0:
            raise VmmError(f"{name}: `{' '.join(cmd)}` exited {exit_code}\n{result.stdout}")
        return result

    def exec_streaming(self, name: str, *cmd: str, prefix: str = "") -> Result:
        full = bytearray()
        pending = bytearray()

        def on_output(chunk: bytes) -> None:
            full.extend(chunk)
            pending.extend(chunk)
            while (nl := pending.find(b"\n")) >= 0:
                line = pending[:nl]
                del pending[: nl + 1]
                print(f"{prefix}{line.decode(errors='replace')}", flush=True)

        code = self._agent(name).exec_stream(list(cmd), on_output=on_output, timeout=None)
        if pending:
            print(f"{prefix}{pending.decode(errors='replace')}", flush=True)
        return Result(full.decode(errors="replace").rstrip("\n"), "", code)

    def push(self, name: str, content: str | bytes, dest: str, mode: str = "0644") -> None:
        data = content.encode() if isinstance(content, str) else content
        self._agent(name).push(dest, data, mode=int(mode, 8))

    def pull(self, name: str, path: str) -> bytes:
        return self._agent(name).pull(path)

    def shell(
        self,
        name: str,
        *,
        cwd: str,
        env: dict[str, str],
        command: list[str] | None = None,
        tty_requested: bool = True,
    ) -> int:
        argv = command or ["/bin/bash", "-l"]
        if not (tty_requested and sys.stdin.isatty() and sys.stdout.isatty()):
            exit_code, out = self._agent(name).exec(argv, env=env, cwd=cwd, timeout=None)
            sys.stdout.buffer.write(out)
            sys.stdout.buffer.flush()
            return exit_code
        return self._pty_relay(name, argv, env, cwd)

    def _pty_relay(self, name: str, argv: list[str], env: dict[str, str], cwd: str) -> int:
        in_fd, out_fd = sys.stdin.fileno(), sys.stdout.fileno()
        rows, cols = _tty_size(in_fd)
        s = chagent._dial(str(self._vsock(name)), chagent.AGENT_PORT, timeout=30)
        req = {
            "op": "pty", "argv": argv, "env": env, "cwd": cwd,
            "rows": rows, "cols": cols, "framed": True,
        }
        s.sendall(json.dumps(req).encode() + b"\n")
        # Read the reply line byte-by-byte so no buffered PTY bytes are lost.
        hdr_line = bytearray()
        while not hdr_line.endswith(b"\n"):
            ch = s.recv(1)
            if not ch:
                s.close()
                raise VmmError(f"{name}: guest agent closed PTY connection before ready")
            hdr_line += ch
        reply = json.loads(hdr_line)
        framed = bool(reply.get("framed"))

        win_r, win_w = os.pipe()
        os.set_blocking(win_r, False)
        os.set_blocking(win_w, False)

        def on_winch(_signum, _frame) -> None:
            try:
                os.write(win_w, b"w")
            except OSError:
                pass

        old_term = termios.tcgetattr(sys.stdin)
        old_winch = signal.signal(signal.SIGWINCH, on_winch) if framed else None
        exit_code = 0
        disconnect_reason: str | None = None
        prefixer = _TitlePrefixer(name) if _supports_title(out_fd) else None
        if prefixer is not None and not prefixer.name:
            prefixer = None
        try:
            tty.setraw(in_fd)
            if prefixer is not None:
                try:
                    _write_all_fd(out_fd, _TITLE_PUSH + b"\x1b]0;" + prefixer.name + b"\x07")
                except OSError:
                    pass
            s.setblocking(True)
            sfd = s.fileno()
            watch = [in_fd, sfd, win_r] if framed else [in_fd, sfd]
            while True:
                r, _, _ = select.select(watch, [], [])
                if sfd in r:
                    if framed:
                        raw_hdr, err = _recv_exact_sock(s, PTY_FRAME.size)
                        if raw_hdr is None:
                            disconnect_reason = f"reading frame header: {err}"
                            exit_code = 1
                            break
                        kind, length = PTY_FRAME.unpack(raw_hdr)
                        if length > MAX_PTY_FRAME:
                            disconnect_reason = f"oversized frame ({length} > {MAX_PTY_FRAME})"
                            exit_code = 1
                            break
                        if length:
                            payload, err = _recv_exact_sock(s, length)
                            if payload is None:
                                disconnect_reason = f"reading frame payload: {err}"
                                exit_code = 1
                                break
                        else:
                            payload = b""
                        if kind == PTY_DATA:
                            if prefixer is not None:
                                payload = prefixer.feed(payload)
                            if payload:
                                try:
                                    _write_all_fd(out_fd, payload)
                                except OSError as exc:
                                    disconnect_reason = f"terminal stdout write failed: {exc}"
                                    exit_code = 1
                                    break
                        elif kind == PTY_EXIT:
                            if len(payload) == 4:
                                (exit_code,) = struct.unpack(">i", payload)
                            else:
                                disconnect_reason = f"malformed PTY_EXIT frame ({len(payload)} bytes)"
                                exit_code = 1
                            break
                    else:
                        try:
                            data = s.recv(65536)
                        except OSError as exc:
                            disconnect_reason = f"vsock recv error: {exc}"
                            exit_code = 1
                            break
                        if not data:
                            break
                        if prefixer is not None:
                            data = prefixer.feed(data)
                        if data:
                            try:
                                _write_all_fd(out_fd, data)
                            except OSError as exc:
                                disconnect_reason = f"terminal stdout write failed: {exc}"
                                exit_code = 1
                                break
                if win_r in r:
                    try:
                        os.read(win_r, 64)
                    except OSError:
                        pass
                    nr, nc = _tty_size(in_fd)
                    try:
                        s.sendall(PTY_FRAME.pack(PTY_RESIZE, 4) + struct.pack(">HH", nr, nc))
                    except OSError as exc:
                        disconnect_reason = f"vsock sendall failed (resize): {exc}"
                        exit_code = 1
                        break
                if in_fd in r:
                    try:
                        data = os.read(in_fd, 65536)
                    except OSError as exc:
                        disconnect_reason = f"terminal stdin read failed: {exc}"
                        exit_code = 1
                        break
                    if not data:
                        try:
                            s.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if in_fd in watch:
                            watch.remove(in_fd)
                    elif framed:
                        try:
                            s.sendall(PTY_FRAME.pack(PTY_DATA, len(data)) + data)
                        except OSError as exc:
                            disconnect_reason = f"vsock sendall failed (stdin): {exc}"
                            exit_code = 1
                            break
                    else:
                        try:
                            s.sendall(data)
                        except OSError as exc:
                            disconnect_reason = f"vsock sendall failed (stdin): {exc}"
                            exit_code = 1
                            break
        finally:
            if old_winch is not None:
                signal.signal(signal.SIGWINCH, old_winch)
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
            if prefixer is not None:
                try:
                    _write_all_fd(out_fd, prefixer.flush() + _TITLE_POP)
                except OSError:
                    pass
            os.close(win_r)
            os.close(win_w)
            s.close()
            if disconnect_reason is not None:
                _log_pty_disconnect(name, disconnect_reason)
        return exit_code
