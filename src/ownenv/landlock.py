"""Linux Landlock self-sandboxing via stdlib ctypes (zero external dependencies).

Used by `ownenv-vsock` after binding its listening sockets to lock down each
session's forwarder to its exact TCP connect ports, zero post-startup
filesystem access (except optional read-only NSS files for non-IP hostnames),
and isolated signal / abstract-socket IPC scope.
"""

from __future__ import annotations

import ctypes
import errno
import logging
import os
import platform
import struct
import sys
from collections.abc import Iterable

log = logging.getLogger("ownenv.landlock")

# Linux asm-generic Landlock syscall numbers (shared across x86_64, aarch64, riscv64, ...).
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_SUPPORTED_ARCHS = frozenset({
    "x86_64", "aarch64", "arm64", "riscv64", "s390x", "ppc64le", "loongarch64",
})

_PR_SET_NO_NEW_PRIVS = 38

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RESTRICT_SELF_TSYNC = 1 << 3

LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15
_FS_ABI_1 = (1 << 13) - 1

LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1

LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1

_libc: ctypes.CDLL | None = None


def _get_libc() -> ctypes.CDLL:
    global _libc
    if _libc is None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        libc.prctl.argtypes = (
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        )
        libc.prctl.restype = ctypes.c_int
        _libc = libc
    return _libc


def _oserror() -> OSError:
    err = ctypes.get_errno()
    return OSError(err, os.strerror(err))


def _handled_fs_for_abi(abi: int) -> int:
    mask = _FS_ABI_1
    if abi >= 2:
        mask |= LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    return mask


def abi_version() -> int | None:
    """Return the kernel's highest supported Landlock ABI version, or None if unavailable."""
    if sys.platform != "linux" or platform.machine() not in _SUPPORTED_ARCHS:
        return None
    libc = _get_libc()
    res = libc.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if res < 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EOPNOTSUPP):
            return None
        raise OSError(err, os.strerror(err))
    return int(res)


def _pack_ruleset_attr(abi: int, handled_fs: int, handled_net: int, scoped: int) -> bytes:
    if abi >= 6:
        return struct.pack("=QQQ", handled_fs, handled_net, scoped)
    if abi >= 4:
        return struct.pack("=QQ", handled_fs, handled_net)
    return struct.pack("=Q", handled_fs)


def _add_path_rule(libc: ctypes.CDLL, ruleset_fd: int, path: str, allowed_access: int) -> None:
    try:
        parent_fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        attr = struct.pack("=Qi", allowed_access, parent_fd)
        rc = libc.syscall(
            ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint32(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.c_char_p(attr),
            ctypes.c_uint32(0),
        )
        if rc < 0:
            raise _oserror()
    finally:
        os.close(parent_fd)


def _add_net_port_rule(libc: ctypes.CDLL, ruleset_fd: int, port: int, allowed_access: int) -> None:
    attr = struct.pack("=QQ", allowed_access, port)
    rc = libc.syscall(
        ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
        ctypes.c_int(ruleset_fd),
        ctypes.c_uint32(LANDLOCK_RULE_NET_PORT),
        ctypes.c_char_p(attr),
        ctypes.c_uint32(0),
    )
    if rc < 0:
        raise _oserror()


def restrict(
    *,
    read_only_files: Iterable[str] = (),
    tcp_connect_ports: Iterable[int] = (),
) -> int | None:
    """Apply an irreversible Landlock ruleset to the current process.

    Denies all filesystem actions (except `READ_FILE` on `read_only_files`),
    denies all TCP `bind()` calls, allows TCP `connect()` only to
    `tcp_connect_ports` (ABI >= 4), and scopes signals and abstract Unix
    sockets to this domain (ABI >= 6).

    Returns the active Landlock ABI version, or None if the kernel does not
    support Landlock. Raises OSError if Landlock is supported but enforcement
    fails.
    """
    ports = sorted(set(tcp_connect_ports))
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"invalid TCP port for Landlock rule: {port!r}")

    abi = abi_version()
    if abi is None:
        log.warning("landlock unavailable on this kernel; continuing without landlock")
        return None

    libc = _get_libc()
    handled_fs = _handled_fs_for_abi(abi)
    handled_net = (
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        if abi >= 4 else 0
    )
    scoped = (
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        if abi >= 6 else 0
    )

    attr = _pack_ruleset_attr(abi, handled_fs, handled_net, scoped)
    ruleset_fd = libc.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_char_p(attr),
        ctypes.c_size_t(len(attr)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        raise _oserror()

    try:
        for path in dict.fromkeys(read_only_files):
            _add_path_rule(libc, ruleset_fd, path, LANDLOCK_ACCESS_FS_READ_FILE)

        if abi >= 4:
            for port in ports:
                _add_net_port_rule(libc, ruleset_fd, port, LANDLOCK_ACCESS_NET_CONNECT_TCP)

        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise _oserror()

        flags = LANDLOCK_RESTRICT_SELF_TSYNC if abi >= 8 else 0
        rc = libc.syscall(
            ctypes.c_long(_SYS_LANDLOCK_RESTRICT_SELF),
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint32(flags),
        )
        if rc < 0 and flags:
            # Fall back to single-thread restriction if a backported kernel rejects TSYNC.
            err = ctypes.get_errno()
            if err == errno.EINVAL:
                rc = libc.syscall(
                    ctypes.c_long(_SYS_LANDLOCK_RESTRICT_SELF),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_uint32(0),
                )
        if rc < 0:
            raise _oserror()
    finally:
        os.close(ruleset_fd)

    return abi
