"""Access checks: `ownenv` group membership and `/dev/kvm` access."""

from __future__ import annotations

import grp
import os
import pwd
import subprocess
from pathlib import Path

from .config import ConfigError

GROUP = "ownenv"
KVM = "/dev/kvm"
KVM_GROUP = "kvm"
KVM_NESTED_PARAMS = (
    Path("/sys/module/kvm_intel/parameters/nested"),
    Path("/sys/module/kvm_amd/parameters/nested"),
)


def _gid(name: str) -> int | None:
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def in_group(name: str, user: str | pwd.struct_passwd | None = None) -> bool:
    """Whether USER is a member of group NAME (supplementary or primary)."""
    pw = pwd.getpwuid(os.getuid()) if user is None else (
        pwd.getpwnam(user) if isinstance(user, str) else user
    )
    try:
        g = grp.getgrnam(name)
    except KeyError:
        return False
    return pw.pw_name in g.gr_mem or pw.pw_gid == g.gr_gid


def _process_groups() -> set[int]:
    return set(os.getgroups()) | {os.getegid()}


def manager_groups(uid: int | None = None) -> set[int] | None:
    """Supplementary groups of the user's systemd manager, or None if unavailable."""
    uid = os.getuid() if uid is None else uid
    try:
        pid = subprocess.run(
            ["systemctl", "show", f"user@{uid}.service", "-p", "MainPID", "--value"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
        if not pid or pid == "0":
            return None
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("Groups:"):
                    return {int(g) for g in line.split()[1:]}
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def _stale_manager_msg(user: pwd.struct_passwd, group: str, what: str) -> str:
    return (
        f"your systemd user manager (user@{user.pw_uid}), which runs {what}, "
        f"started before you were in the `{group}` group; log out of every session, "
        f"or: sudo systemctl restart user@{user.pw_uid}"
    )


def _missing_group_msg(user: pwd.struct_passwd, group: str, reason: str) -> str:
    if in_group(group, user):
        return (
            f"you were added to the `{group}` group after this login started; "
            f"log out and in again (every session)"
        )
    return (
        f"you are not in the `{group}` group, which {reason}; "
        f"an admin runs: sudo gpasswd -a $USER {group}  -- then log in again"
    )


def nested_kvm_problem() -> str | None:
    """Return an error if host KVM does not have nested virtualisation enabled."""
    found = False
    for path in KVM_NESTED_PARAMS:
        if not path.exists():
            continue
        found = True
        try:
            val = path.read_text(encoding="ascii", errors="replace").strip()
        except OSError as exc:
            return f"cannot read {path}: {exc}"
        if val.lower() in ("1", "y"):
            return None
        mod = path.parents[1].name
        return (
            f"nested virtualisation is disabled on this host ({path} is {val!r}); "
            f"enable it (e.g. `options {mod} nested=1` in /etc/modprobe.d/) "
            f"or set `nested = false` in the project config"
        )
    if not found:
        return (
            "cannot verify nested virtualisation on this host "
            "(neither kvm_intel nor kvm_amd nested parameter is present in /sys/module)"
        )
    return None


def problems(*, manager: bool = True, nested: bool = False) -> list[str]:
    """Reasons this user cannot run ownenv sessions yet (empty if ready)."""
    if os.geteuid() == 0:
        return ["ownenv runs as the user whose sessions they are, not as root"]
    user = pwd.getpwuid(os.getuid())
    have = _process_groups()
    out = []
    gid = _gid(GROUP)
    if gid is None:
        out.append(
            f"there is no `{GROUP}` group: the ownenv packages are not (fully) "
            f"installed -- sudo apt install ownenv"
        )
    elif gid not in have:
        out.append(_missing_group_msg(
            user, GROUP, "ownenv requires (it admits you to the package cache and reverse proxy)",
        ))
    elif manager and (mgr := manager_groups()) is not None and gid not in mgr:
        out.append(_stale_manager_msg(user, GROUP, "the sessions"))
    kvm_errs = _kvm_problems(user, have, manager)
    out += kvm_errs
    if nested and not kvm_errs and (why := nested_kvm_problem()):
        out.append(why)
    return out


def _kvm_problems(user: pwd.struct_passwd, have: set[int], manager: bool) -> list[str]:
    try:
        st = os.stat(KVM)
    except FileNotFoundError:
        return [
            f"there is no {KVM}: this machine has no hardware virtualisation "
            f"(or it is disabled in firmware, or the kvm module is not loaded)"
        ]
    except OSError as e:
        return [f"cannot stat {KVM}: {e}"]

    # os.access also accounts for logind uaccess ACLs that mode bits don't show.
    if os.access(KVM, os.R_OK | os.W_OK):
        by_owner = st.st_uid == user.pw_uid and (st.st_mode & 0o600) == 0o600
        by_group = st.st_gid in have and (st.st_mode & 0o060) == 0o060
        if (by_group and not by_owner and (st.st_mode & 0o006) != 0o006 and manager
                and (mgr := manager_groups()) is not None and st.st_gid not in mgr):
            return [_stale_manager_msg(user, KVM_GROUP, "the VMs")]
        return []
    if st.st_gid != _gid(KVM_GROUP) or (st.st_mode & 0o060) != 0o060:
        return [
            f"{KVM} is not read-write for its `{KVM_GROUP}` group; "
            f"give your user read-write access to it"
        ]
    return [_missing_group_msg(user, KVM_GROUP, f"ownenv's VMs need for {KVM}")]


def require(*, manager: bool = True, nested: bool = False) -> None:
    """Raise ConfigError if this user cannot run ownenv sessions."""
    if found := problems(manager=manager, nested=nested):
        raise ConfigError("cannot run ownenv sessions yet:\n  " + "\n  ".join(found))
