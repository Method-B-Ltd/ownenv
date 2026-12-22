"""Symlink-safe host-side bidirectional sync for per-project agent state files.

Used when an agent writes auth/settings via atomic temp+rename (which replaces
symlinks and fails EBUSY on single-file bind mounts) alongside per-project DBs
that cannot be shared over virtiofs. All opens use `O_NOFOLLOW`.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

MAX_BYTES = 1024 * 1024


def _open_dir_nofollow(
    root: Path,
    parts: tuple[str, ...],
    *,
    create: bool,
    leaf_dir_mode: int = 0o755,
) -> int | None:
    """Open `root / *parts` as a directory fd without traversing symlinks under `root`."""
    if create:
        root.mkdir(parents=True, exist_ok=True)
    try:
        cur = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    for i, part in enumerate(parts):
        mode = leaf_dir_mode if i == len(parts) - 1 else 0o755
        try:
            nxt = os.open(part, flags, dir_fd=cur)
        except FileNotFoundError:
            if not create:
                os.close(cur)
                return None
            try:
                os.mkdir(part, mode, dir_fd=cur)
            except FileExistsError:
                pass
            except OSError:
                os.close(cur)
                return None
            try:
                nxt = os.open(part, flags, dir_fd=cur)
            except OSError:
                os.close(cur)
                return None
        except OSError:
            os.close(cur)
            return None
        os.close(cur)
        cur = nxt
    return cur


def _unlink_at(dir_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        pass


def _safe_stat(root: Path, rel: str) -> tuple[int, int, int] | None:
    """Return (mtime_ns, size, ino) if `root/rel` is a small regular file with no symlink hops."""
    parts = Path(rel).parts
    parent_fd = _open_dir_nofollow(root, parts[:-1], create=False)
    if parent_fd is None:
        return None
    try:
        st = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(parent_fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _safe_copy(src_root: Path, dst_root: Path, rel: str) -> bool:
    """Atomically copy regular file `src_root/rel` -> `dst_root/rel` without following symlinks."""
    parts = Path(rel).parts
    parent_parts, leaf = parts[:-1], parts[-1]
    src_dir_fd = _open_dir_nofollow(src_root, parent_parts, create=False)
    if src_dir_fd is None:
        return False
    try:
        try:
            src_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_dir_fd)
        except OSError:
            return False
        try:
            st = os.fstat(src_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
                return False
            chunks: list[bytes] = []
            total = 0
            while chunk := os.read(src_fd, 65536):
                total += len(chunk)
                if total > MAX_BYTES:
                    return False
                chunks.append(chunk)
            data = b"".join(chunks)
            atime_ns, mtime_ns = st.st_atime_ns, st.st_mtime_ns
        finally:
            os.close(src_fd)
    finally:
        os.close(src_dir_fd)

    dir_mode = 0o700 if parent_parts and parent_parts[-1] == ".xdg-antigravity" else 0o755
    dst_dir_fd = _open_dir_nofollow(dst_root, parent_parts, create=True, leaf_dir_mode=dir_mode)
    if dst_dir_fd is None:
        return False
    tmp = f".{leaf}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        try:
            dst_st = os.stat(leaf, dir_fd=dst_dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(dst_st.st_mode):
                return False
        except FileNotFoundError:
            pass
        except OSError:
            return False
        try:
            dst_fd = os.open(
                tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                dir_fd=dst_dir_fd,
            )
        except OSError:
            return False
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(dst_fd, view[written:])
            os.utime(dst_fd, ns=(atime_ns, mtime_ns))
        except OSError:
            os.close(dst_fd)
            _unlink_at(dst_dir_fd, tmp)
            return False
        os.close(dst_fd)
        try:
            os.replace(tmp, leaf, src_dir_fd=dst_dir_fd, dst_dir_fd=dst_dir_fd)
        except OSError:
            _unlink_at(dst_dir_fd, tmp)
            return False
        return True
    finally:
        os.close(dst_dir_fd)


def _safe_unlink(root: Path, rel: str) -> None:
    parts = Path(rel).parts
    parent_fd = _open_dir_nofollow(root, parts[:-1], create=False)
    if parent_fd is None:
        return
    try:
        st = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISREG(st.st_mode):
            os.unlink(parts[-1], dir_fd=parent_fd)
    except OSError:
        pass
    finally:
        os.close(parent_fd)


class StateSync:
    """Bidirectional host-side sync for selected files in a per-project state dir."""

    def __init__(
        self,
        project_dir: Path,
        shared_dir: Path,
        files: tuple[str, ...] | list[str],
        *,
        enabled: bool = True,
    ) -> None:
        self.project_dir = project_dir
        self.shared_dir = shared_dir
        self.files = tuple(files)
        self.enabled = enabled
        self._last: dict[str, tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]] = {}

    def seed(self) -> None:
        if not self.enabled:
            return
        self.shared_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        for rel in self.files:
            proj = _safe_stat(self.project_dir, rel)
            shared = _safe_stat(self.shared_dir, rel)
            if shared is not None and (proj is None or shared[0] > proj[0]):
                _safe_copy(self.shared_dir, self.project_dir, rel)
                proj = _safe_stat(self.project_dir, rel)
            elif proj is not None and (shared is None or proj[0] > shared[0]):
                _safe_copy(self.project_dir, self.shared_dir, rel)
                shared = _safe_stat(self.shared_dir, rel)
            self._last[rel] = (proj, shared)

    @staticmethod
    def _propagate(src_root: Path, dst_root: Path, src_stat, rel: str) -> None:
        if src_stat is None:
            _safe_unlink(dst_root, rel)
        else:
            _safe_copy(src_root, dst_root, rel)

    def step(self) -> None:
        if not self.enabled:
            return
        for rel in self.files:
            last_proj, last_shared = self._last.get(rel, (None, None))
            proj = _safe_stat(self.project_dir, rel)
            shared = _safe_stat(self.shared_dir, rel)
            proj_changed = proj != last_proj
            shared_changed = shared != last_shared
            if not proj_changed and not shared_changed:
                continue
            if proj_changed and shared_changed:
                if proj is not None and (shared is None or proj[0] > shared[0]):
                    _safe_copy(self.project_dir, self.shared_dir, rel)
                elif shared is not None:
                    _safe_copy(self.shared_dir, self.project_dir, rel)
            elif proj_changed:
                self._propagate(self.project_dir, self.shared_dir, proj, rel)
            else:
                self._propagate(self.shared_dir, self.project_dir, shared, rel)
            self._last[rel] = (
                _safe_stat(self.project_dir, rel),
                _safe_stat(self.shared_dir, rel),
            )
