"""Workspace path containment, symlink defense, and atomic local I/O."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import posixpath
import stat
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


_INPROC_LOCKS_GUARD = threading.Lock()
_INPROC_FILE_LOCKS: dict[Path, threading.RLock] = {}
_INPROC_LOCK_DEPTH: dict[tuple[Path, int], int] = {}


class PathSecurityError(ValueError):
    """Raised when a path attempts traversal, symlink escape, or invalid access."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _normalize_rel_posix(rel_path: str) -> str:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise PathSecurityError("relative path must be a non-empty string")
    if "\x00" in rel_path:
        raise PathSecurityError("path contains NUL byte")
    if "\\" in rel_path:
        raise PathSecurityError("backslashes are forbidden in workspace-relative paths")
    if rel_path.startswith("/") or (len(rel_path) >= 2 and rel_path[1] == ":"):
        raise PathSecurityError("absolute paths are forbidden")
    parts = [p for p in rel_path.split("/") if p != ""]
    if not parts or any(part in {".", ".."} for part in parts):
        raise PathSecurityError(f"path traversal segments are forbidden: {rel_path!r}")
    norm = posixpath.normpath("/".join(parts))
    if norm in {"", ".", ".."} or norm.startswith("../"):
        raise PathSecurityError(f"invalid normalized relative path: {rel_path!r}")
    return norm


def resolve_workspace_path(
    workspace_root: Path,
    rel_path: str,
    *,
    allow_missing: bool = False,
    forbid_symlinks: bool = True,
) -> Path:
    """Resolve `rel_path` strictly inside `workspace_root` with symlink-escape protection."""
    root_real = workspace_root.resolve()
    if not root_real.is_dir():
        raise PathSecurityError("workspace root does not exist or is not a directory")

    norm = _normalize_rel_posix(rel_path)
    cursor = root_real
    parts = norm.split("/")
    for idx, part in enumerate(parts):
        cursor = cursor / part
        try:
            st = os.lstat(cursor)
        except FileNotFoundError:
            if allow_missing:
                remaining = cursor.joinpath(*parts[idx + 1 :])
                resolved_parent = cursor.parent.resolve()
                if resolved_parent != root_real and root_real not in resolved_parent.parents:
                    raise PathSecurityError("resolved path escapes workspace root")
                return remaining
            raise PathSecurityError(f"path does not exist: {norm}")
        if forbid_symlinks and stat.S_ISLNK(st.st_mode):
            raise PathSecurityError(f"symlink forbidden inside workspace path: {norm}")

    resolved = cursor.resolve()
    if resolved != root_real and root_real not in resolved.parents:
        raise PathSecurityError(f"resolved path escapes workspace root: {norm}")
    return resolved


def ensure_safe_managed_dir(workspace_root: Path, rel_dir: str, *, mode: int = 0o755) -> Path:
    """Create/verify a managed directory strictly inside `workspace_root` with zero symlinks."""
    root_real = workspace_root.resolve()
    if not root_real.is_dir():
        raise PathSecurityError("workspace root does not exist or is not a directory")

    norm = _normalize_rel_posix(rel_dir)
    cursor = root_real
    for part in norm.split("/"):
        cursor = cursor / part
        try:
            st = os.lstat(cursor)
        except FileNotFoundError:
            try:
                os.mkdir(cursor, mode)
                sync_directory(cursor.parent)
            except FileExistsError:
                pass
            st = os.lstat(cursor)
        if stat.S_ISLNK(st.st_mode):
            raise PathSecurityError(f"symlink forbidden in managed directory path: {norm}")
        if not stat.S_ISDIR(st.st_mode):
            raise PathSecurityError(f"non-directory component in managed directory path: {norm}")

    resolved = cursor.resolve()
    if resolved != root_real and root_real not in resolved.parents:
        raise PathSecurityError(f"managed directory escapes workspace root: {norm}")
    return resolved


def resolve_safe_write_target(
    workspace_root: Path,
    rel_path: str,
    *,
    create_parents: bool = True,
) -> Path:
    """Validate parent directory chain and target file before any write inside `workspace_root`."""
    root_real = workspace_root.resolve()
    if not root_real.is_dir():
        raise PathSecurityError("workspace root does not exist or is not a directory")

    norm = _normalize_rel_posix(rel_path)
    parent_rel, _, filename = norm.rpartition("/")
    if parent_rel:
        if create_parents:
            parent_dir = ensure_safe_managed_dir(root_real, parent_rel)
        else:
            parent_dir = resolve_workspace_path(root_real, parent_rel, allow_missing=False, forbid_symlinks=True)
            if not parent_dir.is_dir():
                raise PathSecurityError(f"parent path is not a directory: {parent_rel}")
    else:
        parent_dir = root_real

    target = parent_dir / filename
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode):
            raise PathSecurityError(f"refusing to write through symlink target: {norm}")
        if not stat.S_ISREG(st.st_mode):
            raise PathSecurityError(f"refusing to overwrite non-regular file: {norm}")

    parent_real = target.parent.resolve()
    if parent_real != root_real and root_real not in parent_real.parents:
        raise PathSecurityError(f"write target escapes workspace root: {norm}")
    return target


def workspace_rel_posix(workspace_root: Path, path: Path) -> str:
    root_real = workspace_root.resolve()
    target_real = path.resolve()
    if target_real != root_real and root_real not in target_real.parents:
        raise PathSecurityError("target path is outside workspace root")
    return target_real.relative_to(root_real).as_posix()


def sync_directory(directory: Path) -> None:
    """Best-effort directory fsync (POSIX); safely ignored on platforms without O_DIRECTORY."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Write `data` atomically to `path` using temp file + fsync + os.replace."""
    try:
        existing_st = os.lstat(path)
    except FileNotFoundError:
        existing_st = None
    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise PathSecurityError(f"refusing atomic write over symlink: {path.name}")
        if not stat.S_ISREG(existing_st.st_mode):
            raise PathSecurityError(f"refusing atomic write over non-regular file: {path.name}")

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{path.name}.tmp-{uuid.uuid4().hex}"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(10):
            try:
                os.replace(tmp_path, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 9:
                    raise
                time.sleep(0.01 * (attempt + 1))
        sync_directory(path.parent)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, payload: Any, *, mode: int = 0o644) -> bytes:
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw, mode=mode)
    return raw


def safe_append_text_line(
    workspace_root: Path,
    rel_path: str,
    line: str,
    *,
    mode: int = 0o644,
) -> Path:
    """Append a UTF-8 line to a non-symlink file strictly inside `workspace_root`."""
    target = resolve_safe_write_target(workspace_root, rel_path, create_parents=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target), flags, mode)
    with os.fdopen(fd, "ab") as fh:
        fh.write(line.encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    return target


def companion_lock_rel_path(workspace_root: Path, rel_path: str) -> str:
    """Resolve a dot-prefixed companion lock path beside `rel_path` inside `workspace_root`."""
    root_real = workspace_root.resolve()
    resolved_target = resolve_workspace_path(
        root_real,
        rel_path,
        allow_missing=True,
        forbid_symlinks=True,
    )
    norm_rel = resolved_target.relative_to(root_real).as_posix()
    parent_rel, _, filename = norm_rel.rpartition("/")
    lock_name = f"{filename}.lock" if filename.startswith(".") else f".{filename}.lock"
    return f"{parent_rel}/{lock_name}" if parent_rel else lock_name


def _get_inproc_file_lock(lock_path: Path) -> threading.RLock:
    with _INPROC_LOCKS_GUARD:
        lock = _INPROC_FILE_LOCKS.get(lock_path)
        if lock is None:
            lock = threading.RLock()
            _INPROC_FILE_LOCKS[lock_path] = lock
        return lock


@contextlib.contextmanager
def workspace_file_lock(workspace_root: Path, rel_path: str) -> Iterator[Path]:
    """Serialize read-modify-write transactions for one ledger across threads and OS processes."""
    lock_rel = companion_lock_rel_path(workspace_root, rel_path)
    lock_path = resolve_safe_write_target(workspace_root, lock_rel, create_parents=True)
    inproc_lock = _get_inproc_file_lock(lock_path)
    with inproc_lock:
        depth_key = (lock_path, threading.get_ident())
        if _INPROC_LOCK_DEPTH.get(depth_key, 0) > 0:
            _INPROC_LOCK_DEPTH[depth_key] += 1
            try:
                yield lock_path
            finally:
                _INPROC_LOCK_DEPTH[depth_key] -= 1
            return
        # Re-validate target right before open in case lock_path changed while waiting.
        lock_path = resolve_safe_write_target(workspace_root, lock_rel, create_parents=True)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.EACCES, errno.EROFS, errno.EPERM}:
                raise PathSecurityError(f"lock target is not safely writable ({lock_rel}): {exc}") from exc
            raise
        locked = False
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise PathSecurityError(f"lock target is not a regular file: {lock_rel}")
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:  # pragma: no cover - Windows
                if fst.st_size == 0:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        os.write(fd, b"\0")
                    except OSError:
                        pass
                deadline = time.monotonic() + 30.0
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"timed out waiting for workspace file lock: {lock_rel}")
                        time.sleep(0.01)
            else:  # pragma: no cover
                raise RuntimeError("no cross-process file locking backend available")
            _INPROC_LOCK_DEPTH[depth_key] = 1
            try:
                yield lock_path
            finally:
                _INPROC_LOCK_DEPTH.pop(depth_key, None)
        finally:
            try:
                if locked:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:  # pragma: no cover - Windows
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)
