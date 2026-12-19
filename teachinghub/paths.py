"""Workspace path containment, symlink defense, and atomic local I/O."""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import stat
import uuid
from pathlib import Path
from typing import Any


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
                # Remaining segments do not exist yet; still ensure lexical containment.
                remaining = cursor.joinpath(*parts[idx + 1 :])
                # Verify parent resolved stays within workspace.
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
        os.replace(tmp_path, path)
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
