"""Same-generation multi-file index snapshot & atomic HEAD switch with RW lock."""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from teachinghub.config import WorkspaceConfig
from teachinghub.paths import (
    PathSecurityError,
    atomic_write_bytes,
    atomic_write_json,
    ensure_safe_managed_dir,
    resolve_safe_write_target,
    resolve_workspace_path,
    sha256_bytes,
)
from teachinghub.scanner import build_index_payload
from teachinghub.search_catalog import build_search_catalog

SNAPSHOT_HEAD_SCHEMA = "teachinghub-snapshot-head-1"
SNAPSHOT_HEAD_FILENAME = "SNAPSHOT_HEAD.json"
RUNTIME_REL = ".teachinghub/runtime"
GENERATIONS_REL = ".teachinghub/runtime/generations"
HEAD_REL = f"{RUNTIME_REL}/{SNAPSHOT_HEAD_FILENAME}"

GEN_MARKER_FILENAME = ".teachinghub-generation.json"
GEN_MARKER_SCHEMA = "teachinghub-generation-marker-1"
GEN_MARKER_CREATOR = "teachinghub.snapshot"
GEN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
TOOL_GENERATION_FILES = frozenset({"index.json", "search_index.json", GEN_MARKER_FILENAME})


class SnapshotIntegrityError(RuntimeError):
    """Raised when SNAPSHOT_HEAD and its paired index/search files fail verification."""


class _SnapshotGenerationPrunedError(Exception):
    """Internal signal that a generation vanished because SNAPSHOT_HEAD rotated concurrently."""

    def __init__(self, generation_id: str, detail: str) -> None:
        super().__init__(detail)
        self.generation_id = generation_id
        self.detail = detail


class ReadWriteLock:
    """Fair readers-writer lock preventing writer starvation during snapshot switches."""

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._readers = 0
        self._writers_waiting = 0
        self._writer_active = False

    @contextmanager
    def read_lock(self) -> Iterator[None]:
        with self._cond:
            while self._writer_active or self._writers_waiting > 0:
                self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @contextmanager
    def write_lock(self) -> Iterator[None]:
        with self._cond:
            self._writers_waiting += 1
            try:
                while self._writer_active or self._readers > 0:
                    self._cond.wait()
                self._writer_active = True
            finally:
                self._writers_waiting -= 1
        try:
            yield
        finally:
            with self._cond:
                self._writer_active = False
                self._cond.notify_all()


@dataclass(frozen=True)
class SnapshotPair:
    head: dict[str, Any]
    index_payload: dict[str, Any]
    index_raw: bytes
    search_payload: dict[str, Any]
    search_raw: bytes

    @property
    def generation_id(self) -> str:
        return str(self.head["generation_id"])

    @property
    def index_sha256(self) -> str:
        return str(self.head["index_sha256"])

    @property
    def search_index_sha256(self) -> str:
        return str(self.head["search_index_sha256"])


def _canonical_json_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


class SnapshotStore:
    """Manages generationed `index.json` + `search_index.json` under `.teachinghub/runtime/`."""

    def __init__(self, workspace_root: Path, *, keep_generations: int = 3) -> None:
        self.workspace_root = workspace_root.resolve()
        self.runtime_dir = self.workspace_root / ".teachinghub" / "runtime"
        self.generations_dir = self.runtime_dir / "generations"
        self.head_path = self.runtime_dir / SNAPSHOT_HEAD_FILENAME
        self.keep_generations = max(1, int(keep_generations))
        self.rw_lock = ReadWriteLock()

    def exists(self) -> bool:
        try:
            head = resolve_workspace_path(
                self.workspace_root, HEAD_REL, allow_missing=False, forbid_symlinks=True
            )
            st = os.lstat(head)
            return stat.S_ISREG(st.st_mode)
        except (PathSecurityError, OSError):
            return False

    def _peek_head_generation_id(self) -> str | None:
        try:
            head_file = resolve_workspace_path(
                self.workspace_root, HEAD_REL, allow_missing=False, forbid_symlinks=True
            )
            st = os.lstat(head_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
            head = json.loads(head_file.read_bytes().decode("utf-8"))
            gen_id = head.get("generation_id") if isinstance(head, dict) else None
            return gen_id if isinstance(gen_id, str) and gen_id else None
        except Exception:
            return None

    def _load_pair_unlocked(self) -> SnapshotPair:
        try:
            head_file = resolve_workspace_path(
                self.workspace_root, HEAD_REL, allow_missing=False, forbid_symlinks=True
            )
        except PathSecurityError as exc:
            raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json missing or unsafe: {exc}") from exc

        try:
            st = os.lstat(head_file)
        except OSError as exc:
            raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json stat failed: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SnapshotIntegrityError("SNAPSHOT_HEAD.json must be a regular non-symlink file")

        try:
            head = json.loads(head_file.read_bytes().decode("utf-8"))
        except Exception as exc:
            raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json unreadable: {exc}") from exc
        if not isinstance(head, dict) or head.get("schema_version") != SNAPSHOT_HEAD_SCHEMA:
            raise SnapshotIntegrityError("SNAPSHOT_HEAD.json schema_version invalid")

        for req in ("generation_id", "index_rel", "index_sha256", "search_index_rel", "search_index_sha256"):
            if not isinstance(head.get(req), str) or not head[req]:
                raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json missing required field {req!r}")

        attempted_gen = head["generation_id"]
        try:
            index_path = resolve_workspace_path(
                self.workspace_root,
                f"{RUNTIME_REL}/{head['index_rel']}",
                allow_missing=False,
                forbid_symlinks=True,
            )
            search_path = resolve_workspace_path(
                self.workspace_root,
                f"{RUNTIME_REL}/{head['search_index_rel']}",
                allow_missing=False,
                forbid_symlinks=True,
            )
        except PathSecurityError as exc:
            latest_gen = self._peek_head_generation_id()
            if latest_gen is not None and latest_gen != attempted_gen:
                raise _SnapshotGenerationPrunedError(attempted_gen, str(exc)) from exc
            raise SnapshotIntegrityError(f"snapshot path invalid or missing: {exc}") from exc

        try:
            index_raw = index_path.read_bytes()
            search_raw = search_path.read_bytes()
        except FileNotFoundError as exc:
            latest_gen = self._peek_head_generation_id()
            if latest_gen is not None and latest_gen != attempted_gen:
                raise _SnapshotGenerationPrunedError(attempted_gen, str(exc)) from exc
            raise SnapshotIntegrityError(f"snapshot generation file missing: {exc}") from exc
        except OSError as exc:
            raise SnapshotIntegrityError(f"snapshot generation unreadable: {exc}") from exc

        if sha256_bytes(index_raw) != head["index_sha256"]:
            raise SnapshotIntegrityError("index.json SHA-256 mismatch against SNAPSHOT_HEAD")
        if sha256_bytes(search_raw) != head["search_index_sha256"]:
            raise SnapshotIntegrityError("search_index.json SHA-256 mismatch against SNAPSHOT_HEAD")

        try:
            index_payload = json.loads(index_raw.decode("utf-8"))
            search_payload = json.loads(search_raw.decode("utf-8"))
        except Exception as exc:
            raise SnapshotIntegrityError(f"corrupt JSON in snapshot generation: {exc}") from exc

        if not isinstance(index_payload, dict) or not isinstance(search_payload, dict):
            raise SnapshotIntegrityError("snapshot payloads must be JSON objects")
        if search_payload.get("index_sha256") != head["index_sha256"]:
            raise SnapshotIntegrityError("cross-generation mismatch between index and search_index")
        docs = search_payload.get("documents")
        if not isinstance(docs, list) or search_payload.get("document_count") != len(docs):
            raise SnapshotIntegrityError("search_index document_count mismatch")

        return SnapshotPair(
            head=head,
            index_payload=index_payload,
            index_raw=index_raw,
            search_payload=search_payload,
            search_raw=search_raw,
        )

    def read_pair(self, *, max_rotation_retries: int = 2) -> SnapshotPair:
        attempts = max(0, int(max_rotation_retries)) + 1
        last_pruned: _SnapshotGenerationPrunedError | None = None
        for _ in range(attempts):
            try:
                with self.rw_lock.read_lock():
                    return self._load_pair_unlocked()
            except _SnapshotGenerationPrunedError as exc:
                last_pruned = exc
        assert last_pruned is not None
        raise SnapshotIntegrityError(
            f"snapshot generation {last_pruned.generation_id} was replaced during read; retry request"
        ) from last_pruned

    def _inspect_tool_generation(self, gen_name: str) -> tuple[Path, list[Path]] | None:
        """Return `(gen_dir, verified_files)` ONLY if `gen_name` is a verified tool-owned generation."""
        if not GEN_ID_RE.fullmatch(gen_name):
            return None
        gen_rel = f"{GENERATIONS_REL}/{gen_name}"
        try:
            gen_dir = resolve_workspace_path(
                self.workspace_root, gen_rel, allow_missing=False, forbid_symlinks=True
            )
            st_dir = os.lstat(gen_dir)
        except (PathSecurityError, OSError):
            return None
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            return None

        marker_path = gen_dir / GEN_MARKER_FILENAME
        try:
            st_marker = os.lstat(marker_path)
        except OSError:
            return None
        if stat.S_ISLNK(st_marker.st_mode) or not stat.S_ISREG(st_marker.st_mode):
            return None
        try:
            marker = json.loads(marker_path.read_bytes().decode("utf-8"))
        except Exception:
            return None
        if (
            not isinstance(marker, dict)
            or marker.get("schema_version") != GEN_MARKER_SCHEMA
            or marker.get("creator") != GEN_MARKER_CREATOR
            or marker.get("generation_id") != gen_name
        ):
            return None

        verified_files: list[Path] = []
        try:
            entries = list(gen_dir.iterdir())
        except OSError:
            return None
        for entry in entries:
            if entry.name not in TOOL_GENERATION_FILES:
                # Never delete a directory that holds any unexpected/unrelated file or subdir.
                return None
            try:
                st_entry = os.lstat(entry)
            except OSError:
                return None
            if stat.S_ISLNK(st_entry.st_mode) or not stat.S_ISREG(st_entry.st_mode):
                return None
            verified_files.append(entry)
        return gen_dir, verified_files

    def _remove_verified_tool_generation(self, gen_name: str) -> bool:
        inspected = self._inspect_tool_generation(gen_name)
        if inspected is None:
            return False
        gen_dir, verified_files = inspected
        for fpath in verified_files:
            try:
                fpath.unlink()
            except OSError:
                return False
        try:
            gen_dir.rmdir()
        except OSError:
            return False
        return True

    def build_and_commit(
        self,
        config: WorkspaceConfig,
        *,
        pdf_backend: str = "auto",
        pre_commit_hook: Callable[[Path, dict[str, Any]], None] | None = None,
    ) -> SnapshotPair:
        """Build a new generation, verify both files, then atomically switch SNAPSHOT_HEAD."""
        if config.workspace_root.resolve() != self.workspace_root:
            raise PathSecurityError("config.workspace_root does not match SnapshotStore workspace_root")
        # Validate managed runtime/generations path boundaries BEFORE reading/writing anything.
        ensure_safe_managed_dir(self.workspace_root, GENERATIONS_REL)

        previous_search: dict[str, Any] | None = None
        if self.exists():
            try:
                previous_search = self.read_pair().search_payload
            except SnapshotIntegrityError:
                previous_search = None

        gen_id = uuid.uuid4().hex
        gen_rel = f"{GENERATIONS_REL}/{gen_id}"
        gen_dir = ensure_safe_managed_dir(self.workspace_root, gen_rel)
        committed = False
        try:
            marker_target = resolve_safe_write_target(
                self.workspace_root, f"{gen_rel}/{GEN_MARKER_FILENAME}"
            )
            atomic_write_json(
                marker_target,
                {
                    "schema_version": GEN_MARKER_SCHEMA,
                    "creator": GEN_MARKER_CREATOR,
                    "generation_id": gen_id,
                },
            )

            index_payload = build_index_payload(config)
            index_raw = _canonical_json_bytes(index_payload)
            index_sha = sha256_bytes(index_raw)

            search_payload = build_search_catalog(
                config.workspace_root,
                index_payload,
                index_sha256=index_sha,
                previous_catalog=previous_search,
                pdf_backend=pdf_backend,
            )
            search_raw = _canonical_json_bytes(search_payload)
            search_sha = sha256_bytes(search_raw)

            if search_payload.get("index_sha256") != index_sha:
                raise SnapshotIntegrityError("staged search_index failed parent index_sha256 check")
            if search_payload.get("document_count") != len(search_payload.get("documents", [])):
                raise SnapshotIntegrityError("staged search_index document_count inconsistent")

            index_file = resolve_safe_write_target(self.workspace_root, f"{gen_rel}/index.json")
            search_file = resolve_safe_write_target(self.workspace_root, f"{gen_rel}/search_index.json")
            atomic_write_bytes(index_file, index_raw)
            atomic_write_bytes(search_file, search_raw)

            # Re-verify written bytes on disk prior to committing HEAD.
            if sha256_bytes(index_file.read_bytes()) != index_sha:
                raise SnapshotIntegrityError("staged index.json verification failed on disk")
            if sha256_bytes(search_file.read_bytes()) != search_sha:
                raise SnapshotIntegrityError("staged search_index.json verification failed on disk")

            head_payload = {
                "schema_version": SNAPSHOT_HEAD_SCHEMA,
                "generation_id": gen_id,
                "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "index_rel": f"generations/{gen_id}/index.json",
                "index_sha256": index_sha,
                "search_index_rel": f"generations/{gen_id}/search_index.json",
                "search_index_sha256": search_sha,
            }
            if pre_commit_hook is not None:
                pre_commit_hook(gen_dir, dict(head_payload))

            with self.rw_lock.write_lock():
                head_target = resolve_safe_write_target(self.workspace_root, HEAD_REL)
                atomic_write_json(head_target, head_payload)
                committed = True
                pair = self._load_pair_unlocked()
                self._prune_old_generations_unlocked(active_gen_id=gen_id)
                return pair
        finally:
            if not committed:
                self._remove_verified_tool_generation(gen_id)

    def _prune_old_generations_unlocked(self, *, active_gen_id: str) -> None:
        try:
            gens_dir = resolve_workspace_path(
                self.workspace_root, GENERATIONS_REL, allow_missing=False, forbid_symlinks=True
            )
        except PathSecurityError:
            return
        if not gens_dir.is_dir():
            return

        verified_candidates: list[tuple[int, str]] = []
        for entry in gens_dir.iterdir():
            if entry.name == active_gen_id:
                continue
            inspected = self._inspect_tool_generation(entry.name)
            if inspected is None:
                continue
            gen_dir, _ = inspected
            try:
                mtime_ns = os.lstat(gen_dir).st_mtime_ns
            except OSError:
                continue
            verified_candidates.append((mtime_ns, entry.name))

        verified_candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        for _, stale_name in verified_candidates[max(0, self.keep_generations - 1) :]:
            self._remove_verified_tool_generation(stale_name)
