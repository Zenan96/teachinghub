"""Same-generation multi-file index snapshot & atomic HEAD switch with RW lock."""
from __future__ import annotations

import json
import shutil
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
    resolve_workspace_path,
    sha256_bytes,
)
from teachinghub.scanner import build_index_payload
from teachinghub.search_catalog import build_search_catalog

SNAPSHOT_HEAD_SCHEMA = "teachinghub-snapshot-head-1"
SNAPSHOT_HEAD_FILENAME = "SNAPSHOT_HEAD.json"


class SnapshotIntegrityError(RuntimeError):
    """Raised when SNAPSHOT_HEAD and its paired index/search files fail verification."""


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
        return self.head_path.is_file() and not self.head_path.is_symlink()

    def _load_pair_unlocked(self) -> SnapshotPair:
        if self.head_path.is_symlink():
            raise SnapshotIntegrityError("SNAPSHOT_HEAD.json symlink rejected")
        if not self.head_path.is_file():
            raise SnapshotIntegrityError("SNAPSHOT_HEAD.json does not exist yet")
        try:
            head = json.loads(self.head_path.read_bytes().decode("utf-8"))
        except Exception as exc:
            raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json unreadable: {exc}") from exc
        if not isinstance(head, dict) or head.get("schema_version") != SNAPSHOT_HEAD_SCHEMA:
            raise SnapshotIntegrityError("SNAPSHOT_HEAD.json schema_version invalid")

        for req in ("generation_id", "index_rel", "index_sha256", "search_index_rel", "search_index_sha256"):
            if not isinstance(head.get(req), str) or not head[req]:
                raise SnapshotIntegrityError(f"SNAPSHOT_HEAD.json missing required field {req!r}")

        try:
            index_path = resolve_workspace_path(self.runtime_dir, head["index_rel"], allow_missing=False)
            search_path = resolve_workspace_path(
                self.runtime_dir, head["search_index_rel"], allow_missing=False
            )
        except PathSecurityError as exc:
            raise SnapshotIntegrityError(f"snapshot path invalid or missing: {exc}") from exc

        index_raw = index_path.read_bytes()
        search_raw = search_path.read_bytes()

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

    def read_pair(self) -> SnapshotPair:
        with self.rw_lock.read_lock():
            return self._load_pair_unlocked()

    def build_and_commit(
        self,
        config: WorkspaceConfig,
        *,
        pdf_backend: str = "auto",
        pre_commit_hook: Callable[[Path, dict[str, Any]], None] | None = None,
    ) -> SnapshotPair:
        """Build a new generation, verify both files, then atomically switch SNAPSHOT_HEAD."""
        previous_search: dict[str, Any] | None = None
        if self.exists():
            try:
                previous_search = self.read_pair().search_payload
            except SnapshotIntegrityError:
                previous_search = None

        gen_id = uuid.uuid4().hex
        gen_dir = self.generations_dir / gen_id
        gen_dir.mkdir(parents=True, exist_ok=True)
        committed = False
        try:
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

            index_file = gen_dir / "index.json"
            search_file = gen_dir / "search_index.json"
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
                atomic_write_json(self.head_path, head_payload)
                committed = True
                pair = self._load_pair_unlocked()
                self._prune_old_generations_unlocked(active_gen_id=gen_id)
                return pair
        finally:
            if not committed and gen_dir.exists():
                shutil.rmtree(gen_dir, ignore_errors=True)

    def _prune_old_generations_unlocked(self, *, active_gen_id: str) -> None:
        if not self.generations_dir.is_dir():
            return
        candidates = [
            p
            for p in self.generations_dir.iterdir()
            if p.is_dir() and not p.is_symlink() and p.name != active_gen_id
        ]
        candidates.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
        for stale in candidates[max(0, self.keep_generations - 1) :]:
            shutil.rmtree(stale, ignore_errors=True)
