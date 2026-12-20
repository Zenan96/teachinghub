"""Local JSON operations store: feedback ledger, print/prep state, and audit log."""
from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import threading
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.paths import (
    PathSecurityError,
    atomic_write_json,
    resolve_safe_write_target,
    resolve_workspace_path,
    safe_append_text_line,
    workspace_file_lock,
)

ALLOWED_FEEDBACK_STATUSES = frozenset({"open", "addressed", "declined"})
ALLOWED_FEEDBACK_SCOPES = frozenset({"lesson", "course"})
ALLOWED_FEEDBACK_CATEGORIES = frozenset(
    {"material_rule", "content_accuracy", "assessment", "pacing", "workflow", "other"}
)
ALLOWED_FEEDBACK_PRIORITIES = frozenset({"normal", "high"})
ALLOWED_PRINT_ITEM_FIELDS = frozenset(
    {"printed", "ready", "copies", "note", "updated_at", "lesson_content_sha256"}
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
OPERATIONS_DIRNAME = ".teachinghub"
FEEDBACK_FILENAME = "feedback.json"
PRINT_STATE_FILENAME = "print_state.json"
AUDIT_LOG_FILENAME = "audit_log.jsonl"

FEEDBACK_REL = f"{OPERATIONS_DIRNAME}/{FEEDBACK_FILENAME}"
PRINT_STATE_REL = f"{OPERATIONS_DIRNAME}/{PRINT_STATE_FILENAME}"
AUDIT_LOG_REL = f"{OPERATIONS_DIRNAME}/{AUDIT_LOG_FILENAME}"

FEEDBACK_SCHEMA_VERSION = "teachinghub-feedback-1"
PRINT_STATE_SCHEMA_VERSION = "teachinghub-print-state-1"


class OperationsError(ValueError):
    """Raised when an invalid operations update is requested."""


class OperationsCorruptError(OperationsError):
    """Raised fail-closed when an existing operations ledger is corrupt or invalid."""


class OperationsConflictError(OperationsError):
    """Raised when a write conflicts with current slot content fingerprint (HTTP 409)."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class OperationsStore:
    """Thread-safe local JSON storage under `<workspace>/.teachinghub/` (zero DB)."""

    def __init__(self, workspace_root: Path) -> None:
        self.workspace_root = workspace_root.resolve()
        self.state_dir = self.workspace_root / OPERATIONS_DIRNAME
        self.feedback_path = self.state_dir / FEEDBACK_FILENAME
        self.print_state_path = self.state_dir / PRINT_STATE_FILENAME
        self.audit_log_path = self.state_dir / AUDIT_LOG_FILENAME
        self._lock = threading.RLock()

    def _load_existing_or_init(self, rel_path: str, *, default: dict[str, Any]) -> dict[str, Any]:
        """Read an existing ledger strictly; initialize ONLY when the file does not exist."""
        target = resolve_workspace_path(
            self.workspace_root,
            rel_path,
            allow_missing=True,
            forbid_symlinks=True,
        )
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return dict(default)
        if stat.S_ISLNK(st.st_mode):
            raise OperationsCorruptError(f"refusing to read symlink ledger: {rel_path}")
        if not stat.S_ISREG(st.st_mode):
            raise OperationsCorruptError(f"operations ledger is not a regular file: {rel_path}")
        try:
            raw_text = target.read_bytes().decode("utf-8")
            data = json.loads(raw_text)
        except Exception as exc:
            raise OperationsCorruptError(
                f"corrupt JSON in {rel_path}; refusing to overwrite existing bytes: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise OperationsCorruptError(
                f"invalid root structure in {rel_path}; expected JSON object"
            )
        return data

    def _load_feedback_ledger(self) -> dict[str, Any]:
        data = self._load_existing_or_init(
            FEEDBACK_REL,
            default={"schema_version": FEEDBACK_SCHEMA_VERSION, "entries": []},
        )
        if data.get("schema_version") != FEEDBACK_SCHEMA_VERSION:
            raise OperationsCorruptError(
                f"unsupported schema_version in {FEEDBACK_REL}: {data.get('schema_version')!r}"
            )
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise OperationsCorruptError(f"invalid 'entries' field in {FEEDBACK_REL}; expected list")
        validated: list[dict[str, Any]] = []
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise OperationsCorruptError(f"feedback entry[{idx}] in {FEEDBACK_REL} must be an object")
            if (
                not isinstance(entry.get("id"), str)
                or not entry["id"].strip()
                or not isinstance(entry.get("course_id"), str)
                or not entry["course_id"].strip()
                or entry.get("scope") not in ALLOWED_FEEDBACK_SCOPES
                or entry.get("status") not in ALLOWED_FEEDBACK_STATUSES
            ):
                raise OperationsCorruptError(f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid schema")
            if entry["scope"] == "lesson" and (
                not isinstance(entry.get("lesson_id"), str) or not entry["lesson_id"].strip()
            ):
                raise OperationsCorruptError(
                    f"lesson-scoped feedback entry[{idx}] in {FEEDBACK_REL} missing lesson_id"
                )
            if "lesson_content_sha256" in entry and entry["lesson_content_sha256"] is not None:
                sha_val = entry["lesson_content_sha256"]
                if not isinstance(sha_val, str) or not SHA256_HEX_RE.fullmatch(sha_val):
                    raise OperationsCorruptError(
                        f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid lesson_content_sha256"
                    )
            if "category" in entry and entry["category"] is not None:
                if entry["category"] not in ALLOWED_FEEDBACK_CATEGORIES:
                    raise OperationsCorruptError(
                        f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid category"
                    )
            if "priority" in entry and entry["priority"] is not None:
                if entry["priority"] not in ALLOWED_FEEDBACK_PRIORITIES:
                    raise OperationsCorruptError(
                        f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid priority"
                    )
            if "title" in entry and entry["title"] is not None and not isinstance(entry["title"], str):
                raise OperationsCorruptError(
                    f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid title"
                )
            if (
                "addressed_by" in entry
                and entry["addressed_by"] is not None
                and not isinstance(entry["addressed_by"], str)
            ):
                raise OperationsCorruptError(
                    f"feedback entry[{idx}] in {FEEDBACK_REL} has invalid addressed_by"
                )
            validated.append(dict(entry))
        return {"schema_version": FEEDBACK_SCHEMA_VERSION, "entries": validated}

    def _load_print_state_ledger(self) -> dict[str, Any]:
        data = self._load_existing_or_init(
            PRINT_STATE_REL,
            default={"schema_version": PRINT_STATE_SCHEMA_VERSION, "items": {}},
        )
        if data.get("schema_version") != PRINT_STATE_SCHEMA_VERSION:
            raise OperationsCorruptError(
                f"unsupported schema_version in {PRINT_STATE_REL}: {data.get('schema_version')!r}"
            )
        items = data.get("items")
        if not isinstance(items, dict):
            raise OperationsCorruptError(f"invalid 'items' field in {PRINT_STATE_REL}; expected object")
        validated: dict[str, dict[str, Any]] = {}
        for k, v in items.items():
            if not isinstance(k, str) or not k.strip() or len(k) > 256 or not isinstance(v, dict):
                raise OperationsCorruptError(
                    f"invalid print_state entry for key {k!r} in {PRINT_STATE_REL}"
                )
            unknown_fields = set(v.keys()) - ALLOWED_PRINT_ITEM_FIELDS
            if unknown_fields:
                raise OperationsCorruptError(
                    f"unknown fields {sorted(unknown_fields)} in {PRINT_STATE_REL} for key {k!r}"
                )
            if "printed" in v and type(v["printed"]) is not bool:
                raise OperationsCorruptError(
                    f"invalid 'printed' type in {PRINT_STATE_REL} for key {k!r}; expected bool"
                )
            if "ready" in v and type(v["ready"]) is not bool:
                raise OperationsCorruptError(
                    f"invalid 'ready' type in {PRINT_STATE_REL} for key {k!r}; expected bool"
                )
            if "copies" in v and (
                type(v["copies"]) is not int or v["copies"] < 0 or v["copies"] > 10000
            ):
                raise OperationsCorruptError(
                    f"invalid 'copies' value in {PRINT_STATE_REL} for key {k!r}; expected int 0..10000"
                )
            if "note" in v and not isinstance(v["note"], str):
                raise OperationsCorruptError(
                    f"invalid 'note' type in {PRINT_STATE_REL} for key {k!r}; expected string"
                )
            if "updated_at" in v and not isinstance(v["updated_at"], str):
                raise OperationsCorruptError(
                    f"invalid 'updated_at' type in {PRINT_STATE_REL} for key {k!r}; expected string"
                )
            if "lesson_content_sha256" in v and (
                not isinstance(v["lesson_content_sha256"], str)
                or not SHA256_HEX_RE.fullmatch(v["lesson_content_sha256"])
            ):
                raise OperationsCorruptError(
                    f"invalid 'lesson_content_sha256' in {PRINT_STATE_REL} for key {k!r}; expected 64-hex sha256"
                )
            validated[k] = dict(v)
        return {"schema_version": PRINT_STATE_SCHEMA_VERSION, "items": validated}

    def validate_audit_target(self) -> Path:
        """Verify audit lock and audit log path are inside workspace, non-symlink, and writable."""
        with workspace_file_lock(self.workspace_root, AUDIT_LOG_REL):
            target = resolve_safe_write_target(
                self.workspace_root, AUDIT_LOG_REL, create_parents=True
            )
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(str(target), flags, 0o644)
                os.close(fd)
            except OSError as exc:
                raise PathSecurityError(f"audit log target is not safely writable: {exc}") from exc
            return target

    @contextlib.contextmanager
    def audit_transaction(self) -> Iterator[Path]:
        """Acquire and hold the real audit lock and validate audit target until append completes."""
        with workspace_file_lock(self.workspace_root, AUDIT_LOG_REL):
            yield self.validate_audit_target()

    def append_audit(self, action: str, details: dict[str, Any]) -> None:
        with workspace_file_lock(self.workspace_root, AUDIT_LOG_REL):
            record = {
                "timestamp_utc": _utc_now(),
                "action": action,
                "details": details,
            }
            line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
            safe_append_text_line(self.workspace_root, AUDIT_LOG_REL, line)

    def list_feedback(
        self,
        *,
        course_id: str | None = None,
        lesson_id: str | None = None,
        scope: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            data = self._load_feedback_ledger()
            entries = data["entries"]
        out: list[dict[str, Any]] = []
        for entry in entries:
            if course_id and entry.get("course_id") != course_id:
                continue
            if lesson_id and entry.get("lesson_id") != lesson_id:
                continue
            if scope and entry.get("scope") != scope:
                continue
            if status and entry.get("status") != status:
                continue
            out.append(entry)
        out.sort(key=lambda e: str(e.get("updated_at") or e.get("created_at") or ""), reverse=True)
        return out

    def upsert_feedback(
        self,
        *,
        course_id: str,
        scope: str = "lesson",
        lesson_id: str | None = None,
        entry_id: str | None = None,
        status: str = "open",
        misconception: str = "",
        material_action: str = "",
        note: str = "",
        category: str | None = None,
        priority: str | None = None,
        title: str | None = None,
        addressed_by: str | None = None,
        lesson_content_sha256: str | None = None,
    ) -> dict[str, Any]:
        if not course_id or not isinstance(course_id, str) or not course_id.strip():
            raise OperationsError("course_id is required")
        clean_course = course_id.strip()
        if scope not in ALLOWED_FEEDBACK_SCOPES:
            raise OperationsError(f"scope must be one of {sorted(ALLOWED_FEEDBACK_SCOPES)}")
        clean_lesson = str(lesson_id).strip() if lesson_id is not None else ""
        if scope == "lesson" and not clean_lesson:
            raise OperationsError("lesson_id is required when scope == 'lesson'")
        if status not in ALLOWED_FEEDBACK_STATUSES:
            raise OperationsError(f"status must be one of {sorted(ALLOWED_FEEDBACK_STATUSES)}")
        clean_category: str | None = None
        if category is not None and str(category).strip():
            clean_category = str(category).strip()
            if clean_category not in ALLOWED_FEEDBACK_CATEGORIES:
                raise OperationsError(f"category must be one of {sorted(ALLOWED_FEEDBACK_CATEGORIES)}")
        clean_priority: str | None = None
        if priority is not None and str(priority).strip():
            clean_priority = str(priority).strip()
            if clean_priority not in ALLOWED_FEEDBACK_PRIORITIES:
                raise OperationsError(f"priority must be one of {sorted(ALLOWED_FEEDBACK_PRIORITIES)}")
        clean_title: str | None = None
        if title is not None:
            if not isinstance(title, str):
                raise OperationsError("title must be a string")
            clean_title = title.strip()[:200]
        clean_addressed_by: str | None = None
        if addressed_by is not None:
            if not isinstance(addressed_by, str):
                raise OperationsError("addressed_by must be a string")
            clean_addressed_by = addressed_by.strip()[:1000]
        if lesson_content_sha256 is not None and (
            not isinstance(lesson_content_sha256, str)
            or not SHA256_HEX_RE.fullmatch(lesson_content_sha256)
        ):
            raise OperationsError("lesson_content_sha256 must be a 64-char lowercase hex string")
        if not any(str(v or "").strip() for v in (misconception, material_action, note, clean_title)) and not entry_id:
            raise OperationsError("at least one of misconception, material_action, title, or note is required")

        with workspace_file_lock(self.workspace_root, FEEDBACK_REL):
            now = _utc_now()
            data = self._load_feedback_ledger()
            entries = data["entries"]
            target_entry: dict[str, Any] | None = None
            if entry_id:
                for entry in entries:
                    if entry.get("id") == entry_id:
                        target_entry = entry
                        break
                if target_entry is None:
                    raise OperationsError(f"feedback entry not found: {entry_id}")
                if target_entry.get("course_id") != clean_course:
                    raise OperationsError("feedback entry course_id mismatch")
                if target_entry.get("scope") != scope:
                    raise OperationsError("feedback entry scope mismatch")
                if target_entry.get("scope") == "lesson" and clean_lesson and target_entry.get("lesson_id") != clean_lesson:
                    raise OperationsError("feedback entry lesson_id mismatch")
                if target_entry.get("scope") == "lesson":
                    if target_entry.get("lesson_content_sha256") != lesson_content_sha256:
                        raise OperationsConflictError(
                            "STALE_SLOT_CONTENT_DRIFT: feedback entry belongs to a prior slot version "
                            "and is read-only historical data."
                        )
                target_entry["status"] = status
                if misconception:
                    target_entry["misconception"] = misconception.strip()
                if material_action:
                    target_entry["material_action"] = material_action.strip()
                if note:
                    target_entry["note"] = note.strip()
                if clean_category is not None:
                    target_entry["category"] = clean_category
                if clean_priority is not None:
                    target_entry["priority"] = clean_priority
                if clean_title is not None and clean_title:
                    target_entry["title"] = clean_title
                if status == "open":
                    target_entry.pop("addressed_by", None)
                elif clean_addressed_by is not None:
                    if clean_addressed_by:
                        target_entry["addressed_by"] = clean_addressed_by
                    else:
                        target_entry.pop("addressed_by", None)
                target_entry["updated_at"] = now
                action = "feedback.update"
            else:
                target_entry = {
                    "id": f"fb-{uuid.uuid4().hex[:12]}",
                    "scope": scope,
                    "course_id": clean_course,
                    "lesson_id": clean_lesson if scope == "lesson" else None,
                    "status": status,
                    "misconception": str(misconception or "").strip(),
                    "material_action": str(material_action or "").strip(),
                    "note": str(note or "").strip(),
                    "created_at": now,
                    "updated_at": now,
                }
                if clean_category is not None:
                    target_entry["category"] = clean_category
                if clean_priority is not None:
                    target_entry["priority"] = clean_priority
                if clean_title:
                    target_entry["title"] = clean_title
                if clean_addressed_by and status != "open":
                    target_entry["addressed_by"] = clean_addressed_by
                if scope == "lesson" and lesson_content_sha256 is not None:
                    target_entry["lesson_content_sha256"] = lesson_content_sha256
                entries.append(target_entry)
                action = "feedback.create"

            with self.audit_transaction():
                write_target = resolve_safe_write_target(self.workspace_root, FEEDBACK_REL)
                atomic_write_json(write_target, data)
                audit_details: dict[str, Any] = {
                    "id": target_entry["id"],
                    "scope": target_entry["scope"],
                    "course_id": target_entry["course_id"],
                    "lesson_id": target_entry["lesson_id"],
                    "status": target_entry["status"],
                }
                if target_entry.get("addressed_by"):
                    audit_details["addressed_by"] = target_entry["addressed_by"]
                self.append_audit(action, audit_details)
            return dict(target_entry)

    def get_print_state(self) -> dict[str, Any]:
        with self._lock:
            return self._load_print_state_ledger()

    def set_print_state(
        self,
        *,
        item_key: str,
        printed: bool | None = None,
        ready: bool | None = None,
        copies: int | None = None,
        note: str | None = None,
        lesson_content_sha256: str | None = None,
    ) -> dict[str, Any]:
        if not item_key or not isinstance(item_key, str) or not item_key.strip() or len(item_key) > 256:
            raise OperationsError("item_key must be a non-empty string (<= 256 chars)")
        if copies is not None and (type(copies) is not int or copies < 0 or copies > 10000):
            raise OperationsError("copies must be an integer between 0 and 10000")
        if lesson_content_sha256 is not None and (
            not isinstance(lesson_content_sha256, str)
            or not SHA256_HEX_RE.fullmatch(lesson_content_sha256)
        ):
            raise OperationsError("lesson_content_sha256 must be a 64-char lowercase hex string")

        with workspace_file_lock(self.workspace_root, PRINT_STATE_REL):
            now = _utc_now()
            data = self._load_print_state_ledger()
            items = data["items"]
            current = dict(items.get(item_key) or {})
            if lesson_content_sha256 is not None:
                existing_sha = current.get("lesson_content_sha256")
                if existing_sha is not None and existing_sha != lesson_content_sha256:
                    raise OperationsError("lesson_content_sha256 mismatch for existing print_state entry")
                current["lesson_content_sha256"] = lesson_content_sha256
            if printed is not None:
                if type(printed) is not bool:
                    raise OperationsError("printed must be a boolean")
                current["printed"] = printed
            if ready is not None:
                if type(ready) is not bool:
                    raise OperationsError("ready must be a boolean")
                current["ready"] = ready
            if copies is not None:
                current["copies"] = copies
            if note is not None:
                if not isinstance(note, str):
                    raise OperationsError("note must be a string")
                current["note"] = note.strip()
            current["updated_at"] = now
            items[item_key] = current
            with self.audit_transaction():
                write_target = resolve_safe_write_target(self.workspace_root, PRINT_STATE_REL)
                atomic_write_json(write_target, data)
                self.append_audit(
                    "print_state.update",
                    {"item_key": item_key, "printed": current.get("printed"), "ready": current.get("ready")},
                )
            return dict(current)

    def summary(self) -> dict[str, Any]:
        entries = self.list_feedback()
        print_state = self.get_print_state()
        open_feedback = [e for e in entries if e.get("status") == "open"]
        items = print_state["items"]
        printed_count = sum(1 for v in items.values() if isinstance(v, dict) and v.get("printed") is True)
        ready_count = sum(1 for v in items.values() if isinstance(v, dict) and v.get("ready") is True)
        return {
            "feedback_total": len(entries),
            "feedback_open": len(open_feedback),
            "feedback": entries,
            "print_state": items,
            "printed_count": printed_count,
            "ready_count": ready_count,
        }
