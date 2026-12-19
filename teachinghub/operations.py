"""Local JSON operations store: feedback ledger, print/prep state, and audit log."""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.paths import atomic_write_json

ALLOWED_FEEDBACK_STATUSES = frozenset({"open", "addressed", "declined"})
ALLOWED_FEEDBACK_SCOPES = frozenset({"lesson", "course"})
OPERATIONS_DIRNAME = ".teachinghub"
FEEDBACK_FILENAME = "feedback.json"
PRINT_STATE_FILENAME = "print_state.json"
AUDIT_LOG_FILENAME = "audit_log.jsonl"


class OperationsError(ValueError):
    """Raised when an invalid operations update is requested."""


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

    def _read_json(self, path: Path, default: dict[str, Any]) -> dict[str, Any]:
        if not path.is_file():
            return dict(default)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return dict(default)
        return data if isinstance(data, dict) else dict(default)

    def append_audit(self, action: str, details: dict[str, Any]) -> None:
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            record = {
                "timestamp_utc": _utc_now(),
                "action": action,
                "details": details,
            }
            line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def list_feedback(
        self,
        *,
        course_id: str | None = None,
        lesson_id: str | None = None,
        scope: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            data = self._read_json(
                self.feedback_path,
                {"schema_version": "teachinghub-feedback-1", "entries": []},
            )
            entries = [e for e in data.get("entries", []) if isinstance(e, dict)]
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
    ) -> dict[str, Any]:
        if not course_id or not isinstance(course_id, str):
            raise OperationsError("course_id is required")
        if scope not in ALLOWED_FEEDBACK_SCOPES:
            raise OperationsError(f"scope must be one of {sorted(ALLOWED_FEEDBACK_SCOPES)}")
        if scope == "lesson" and not (lesson_id and str(lesson_id).strip()):
            raise OperationsError("lesson_id is required when scope == 'lesson'")
        if status not in ALLOWED_FEEDBACK_STATUSES:
            raise OperationsError(f"status must be one of {sorted(ALLOWED_FEEDBACK_STATUSES)}")
        if not any(str(v or "").strip() for v in (misconception, material_action, note)) and not entry_id:
            raise OperationsError("at least one of misconception, material_action, or note is required")

        now = _utc_now()
        with self._lock:
            data = self._read_json(
                self.feedback_path,
                {"schema_version": "teachinghub-feedback-1", "entries": []},
            )
            entries = [e for e in data.get("entries", []) if isinstance(e, dict)]
            target: dict[str, Any] | None = None
            if entry_id:
                for entry in entries:
                    if entry.get("id") == entry_id:
                        target = entry
                        break
                if target is None:
                    raise OperationsError(f"feedback entry not found: {entry_id}")
                target["status"] = status
                if misconception:
                    target["misconception"] = misconception.strip()
                if material_action:
                    target["material_action"] = material_action.strip()
                if note:
                    target["note"] = note.strip()
                target["updated_at"] = now
                action = "feedback.update"
            else:
                target = {
                    "id": f"fb-{uuid.uuid4().hex[:12]}",
                    "scope": scope,
                    "course_id": course_id.strip(),
                    "lesson_id": str(lesson_id).strip() if scope == "lesson" else None,
                    "status": status,
                    "misconception": str(misconception or "").strip(),
                    "material_action": str(material_action or "").strip(),
                    "note": str(note or "").strip(),
                    "created_at": now,
                    "updated_at": now,
                }
                entries.append(target)
                action = "feedback.create"

            data["schema_version"] = "teachinghub-feedback-1"
            data["entries"] = entries
            atomic_write_json(self.feedback_path, data)
            self.append_audit(
                action,
                {
                    "id": target["id"],
                    "scope": target["scope"],
                    "course_id": target["course_id"],
                    "lesson_id": target["lesson_id"],
                    "status": target["status"],
                },
            )
            return dict(target)

    def get_print_state(self) -> dict[str, Any]:
        with self._lock:
            data = self._read_json(
                self.print_state_path,
                {"schema_version": "teachinghub-print-state-1", "items": {}},
            )
            items = data.get("items") if isinstance(data.get("items"), dict) else {}
            return {"schema_version": "teachinghub-print-state-1", "items": dict(items)}

    def set_print_state(
        self,
        *,
        item_key: str,
        printed: bool | None = None,
        ready: bool | None = None,
        copies: int | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        if not item_key or not isinstance(item_key, str) or len(item_key) > 256:
            raise OperationsError("item_key must be a non-empty string (<= 256 chars)")
        if copies is not None and (type(copies) is not int or copies < 0 or copies > 10000):
            raise OperationsError("copies must be an integer between 0 and 10000")

        now = _utc_now()
        with self._lock:
            data = self.get_print_state()
            items = data["items"]
            current = dict(items.get(item_key) or {})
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
                current["note"] = str(note).strip()
            current["updated_at"] = now
            items[item_key] = current
            atomic_write_json(self.print_state_path, data)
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
        printed_count = sum(1 for v in items.values() if isinstance(v, dict) and v.get("printed"))
        ready_count = sum(1 for v in items.values() if isinstance(v, dict) and v.get("ready"))
        return {
            "feedback_total": len(entries),
            "feedback_open": len(open_feedback),
            "feedback": entries,
            "print_state": items,
            "printed_count": printed_count,
            "ready_count": ready_count,
        }
