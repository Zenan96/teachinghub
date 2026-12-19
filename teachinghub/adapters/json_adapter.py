"""JSON schedule adapter (pure Python stdlib)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from teachinghub.adapters.base import ScheduleAdapterError, normalize_schedule_rows


def load_json_schedule(course_id: str, path: Path) -> list[dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ScheduleAdapterError(f"failed parsing JSON schedule {path.name}: {exc}") from exc

    if isinstance(raw, list):
        rows = raw
    elif isinstance(raw, dict):
        rows = raw.get("lessons") if isinstance(raw.get("lessons"), list) else raw.get("slots")
        if not isinstance(rows, list):
            raise ScheduleAdapterError(
                f"JSON schedule {path.name} must be a list or object with 'lessons'/'slots' list"
            )
    else:
        raise ScheduleAdapterError(f"JSON schedule {path.name} has unsupported top-level type")
    return normalize_schedule_rows(course_id, rows)
