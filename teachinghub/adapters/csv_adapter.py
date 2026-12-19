"""CSV schedule adapter (pure Python stdlib)."""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from teachinghub.adapters.base import ScheduleAdapterError, normalize_schedule_rows


def load_csv_schedule(course_id: str, path: Path) -> list[dict[str, Any]]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                raise ScheduleAdapterError(f"CSV schedule has no header row: {path.name}")
            rows = list(reader)
    except ScheduleAdapterError:
        raise
    except Exception as exc:
        raise ScheduleAdapterError(f"failed reading CSV schedule {path.name}: {exc}") from exc
    return normalize_schedule_rows(course_id, rows)
