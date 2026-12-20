"""Schedule & holiday loaders for CSV, JSON, and XLSX formats."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from teachinghub.adapters.base import (
    ScheduleAdapterError,
    compute_lesson_content_sha256,
    natural_period_key,
    parse_hhmm_minutes,
    schedule_slot_sort_key,
)
from teachinghub.adapters.csv_adapter import load_csv_schedule
from teachinghub.adapters.json_adapter import load_json_schedule
from teachinghub.adapters.xlsx_adapter import load_xlsx_schedule
from teachinghub.config import CourseConfig, WorkspaceConfig
from teachinghub.paths import PathSecurityError, resolve_workspace_path

__all__ = [
    "ScheduleAdapterError",
    "compute_lesson_content_sha256",
    "natural_period_key",
    "parse_hhmm_minutes",
    "schedule_slot_sort_key",
    "load_course_schedule",
    "load_all_schedules",
    "load_holidays",
]


def load_course_schedule(config: WorkspaceConfig, course: CourseConfig) -> list[dict[str, Any]]:
    if course.schedule is None:
        return []
    try:
        path = resolve_workspace_path(
            config.workspace_root, course.schedule.path, allow_missing=False
        )
    except PathSecurityError as exc:
        raise ScheduleAdapterError(
            f"course {course.id} schedule file invalid or missing: {exc}"
        ) from exc

    fmt = course.schedule.format
    if fmt == "csv":
        return load_csv_schedule(course.id, path)
    if fmt == "json":
        return load_json_schedule(course.id, path)
    if fmt == "xlsx":
        return load_xlsx_schedule(course.id, path, sheet_name=course.schedule.sheet)
    raise ScheduleAdapterError(f"unsupported schedule format: {fmt!r}")


def load_all_schedules(config: WorkspaceConfig) -> list[dict[str, Any]]:
    all_slots: list[dict[str, Any]] = []
    for course in config.courses:
        all_slots.extend(load_course_schedule(config, course))
    all_slots.sort(key=schedule_slot_sort_key)
    return all_slots


def load_holidays(config: WorkspaceConfig) -> list[dict[str, Any]]:
    rel = config.calendar.holidays_file
    if not rel:
        return []
    try:
        path = resolve_workspace_path(config.workspace_root, rel, allow_missing=True)
    except PathSecurityError as exc:
        raise ScheduleAdapterError(f"invalid holidays_file: {exc}") from exc
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ScheduleAdapterError(f"invalid JSON in holidays_file {rel}: {exc}") from exc
    items = raw if isinstance(raw, list) else raw.get("holidays") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        raise ScheduleAdapterError(f"holidays_file {rel} must contain a JSON list")
    holidays: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ScheduleAdapterError(f"holiday entry {idx} must be an object")
        raw_date = str(item.get("date") or "").strip()
        try:
            iso_date = date.fromisoformat(raw_date).isoformat()
        except ValueError as exc:
            raise ScheduleAdapterError(f"invalid holiday date {raw_date!r} at index {idx}") from exc
        name = str(item.get("name") or item.get("title") or "").strip()
        if not name:
            raise ScheduleAdapterError(f"holiday entry {idx} missing 'name'")
        holidays.append(
            {
                "date": iso_date,
                "name": name,
                "kind": str(item.get("kind") or "holiday").strip().lower(),
            }
        )
    holidays.sort(key=lambda h: (h["date"], h["name"]))
    return holidays
