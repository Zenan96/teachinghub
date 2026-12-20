"""Standard schedule slot normalization, ID derivation, and content fingerprinting."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from typing import Any

ALLOWED_LESSON_KINDS = frozenset({"lesson", "quiz", "exam", "review", "holiday"})
EXPLICIT_LESSON_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
TIME_RE = re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?$")
_PERIOD_TOKEN_RE = re.compile(r"(\d+|\D+)")


def parse_hhmm_minutes(value: Any) -> int | None:
    """Parse HH:MM[:SS] into minutes since midnight, or return None if empty/invalid."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or not TIME_RE.fullmatch(text):
        return None
    parts = text.split(":")
    hh, mm = int(parts[0]), int(parts[1])
    if hh < 0 or hh > 23 or mm < 0 or mm > 59:
        return None
    return hh * 60 + mm


def natural_period_key(period: Any) -> tuple[int, tuple[tuple[int, int | str], ...]]:
    """Natural-order sort key for period labels so P2 sorts before P10; empty sorts last."""
    text = str(period or "").strip().lower()
    if not text:
        return (1, ())
    tokens: list[tuple[int, int | str]] = []
    for tok in _PERIOD_TOKEN_RE.findall(text):
        if tok.isdigit():
            tokens.append((0, int(tok)))
        else:
            tokens.append((1, tok))
    return (0, tuple(tokens))


def schedule_slot_sort_key(slot: dict[str, Any]) -> tuple[Any, ...]:
    """Canonical schedule ordering: date -> valid start_time -> end_time -> natural period -> course -> lesson."""
    start_min = parse_hhmm_minutes(slot.get("start_time"))
    end_min = parse_hhmm_minutes(slot.get("end_time"))
    has_start = 0 if start_min is not None else 1
    return (
        str(slot.get("date") or ""),
        has_start,
        start_min if start_min is not None else 10**6,
        end_min if end_min is not None else 10**6,
        natural_period_key(slot.get("period")),
        str(slot.get("course_id") or ""),
        str(slot.get("lesson_id") or ""),
    )


class ScheduleAdapterError(ValueError):
    """Raised when a schedule file fails parsing or violates slot invariants."""


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def _normalize_date(value: Any) -> str:
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = _clean_text(value)
    if not text:
        raise ScheduleAdapterError("schedule row missing required 'date'")
    # Accept YYYY-MM-DD or YYYY/MM/DD or ISO datetime prefix.
    candidate = text[:10].replace("/", "-")
    try:
        return date.fromisoformat(candidate).isoformat()
    except ValueError as exc:
        raise ScheduleAdapterError(f"invalid ISO date in schedule row: {value!r}") from exc


def _normalize_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime("%H:%M")
    text = _clean_text(value)
    if not text:
        return ""
    if not TIME_RE.fullmatch(text):
        raise ScheduleAdapterError(f"invalid time value in schedule row: {value!r}")
    parts = text.split(":")
    hh, mm = int(parts[0]), int(parts[1])
    if hh < 0 or hh > 23 or mm < 0 or mm > 59:
        raise ScheduleAdapterError(f"out-of-range time value in schedule row: {value!r}")
    return f"{hh:02d}:{mm:02d}"


def _normalize_topics(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = [_clean_text(v) for v in value]
    else:
        raw = _clean_text(value)
        if not raw:
            return []
        items = [_clean_text(part) for part in re.split(r"[,;|、]", raw)]
    return list(dict.fromkeys(item for item in items if item))


def compute_lesson_content_sha256(
    *,
    course_id: str,
    title: str,
    kind: str,
    topics: list[str],
) -> str:
    """Compute canonical content fingerprint so slot swaps cannot silently inherit grants."""
    canonical = {
        "course_id": course_id.strip(),
        "title": _clean_text(title).lower(),
        "kind": kind.strip().lower(),
        "topics": sorted(t.lower() for t in topics),
    }
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


def normalize_schedule_rows(course_id: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert raw adapter rows into canonical schedule slots with conflict checks."""
    slots: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_derived_slots: set[tuple[str, str, str]] = set()

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ScheduleAdapterError(f"schedule row {idx} must be a mapping")
        # Normalize keys to lowercase/underscored aliases for forgiving headers.
        norm_row = {
            re.sub(r"[\s-]+", "_", str(k).strip().lower()): v
            for k, v in row.items()
            if k is not None and str(k).strip()
        }
        # Skip completely empty spreadsheet/CSV lines.
        if not any(_clean_text(v) for v in norm_row.values()):
            continue

        iso_date = _normalize_date(norm_row.get("date"))
        period = _clean_text(norm_row.get("period") or norm_row.get("slot") or "")
        start_time = _normalize_time(norm_row.get("start_time") or norm_row.get("start") or "")
        end_time = _normalize_time(norm_row.get("end_time") or norm_row.get("end") or "")
        title = _clean_text(norm_row.get("title") or norm_row.get("lesson") or "")
        if not title:
            raise ScheduleAdapterError(f"schedule row {idx} ({iso_date}) missing required 'title'")

        kind = _clean_text(norm_row.get("kind") or "lesson").lower()
        if kind not in ALLOWED_LESSON_KINDS:
            raise ScheduleAdapterError(
                f"schedule row {idx} has unsupported kind {kind!r}; expected one of {sorted(ALLOWED_LESSON_KINDS)}"
            )

        topics = _normalize_topics(norm_row.get("topics") if "topics" in norm_row else norm_row.get("topic"))
        notes = _clean_text(norm_row.get("notes") or norm_row.get("note") or "")

        explicit_id = _clean_text(norm_row.get("lesson_id") or "")
        if explicit_id:
            if not EXPLICIT_LESSON_ID_RE.fullmatch(explicit_id):
                raise ScheduleAdapterError(
                    f"invalid explicit lesson_id {explicit_id!r} in row {idx}"
                )
            lesson_id = explicit_id
            lesson_id_source = "explicit"
        else:
            slot_key = (course_id, iso_date, period or "0")
            if slot_key in seen_derived_slots:
                raise ScheduleAdapterError(
                    f"conflicting slot_derived schedule entries for {course_id} on {iso_date} period {period or '0'!r}"
                )
            seen_derived_slots.add(slot_key)
            lesson_id = f"{course_id}@{iso_date}@{period or '0'}"
            lesson_id_source = "slot_derived"

        if lesson_id in seen_ids:
            raise ScheduleAdapterError(f"duplicate lesson_id {lesson_id!r} in course {course_id}")
        seen_ids.add(lesson_id)

        content_sha = compute_lesson_content_sha256(
            course_id=course_id,
            title=title,
            kind=kind,
            topics=topics,
        )
        slots.append(
            {
                "lesson_id": lesson_id,
                "lesson_id_source": lesson_id_source,
                "lesson_content_sha256": content_sha,
                "course_id": course_id,
                "date": iso_date,
                "period": period,
                "start_time": start_time,
                "end_time": end_time,
                "title": title,
                "kind": kind,
                "topics": topics,
                "notes": notes,
            }
        )

    slots.sort(key=schedule_slot_sort_key)
    return slots
