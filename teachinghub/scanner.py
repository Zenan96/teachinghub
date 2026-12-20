"""Generic workspace material scanner with conservative audience classification."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.adapters import load_all_schedules, load_holidays
from teachinghub.config import CourseConfig, WorkspaceConfig
from teachinghub.paths import PathSecurityError, resolve_workspace_path, sha256_file

INDEX_SCHEMA_VERSION = "teachinghub-index-1"

TEACHER_SIGNAL_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:teacher|teachers|answer[_\s-]?key|solutions?|key|rubric|scoring|instructor)(?=$|[^a-z0-9])"
    r"|(?:教师版|教师|答案|详解|评分标准|评分|参考答案)",
    re.IGNORECASE,
)
STUDENT_SIGNAL_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:student|students|handout|blank)(?=$|[^a-z0-9])"
    r"|(?:学生版|学生|空白版)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"(?:^|[_\s./-])v(\d+(?:[.-]\d{1,3}){0,3})(?=[_\s./-]|$)", re.IGNORECASE)
UNIT_RANGE_RE = re.compile(r"\b(?:units?\s*|u)(\d{1,2})\s*[-–—~]\s*(?:u\s*)?(\d{1,2})\b", re.IGNORECASE)
UNIT_SINGLE_RE = re.compile(r"\b(?:unit\s*|u)(\d{1,2})(?![\da-z.])", re.IGNORECASE)
UNIT_CN_RE = re.compile(r"第\s*(\d{1,2})\s*单元")
TOPIC_CODE_RE = re.compile(r"\b(\d{1,2}\.\d{1,2}[a-d]?)\b", re.IGNORECASE)
ISO_DATE_TOKEN_RE = re.compile(r"(?<!\d)(\d{4}-\d{2}-\d{2})(?!\d)")
BOOKLET_RE = re.compile(r"(?:^|[^a-z0-9])(?:booklet|packet|bundle|pack|compilation)(?=$|[^a-z0-9])|合册|合集", re.IGNORECASE)
ARCHIVE_SEGMENTS = frozenset({"archive", "_archive", "old", "legacy", "deprecated", "history"})

KIND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("exam", re.compile(r"(?:^|[^a-z0-9])(?:exam|exams|midterm|final)(?=$|[^a-z0-9])|考试|期中|期末", re.I)),
    ("quiz", re.compile(r"(?:^|[^a-z0-9])(?:quiz|quizzes|q\d+)(?=$|[^a-z0-9])|小测|测验", re.I)),
    ("slides", re.compile(r"(?:^|[^a-z0-9])(?:slides?|deck|pptx?|presentation|projection)(?=$|[^a-z0-9])|课件|幻灯片|投屏", re.I)),
    ("ws", re.compile(r"(?:^|[^a-z0-9])(?:ws|worksheets?|classwork|activity|handout)(?=$|[^a-z0-9])|学案|练习单|课堂练习", re.I)),
    ("hw", re.compile(r"(?:^|[^a-z0-9])(?:hw|homework|assignment|problem[_\s-]?set)(?=$|[^a-z0-9])|作业", re.I)),
    ("notes", re.compile(r"(?:^|[^a-z0-9])(?:notes?|reading|summary|guide|review|syllabus)(?=$|[^a-z0-9])|讲义|笔记|复习", re.I)),
)


def classify_audience(rel_path: str, name: str) -> str:
    """Conservative 3-state audience classifier: teacher > student > unknown."""
    haystack = f"{rel_path} {name}"
    if TEACHER_SIGNAL_RE.search(haystack):
        return "teacher"
    if STUDENT_SIGNAL_RE.search(haystack):
        return "student"
    return "unknown"


def classify_kind(rel_path: str, name: str, allowed_kinds: tuple[str, ...]) -> str:
    haystack = f"{rel_path} {name}"
    for kind, pattern in KIND_PATTERNS:
        if kind in allowed_kinds and pattern.search(haystack):
            return kind
    return "other" if "other" in allowed_kinds else allowed_kinds[-1]


def extract_version(name: str) -> str:
    match = VERSION_RE.search(name)
    return match.group(1).replace("-", ".") if match else ""


def extract_units_and_topics(rel_path: str, name: str) -> tuple[list[int], list[str]]:
    text = f"{rel_path} {name}".replace("_", " ")
    units: set[int] = set()
    for m in UNIT_RANGE_RE.finditer(text):
        lo, hi = int(m.group(1)), int(m.group(2))
        if 1 <= lo < hi <= 20:
            units.update(range(lo, hi + 1))
    for m in UNIT_SINGLE_RE.finditer(text):
        u = int(m.group(1))
        if 1 <= u <= 20:
            units.add(u)
    for m in UNIT_CN_RE.finditer(text):
        u = int(m.group(1))
        if 1 <= u <= 20:
            units.add(u)
    topics = list(dict.fromkeys(m.group(1) for m in TOPIC_CODE_RE.finditer(text)))
    for t in topics:
        try:
            u = int(t.split(".")[0])
            if 1 <= u <= 20:
                units.add(u)
        except ValueError:
            pass
    return sorted(units), topics


def detect_booklet(course_id: str, rel_path: str, name: str, kind: str) -> dict[str, str] | None:
    if not BOOKLET_RE.search(f"{rel_path} {name}"):
        return None
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", name)
    base_label = re.sub(r"[_\s-]*v\d+(?:[.-]\d+)*", "", stem, flags=re.I)
    base_label = re.sub(r"[_\s-]*(?:student|teacher|key|draft|final|学生版?|教师版?)", "", base_label, flags=re.I)
    base_label = re.sub(r"[_\s-]+", " ", base_label).strip() or stem
    group_key = f"{course_id}:booklet:{kind}:{base_label.lower()}"
    return {"label": base_label, "group_key": group_key}


def _file_status(rel_parts: tuple[str, ...], ext: str) -> str:
    lowered = {p.lower() for p in rel_parts[:-1]}
    if lowered & ARCHIVE_SEGMENTS:
        return "archive"
    if ext == "tex" or "src" in lowered or "source" in lowered:
        return "source"
    return "current"


def _match_lesson_id(
    rel_path: str,
    name: str,
    topics: list[str],
    course_slots: list[dict[str, Any]],
) -> str | None:
    hay = f"{rel_path} {name}".lower()
    # 1. Explicit lesson_id match (boundary-aware, longest-first; ambiguous multi-ID stays course-level).
    explicit_slots = sorted(
        (s for s in course_slots if s.get("lesson_id_source") == "explicit"),
        key=lambda s: len(str(s["lesson_id"])),
        reverse=True,
    )
    matched_explicit: list[str] = []
    matched_spans: list[tuple[int, int]] = []
    for slot in explicit_slots:
        lid = str(slot["lesson_id"])
        pattern = r"(?<![a-z0-9])" + re.escape(lid.lower()) + r"(?![a-z0-9])"
        spans = [m.span() for m in re.finditer(pattern, hay)]
        fresh_spans = [
            sp for sp in spans if not any(prev[0] <= sp[0] and sp[1] <= prev[1] for prev in matched_spans)
        ]
        if fresh_spans:
            matched_explicit.append(lid)
            matched_spans.extend(fresh_spans)
    if matched_explicit:
        return matched_explicit[0] if len(matched_explicit) == 1 else None

    # 2. Explicit single date (filename preferred, then relative path); same-day slots disambiguate via period.
    name_dates = list(dict.fromkeys(ISO_DATE_TOKEN_RE.findall((name or "").lower())))
    explicit_dates = (
        name_dates
        if name_dates
        else list(dict.fromkeys(ISO_DATE_TOKEN_RE.findall((rel_path or "").lower())))
    )
    if explicit_dates:
        if len(explicit_dates) != 1:
            return None
        target_date = explicit_dates[0]
        date_slots = [s for s in course_slots if s.get("date") == target_date]
        if len(date_slots) == 1:
            return str(date_slots[0]["lesson_id"])
        if len(date_slots) > 1:
            period_matches = [
                s
                for s in date_slots
                if s.get("period")
                and re.search(
                    r"(?<![a-z0-9])" + re.escape(str(s["period"]).lower()) + r"(?![a-z0-9])",
                    hay,
                )
            ]
            if len(period_matches) == 1:
                return str(period_matches[0]["lesson_id"])
        return None

    # 3. Unique topic match only; multi-slot topic overlap stays course-level instead of guessing.
    if topics:
        topic_set = {t.lower() for t in topics}
        topic_slots = [
            s
            for s in course_slots
            if ({t.lower() for t in s.get("topics", [])} & topic_set)
        ]
        if len(topic_slots) == 1:
            return str(topic_slots[0]["lesson_id"])
    return None


def _safe_walk_course(
    config: WorkspaceConfig,
    course: CourseConfig,
    course_slots: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    materials: list[dict[str, Any]] = []
    projection_candidates: list[dict[str, Any]] = []
    ignore_dirs = set(config.taxonomy.ignore_dirs)

    try:
        course_root = resolve_workspace_path(config.workspace_root, course.root, allow_missing=True)
    except PathSecurityError as exc:
        warnings.append({"code": "COURSE_ROOT_UNSAFE", "course_id": course.id, "message": str(exc)})
        return materials, projection_candidates

    if not course_root.is_dir():
        warnings.append(
            {"code": "COURSE_ROOT_MISSING", "course_id": course.id, "message": f"missing directory: {course.root}"}
        )
        return materials, projection_candidates

    root_real = config.workspace_root.resolve()
    for dirpath, dirnames, filenames in os.walk(course_root, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in ignore_dirs or dname.startswith("."):
                continue
            child_dir = current_dir / dname
            try:
                st = os.lstat(child_dir)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                rel_sym = child_dir.relative_to(root_real).as_posix()
                warnings.append(
                    {
                        "code": "SYMLINK_SKIPPED",
                        "course_id": course.id,
                        "rel": rel_sym,
                        "message": "symlinked directory skipped for workspace containment",
                    }
                )
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            fpath = current_dir / fname
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            rel = fpath.relative_to(root_real).as_posix()
            if stat.S_ISLNK(st.st_mode):
                warnings.append(
                    {
                        "code": "SYMLINK_SKIPPED",
                        "course_id": course.id,
                        "rel": rel,
                        "message": "symlinked file skipped for workspace containment",
                    }
                )
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            ext = fpath.suffix.lower().lstrip(".")
            content_sha = sha256_file(fpath)

            # Record projection BUILD.json ONLY as unverified candidate (never student-granted).
            if fname == "BUILD.json" and fnmatch.fnmatch(rel, config.projection.decks_glob):
                try:
                    build_meta = json.loads(fpath.read_text(encoding="utf-8"))
                except Exception:
                    build_meta = {}
                projection_candidates.append(
                    {
                        "course_id": course.id,
                        "build_rel": rel,
                        "build_sha256": content_sha,
                        "title": str(build_meta.get("title") or fpath.parent.name),
                        "entry_html": build_meta.get("entry_html"),
                        "ws_pdf": build_meta.get("ws_pdf"),
                        "verified": False,
                        "grant_required": True,
                        "status": "unverified_candidate",
                    }
                )
                continue

            kind = classify_kind(rel, fname, config.taxonomy.kinds)
            audience = classify_audience(rel, fname)
            units, topics = extract_units_and_topics(rel, fname)
            version = extract_version(fname)
            status = _file_status(Path(rel).parts, ext)
            booklet = detect_booklet(course.id, rel, fname, kind)
            lesson_id = _match_lesson_id(rel, fname, topics, course_slots)
            mtime = float(st.st_mtime)
            mtime_iso = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            doc_id = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:16]

            materials.append(
                {
                    "id": doc_id,
                    "course": course.id,
                    "rel": rel,
                    "name": fname,
                    "title": re.sub(r"\.[A-Za-z0-9]+$", "", fname).replace("_", " ").strip(),
                    "ext": ext,
                    "size": int(st.st_size),
                    "mtime": mtime,
                    "mtime_iso": mtime_iso,
                    "content_sha256": content_sha,
                    "kind": kind,
                    "audience": audience,
                    "version": version,
                    "status": status,
                    "units": units,
                    "topics": topics,
                    "booklet": booklet,
                    "lesson_id": lesson_id,
                }
            )
    return materials, projection_candidates


def compute_workspace_fingerprint(config: WorkspaceConfig) -> dict[str, Any]:
    """Compute deterministic fingerprint over config, schedules, holidays, and course files."""
    h = hashlib.sha256()
    files_h = hashlib.sha256()
    h.update(f"config:{config.config_sha256}\n".encode("utf-8"))
    file_count = 0
    ignore_dirs = set(config.taxonomy.ignore_dirs)
    root_real = config.workspace_root.resolve()

    extra_rels: list[str] = []
    for course in config.courses:
        if course.schedule is not None:
            extra_rels.append(course.schedule.path)
    if config.calendar.holidays_file:
        extra_rels.append(config.calendar.holidays_file)

    for rel in sorted(set(extra_rels)):
        try:
            p = resolve_workspace_path(config.workspace_root, rel, allow_missing=True)
        except PathSecurityError:
            continue
        if p.is_file():
            st = os.lstat(p)
            meta_row = f"meta:{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8")
            h.update(meta_row)
            files_h.update(meta_row)

    def _is_safe_dir(path: Path) -> bool:
        try:
            st = os.lstat(path)
            return not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode)
        except OSError:
            return False

    rows: list[str] = []
    for course in config.courses:
        try:
            croot = resolve_workspace_path(config.workspace_root, course.root, allow_missing=True)
        except PathSecurityError:
            continue
        if not croot.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(croot, followlinks=False):
            current_dir = Path(dirpath)
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in ignore_dirs
                and not d.startswith(".")
                and _is_safe_dir(current_dir / d)
            ]
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                fpath = current_dir / fname
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                rel = fpath.relative_to(root_real).as_posix()
                rows.append(f"file:{rel}:{st.st_size}:{st.st_mtime_ns}\n")
                file_count += 1

    for row in sorted(rows):
        encoded = row.encode("utf-8")
        h.update(encoded)
        files_h.update(encoded)

    return {
        "hash": h.hexdigest(),
        "file_count": file_count,
        "config_sha256": config.config_sha256,
        "files_hash": files_h.hexdigest(),
    }


def build_index_payload(config: WorkspaceConfig) -> dict[str, Any]:
    """Scan workspace and build the canonical `index.json` payload."""
    schedules = load_all_schedules(config)
    holidays = load_holidays(config)
    warnings: list[dict[str, Any]] = []
    materials: list[dict[str, Any]] = []
    projection_candidates: list[dict[str, Any]] = []

    slots_by_course: dict[str, list[dict[str, Any]]] = {}
    for slot in schedules:
        slots_by_course.setdefault(slot["course_id"], []).append(slot)

    for course in config.courses:
        c_mats, c_cands = _safe_walk_course(
            config,
            course,
            slots_by_course.get(course.id, []),
            warnings,
        )
        materials.extend(c_mats)
        projection_candidates.extend(c_cands)

    materials.sort(key=lambda m: (m["course"], m["rel"]))
    fingerprint = compute_workspace_fingerprint(config)

    return {
        "schema_version": INDEX_SCHEMA_VERSION,
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_name": config.workspace_name,
        "locale": config.locale,
        "courses": [
            {
                "id": c.id,
                "name": c.name,
                "short": c.short,
                "color": c.color,
                "root": c.root,
                "topics": c.topics,
            }
            for c in config.courses
        ],
        "topic_names": {c.id: c.topics for c in config.courses},
        "taxonomy": {
            "kinds": list(config.taxonomy.kinds),
            "audiences": list(config.taxonomy.audiences),
            "unknown_audience_policy": config.taxonomy.unknown_audience_policy,
        },
        "calendar": {
            "hide_ordinary_weekends": config.calendar.hide_ordinary_weekends,
        },
        "projection": {
            "enabled": config.projection.enabled,
            "static_only": config.projection.static_only,
            "allow_sandboxed_active_decks": config.projection.allow_sandboxed_active_decks,
            "require_explicit_lesson_id_for_grants": config.projection.require_explicit_lesson_id_for_grants,
        },
        "schedules": schedules,
        "holidays": holidays,
        "materials": materials,
        "projection_candidates": projection_candidates,
        "warnings": warnings,
        "fingerprint": fingerprint,
    }
