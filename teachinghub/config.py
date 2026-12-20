"""Declarative workspace configuration (`teachinghub.json`) loader & fail-closed validator."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from teachinghub.paths import PathSecurityError, resolve_workspace_path, sha256_bytes

CONFIG_FILENAME = "teachinghub.json"
SUPPORTED_SCHEMA_VERSION = "teachinghub-config-1"
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
ALLOWED_LOCALES = frozenset({"zh-CN", "en"})
ALLOWED_SCHEDULE_FORMATS = frozenset({"csv", "json", "xlsx"})
REQUIRED_AUDIENCES = frozenset({"student", "teacher", "unknown"})
REQUIRED_UNKNOWN_POLICY = "teacher_only_never_project"
COURSE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
SCHEMA_VERSION_RE = re.compile(r"^teachinghub-config-(\d+)(?:\.(\d+))?$")

DEFAULT_KINDS: tuple[str, ...] = ("slides", "ws", "hw", "quiz", "exam", "notes", "other")
DEFAULT_IGNORE_DIRS: tuple[str, ...] = (
    ".git",
    "__pycache__",
    "node_modules",
    "_archive",
    "tmp",
    ".teachinghub",
)
DEFAULT_PALETTE: tuple[str, ...] = (
    "#2C5D82",
    "#2E6F56",
    "#6B4C87",
    "#A65D2E",
    "#3B6E8C",
    "#7A4B63",
)


class ConfigError(ValueError):
    """Raised when `teachinghub.json` fails schema, security, or version checks."""


@dataclass(frozen=True)
class ScheduleConfig:
    format: str
    path: str
    sheet: str | None = None


@dataclass(frozen=True)
class CourseConfig:
    id: str
    name: str
    short: str
    color: str
    root: str
    schedule: ScheduleConfig | None = None
    topics: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    allow_local_file_actions: bool = False


@dataclass(frozen=True)
class TaxonomyConfig:
    kinds: tuple[str, ...] = DEFAULT_KINDS
    audiences: tuple[str, ...] = ("student", "teacher", "unknown")
    unknown_audience_policy: str = REQUIRED_UNKNOWN_POLICY
    ignore_dirs: tuple[str, ...] = DEFAULT_IGNORE_DIRS


@dataclass(frozen=True)
class CalendarConfig:
    holidays_file: str | None = None
    hide_ordinary_weekends: bool = True


@dataclass(frozen=True)
class ProjectionConfig:
    enabled: bool = True
    static_only: bool = True
    allow_sandboxed_active_decks: bool = False
    require_explicit_lesson_id_for_grants: bool = False
    decks_glob: str = "courses/**/projection/**/BUILD.json"
    student_grants_file: str = ".teachinghub/student_projection_grants.json"


@dataclass(frozen=True)
class WorkspaceConfig:
    workspace_root: Path
    config_path: Path
    config_sha256: str
    schema_version: str
    workspace_name: str
    locale: str
    server: ServerConfig
    courses: tuple[CourseConfig, ...]
    taxonomy: TaxonomyConfig
    calendar: CalendarConfig
    projection: ProjectionConfig
    declared_untrusted_qa_hooks: tuple[str, ...] = ()

    def course_by_id(self, course_id: str) -> CourseConfig | None:
        for course in self.courses:
            if course.id == course_id:
                return course
        return None


def validate_loopback_host(host: str) -> str:
    if not isinstance(host, str):
        raise ConfigError("server.host must be a string")
    cleaned = host.strip()
    lowered = cleaned.lower()
    if lowered not in ALLOWED_LOOPBACK_HOSTS:
        raise ConfigError(
            f"server.host {host!r} rejected: only loopback addresses "
            f"{sorted(ALLOWED_LOOPBACK_HOSTS)} are permitted"
        )
    return "localhost" if lowered == "localhost" else cleaned


def inspect_schema_version(raw: dict[str, Any]) -> dict[str, Any]:
    """Read-only version & migration check for `teachinghub.json`."""
    version = raw.get("schema_version")
    if not isinstance(version, str):
        return {
            "status": "unsupported",
            "schema_version": version,
            "supported": SUPPORTED_SCHEMA_VERSION,
            "reason": "missing or non-string schema_version",
        }
    match = SCHEMA_VERSION_RE.fullmatch(version.strip())
    if not match:
        return {
            "status": "unsupported",
            "schema_version": version,
            "supported": SUPPORTED_SCHEMA_VERSION,
            "reason": "unrecognized schema_version format",
        }
    major = int(match.group(1))
    minor = int(match.group(2) or "0")
    if major != 1:
        return {
            "status": "unsupported_major",
            "schema_version": version,
            "supported": SUPPORTED_SCHEMA_VERSION,
            "reason": f"major schema version {major} is unsupported; fail-closed",
        }
    if minor > 0:
        return {
            "status": "unsupported_minor",
            "schema_version": version,
            "supported": SUPPORTED_SCHEMA_VERSION,
            "reason": f"minor schema version 1.{minor} requires newer TeachingHub or explicit migration",
        }
    return {
        "status": "compatible",
        "schema_version": version,
        "supported": SUPPORTED_SCHEMA_VERSION,
        "reason": "ok",
    }


def _parse_server(raw: Any) -> ServerConfig:
    if raw is None:
        return ServerConfig()
    if not isinstance(raw, dict):
        raise ConfigError("server must be an object")
    host = validate_loopback_host(raw.get("host", "127.0.0.1"))
    port = raw.get("port", 8787)
    if type(port) is not int or port < 0 or port > 65535:
        raise ConfigError(f"server.port must be an integer between 0 and 65535, got {port!r}")
    allow_local = raw.get("allow_local_file_actions", False)
    if type(allow_local) is not bool:
        raise ConfigError("server.allow_local_file_actions must be a boolean")
    return ServerConfig(host=host, port=port, allow_local_file_actions=allow_local)


def _parse_taxonomy(raw: Any) -> TaxonomyConfig:
    if raw is None:
        return TaxonomyConfig()
    if not isinstance(raw, dict):
        raise ConfigError("taxonomy must be an object")
    kinds_raw = raw.get("kinds", list(DEFAULT_KINDS))
    if (
        not isinstance(kinds_raw, list)
        or not kinds_raw
        or any(not isinstance(k, str) or not re.fullmatch(r"[a-z0-9_-]{1,24}", k) for k in kinds_raw)
    ):
        raise ConfigError("taxonomy.kinds must be a non-empty list of lowercase tokens")
    kinds = tuple(dict.fromkeys(kinds_raw))

    aud_raw = raw.get("audiences", ["student", "teacher", "unknown"])
    if (
        not isinstance(aud_raw, list)
        or any(not isinstance(a, str) or not a.strip() for a in aud_raw)
        or not REQUIRED_AUDIENCES.issubset(set(aud_raw))
    ):
        raise ConfigError(
            "taxonomy.audiences must be a list of non-empty strings including 'student', 'teacher', and 'unknown'"
        )
    audiences = tuple(dict.fromkeys(aud_raw))

    policy = raw.get("unknown_audience_policy", REQUIRED_UNKNOWN_POLICY)
    if not isinstance(policy, str) or policy != REQUIRED_UNKNOWN_POLICY:
        raise ConfigError(
            f"taxonomy.unknown_audience_policy must be {REQUIRED_UNKNOWN_POLICY!r} (fail-closed)"
        )

    ignore_raw = raw.get("ignore_dirs", list(DEFAULT_IGNORE_DIRS))
    if not isinstance(ignore_raw, list) or any(not isinstance(d, str) or not d.strip() for d in ignore_raw):
        raise ConfigError("taxonomy.ignore_dirs must be a list of directory names")
    merged_ignore = list(dict.fromkeys([*ignore_raw, ".git", ".teachinghub"]))
    return TaxonomyConfig(
        kinds=kinds,
        audiences=audiences,
        unknown_audience_policy=policy,
        ignore_dirs=tuple(merged_ignore),
    )


def _parse_calendar(workspace_root: Path, raw: Any) -> CalendarConfig:
    if raw is None:
        return CalendarConfig()
    if not isinstance(raw, dict):
        raise ConfigError("calendar must be an object")
    holidays_file = raw.get("holidays_file")
    if holidays_file is not None:
        if not isinstance(holidays_file, str) or not holidays_file.strip():
            raise ConfigError("calendar.holidays_file must be a non-empty string or null")
        try:
            resolve_workspace_path(workspace_root, holidays_file, allow_missing=True)
        except PathSecurityError as exc:
            raise ConfigError(f"invalid calendar.holidays_file: {exc}") from exc
    hide_weekends = raw.get("hide_ordinary_weekends", True)
    if type(hide_weekends) is not bool:
        raise ConfigError("calendar.hide_ordinary_weekends must be a boolean")
    return CalendarConfig(holidays_file=holidays_file, hide_ordinary_weekends=hide_weekends)


def _parse_projection(workspace_root: Path, raw: Any) -> ProjectionConfig:
    if raw is None:
        return ProjectionConfig()
    if not isinstance(raw, dict):
        raise ConfigError("projection must be an object")
    enabled = raw.get("enabled", True)
    static_only = raw.get("static_only", True)
    allow_active = raw.get("allow_sandboxed_active_decks", False)
    req_explicit = raw.get("require_explicit_lesson_id_for_grants", False)
    for key, val in (
        ("enabled", enabled),
        ("static_only", static_only),
        ("allow_sandboxed_active_decks", allow_active),
        ("require_explicit_lesson_id_for_grants", req_explicit),
    ):
        if type(val) is not bool:
            raise ConfigError(f"projection.{key} must be a boolean")
    decks_glob = raw.get("decks_glob", "courses/**/projection/**/BUILD.json")
    if not isinstance(decks_glob, str) or not decks_glob.strip() or decks_glob.startswith("/") or ".." in decks_glob:
        raise ConfigError("projection.decks_glob must be a safe workspace-relative glob")
    grants_file = raw.get("student_grants_file", ".teachinghub/student_projection_grants.json")
    if not isinstance(grants_file, str) or not grants_file.strip():
        raise ConfigError("projection.student_grants_file must be a non-empty relative path")
    try:
        resolve_workspace_path(workspace_root, grants_file, allow_missing=True)
    except PathSecurityError as exc:
        raise ConfigError(f"invalid projection.student_grants_file: {exc}") from exc
    return ProjectionConfig(
        enabled=enabled,
        static_only=static_only,
        allow_sandboxed_active_decks=allow_active,
        require_explicit_lesson_id_for_grants=req_explicit,
        decks_glob=decks_glob,
        student_grants_file=grants_file,
    )


def _parse_courses(workspace_root: Path, raw_courses: Any) -> tuple[CourseConfig, ...]:
    if not isinstance(raw_courses, list) or not raw_courses:
        raise ConfigError("courses must be a non-empty list")
    seen_ids: set[str] = set()
    courses: list[CourseConfig] = []
    for idx, entry in enumerate(raw_courses):
        if not isinstance(entry, dict):
            raise ConfigError(f"courses[{idx}] must be an object")
        cid = entry.get("id")
        if not isinstance(cid, str) or not COURSE_ID_RE.fullmatch(cid):
            raise ConfigError(
                f"courses[{idx}].id {cid!r} must match {COURSE_ID_RE.pattern}"
            )
        if cid in seen_ids:
            raise ConfigError(f"duplicate course id: {cid}")
        seen_ids.add(cid)

        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"courses[{idx}].name must be a non-empty string")
        raw_short = entry.get("short")
        short = cid if raw_short is None or raw_short == "" else raw_short
        if not isinstance(short, str) or not short.strip():
            raise ConfigError(f"courses[{idx}].short must be a non-empty string")
        raw_color = entry.get("color")
        color = DEFAULT_PALETTE[idx % len(DEFAULT_PALETTE)] if raw_color is None or raw_color == "" else raw_color
        if not isinstance(color, str) or not HEX_COLOR_RE.fullmatch(color):
            raise ConfigError(f"courses[{idx}].color must be a #RRGGBB hex string")

        root_rel = entry.get("root")
        if not isinstance(root_rel, str) or not root_rel.strip():
            raise ConfigError(f"courses[{idx}].root must be a non-empty relative path")
        try:
            resolve_workspace_path(workspace_root, root_rel, allow_missing=True)
        except PathSecurityError as exc:
            raise ConfigError(f"courses[{idx}].root invalid: {exc}") from exc

        sched_cfg: ScheduleConfig | None = None
        sched_raw = entry.get("schedule")
        if sched_raw is not None:
            if not isinstance(sched_raw, dict):
                raise ConfigError(f"courses[{idx}].schedule must be an object")
            raw_fmt = sched_raw.get("format")
            if not isinstance(raw_fmt, str):
                raise ConfigError(
                    f"courses[{idx}].schedule.format must be one of {sorted(ALLOWED_SCHEDULE_FORMATS)}"
                )
            fmt = raw_fmt.strip().lower()
            if fmt not in ALLOWED_SCHEDULE_FORMATS:
                raise ConfigError(
                    f"courses[{idx}].schedule.format must be one of {sorted(ALLOWED_SCHEDULE_FORMATS)}"
                )
            spath = sched_raw.get("path")
            if not isinstance(spath, str) or not spath.strip():
                raise ConfigError(f"courses[{idx}].schedule.path must be a non-empty relative path")
            try:
                resolve_workspace_path(workspace_root, spath, allow_missing=True)
            except PathSecurityError as exc:
                raise ConfigError(f"courses[{idx}].schedule.path invalid: {exc}") from exc
            sheet = sched_raw.get("sheet")
            if sheet is not None and (not isinstance(sheet, str) or not sheet.strip()):
                raise ConfigError(f"courses[{idx}].schedule.sheet must be a non-empty string")
            sched_cfg = ScheduleConfig(format=fmt, path=spath, sheet=sheet)

        raw_topics = entry.get("topics")
        topics_raw = {} if raw_topics is None else raw_topics
        if not isinstance(topics_raw, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in topics_raw.items()
        ):
            raise ConfigError(f"courses[{idx}].topics must be a string-to-string mapping")

        courses.append(
            CourseConfig(
                id=cid,
                name=name.strip(),
                short=short.strip(),
                color=color,
                root=root_rel,
                schedule=sched_cfg,
                topics=dict(topics_raw),
            )
        )
    return tuple(courses)


def _extract_declared_untrusted_hooks(raw: dict[str, Any]) -> tuple[str, ...]:
    """Record workspace-declared QA hooks purely as inert metadata (NEVER auto-executed)."""
    qa_raw = raw.get("qa")
    if not isinstance(qa_raw, dict):
        return ()
    hooks = qa_raw.get("hooks")
    if not isinstance(hooks, list):
        return ()
    recorded: list[str] = []
    for item in hooks:
        if isinstance(item, str) and item.strip():
            recorded.append(item.strip())
        elif isinstance(item, dict):
            cmd = item.get("command") or item.get("path") or item.get("name")
            if isinstance(cmd, str) and cmd.strip():
                recorded.append(cmd.strip())
    return tuple(recorded)


def load_config(workspace_root: Path | str) -> WorkspaceConfig:
    """Load and validate `<workspace_root>/teachinghub.json` (fail-closed)."""
    root_path = Path(workspace_root).resolve()
    if not root_path.is_dir():
        raise ConfigError(f"workspace directory not found: {root_path}")
    try:
        cfg_path = resolve_workspace_path(root_path, CONFIG_FILENAME, allow_missing=False)
    except PathSecurityError as exc:
        raise ConfigError(f"missing or unsafe {CONFIG_FILENAME}: {exc}") from exc

    raw_bytes = cfg_path.read_bytes()
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ConfigError(f"invalid JSON in {CONFIG_FILENAME}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{CONFIG_FILENAME} root must be a JSON object")

    ver_check = inspect_schema_version(raw)
    if ver_check["status"] != "compatible":
        raise ConfigError(f"schema_version rejected: {ver_check['reason']}")

    workspace_name = raw.get("workspace_name")
    if not isinstance(workspace_name, str) or not workspace_name.strip():
        raise ConfigError("workspace_name must be a non-empty string")

    locale = raw.get("locale", "zh-CN")
    if not isinstance(locale, str) or locale not in ALLOWED_LOCALES:
        raise ConfigError(f"locale must be one of {sorted(ALLOWED_LOCALES)}")

    return WorkspaceConfig(
        workspace_root=root_path,
        config_path=cfg_path,
        config_sha256=sha256_bytes(raw_bytes),
        schema_version=SUPPORTED_SCHEMA_VERSION,
        workspace_name=workspace_name.strip(),
        locale=locale,
        server=_parse_server(raw.get("server")),
        courses=_parse_courses(root_path, raw.get("courses")),
        taxonomy=_parse_taxonomy(raw.get("taxonomy")),
        calendar=_parse_calendar(root_path, raw.get("calendar")),
        projection=_parse_projection(root_path, raw.get("projection")),
        declared_untrusted_qa_hooks=_extract_declared_untrusted_hooks(raw),
    )
