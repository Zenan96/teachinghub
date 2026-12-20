"""Independent fail-closed student handout projection grant ledger & verifier.

Scanner discovery and deck BUILD.json files are strictly untrusted hints; ONLY an
explicit teacher grant recorded in `<workspace>/<student_grants_file>` that passes
every live integrity, audience, containment, and slot-content-drift check enables
student handout display.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

from teachinghub.adapters import load_all_schedules
from teachinghub.config import CourseConfig, WorkspaceConfig
from teachinghub.operations import OperationsStore
from teachinghub.paths import (
    PathSecurityError,
    atomic_write_json,
    resolve_safe_write_target,
    resolve_workspace_path,
    sha256_file,
)
from teachinghub.scanner import TEACHER_SIGNAL_RE, classify_audience
from teachinghub.search_catalog import (
    ROLE_METADATA_KEYS,
    MetadataUnverifiableError,
    extract_document_text,
    inspect_document_metadata,
)

ALLOWED_STUDENT_ROLE_VALUES = frozenset(
    {"student", "students", "student edition", "student handout", "学生", "学生版"}
)

GRANTS_SCHEMA_VERSION = "teachinghub-student-grants-1"
ALLOWED_GRANT_STATUSES = frozenset({"active", "revoked"})
ALLOWED_LESSON_ID_SOURCES = frozenset({"explicit", "slot_derived"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_GRANT_FIELDS = frozenset(
    {
        "course_id",
        "lesson_id",
        "lesson_id_source",
        "lesson_content_sha256",
        "audience",
        "rel_path",
        "bytes",
        "sha256",
        "status",
        "granted_at",
        "revoked_at",
    }
)
REQUIRED_GRANT_FIELDS = frozenset(
    {
        "course_id",
        "lesson_id",
        "lesson_id_source",
        "lesson_content_sha256",
        "audience",
        "rel_path",
        "bytes",
        "sha256",
        "status",
        "granted_at",
    }
)

_GRANTS_LOCK = threading.RLock()


def _grants_lock_rel_path(config: WorkspaceConfig) -> str:
    """Resolve a dot-prefixed companion lock path beside the configured grants ledger."""
    rel_grants = config.projection.student_grants_file
    root_real = config.workspace_root.resolve()
    resolved_grants = resolve_workspace_path(
        root_real,
        rel_grants,
        allow_missing=True,
        forbid_symlinks=True,
    )
    norm_grants = resolved_grants.relative_to(root_real).as_posix()
    parent_rel, _, filename = norm_grants.rpartition("/")
    lock_name = f"{filename}.lock" if filename.startswith(".") else f".{filename}.lock"
    return f"{parent_rel}/{lock_name}" if parent_rel else lock_name


@contextlib.contextmanager
def _grants_ledger_lock(config: WorkspaceConfig) -> Iterator[Path]:
    """Serialize grants ledger transactions across threads and independent OS processes."""
    lock_rel = _grants_lock_rel_path(config)
    with _GRANTS_LOCK:
        lock_path = resolve_safe_write_target(config.workspace_root, lock_rel, create_parents=True)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(lock_path), flags, 0o600)
        locked = False
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise PathSecurityError(f"grants lock target is not a regular file: {lock_rel}")
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:  # pragma: no cover - Windows
                if fst.st_size == 0:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        os.write(fd, b"\0")
                    except OSError:
                        pass
                deadline = time.monotonic() + 30.0
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"timed out waiting for grants ledger lock: {lock_rel}")
                        time.sleep(0.01)
            else:  # pragma: no cover
                raise RuntimeError("no cross-process file locking backend available")
            yield lock_path
        finally:
            try:
                if locked:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:  # pragma: no cover - Windows
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)


class GrantError(ValueError):
    """Base error for student handout grant validation or policy rejections."""


class GrantCorruptError(GrantError):
    """Raised fail-closed when an existing grants ledger is malformed or violates schema."""


class GrantPolicyError(GrantError):
    """Raised when a grant request violates explicit-ID, audience, or teacher-signal policy."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_grant_record(entry: Any, idx: int, rel_label: str) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise GrantCorruptError(f"grant[{idx}] in {rel_label} must be an object")
    keys = set(entry.keys())
    missing = REQUIRED_GRANT_FIELDS - keys
    if missing:
        raise GrantCorruptError(f"grant[{idx}] in {rel_label} missing fields: {sorted(missing)}")
    extra = keys - ALLOWED_GRANT_FIELDS
    if extra:
        raise GrantCorruptError(f"grant[{idx}] in {rel_label} has unknown fields: {sorted(extra)}")
    for str_field in ("course_id", "lesson_id", "audience", "rel_path", "granted_at"):
        val = entry.get(str_field)
        if not isinstance(val, str) or not val.strip():
            raise GrantCorruptError(f"grant[{idx}].{str_field} in {rel_label} must be a non-empty string")
    if entry["lesson_id_source"] not in ALLOWED_LESSON_ID_SOURCES:
        raise GrantCorruptError(f"grant[{idx}].lesson_id_source invalid in {rel_label}")
    if not isinstance(entry["lesson_content_sha256"], str) or not SHA256_HEX_RE.fullmatch(
        entry["lesson_content_sha256"]
    ):
        raise GrantCorruptError(f"grant[{idx}].lesson_content_sha256 invalid in {rel_label}")
    if type(entry["bytes"]) is not int or entry["bytes"] < 0:
        raise GrantCorruptError(f"grant[{idx}].bytes invalid in {rel_label}")
    if not isinstance(entry["sha256"], str) or not SHA256_HEX_RE.fullmatch(entry["sha256"]):
        raise GrantCorruptError(f"grant[{idx}].sha256 invalid in {rel_label}")
    if entry["status"] not in ALLOWED_GRANT_STATUSES:
        raise GrantCorruptError(f"grant[{idx}].status invalid in {rel_label}")
    if "revoked_at" in entry and entry["revoked_at"] is not None and not isinstance(entry["revoked_at"], str):
        raise GrantCorruptError(f"grant[{idx}].revoked_at invalid in {rel_label}")
    return dict(entry)


def load_grants_ledger(config: WorkspaceConfig) -> dict[str, Any]:
    """Load grants ledger strictly; initialize ONLY when the file does not exist."""
    rel = config.projection.student_grants_file
    with _GRANTS_LOCK:
        target = resolve_workspace_path(
            config.workspace_root,
            rel,
            allow_missing=True,
            forbid_symlinks=True,
        )
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return {"schema_version": GRANTS_SCHEMA_VERSION, "grants": []}
        if stat.S_ISLNK(st.st_mode):
            raise GrantCorruptError(f"refusing to read symlink grants ledger: {rel}")
        if not stat.S_ISREG(st.st_mode):
            raise GrantCorruptError(f"grants ledger is not a regular file: {rel}")
        try:
            data = json.loads(target.read_bytes().decode("utf-8"))
        except Exception as exc:
            raise GrantCorruptError(
                f"corrupt JSON in {rel}; refusing to overwrite existing bytes: {exc}"
            ) from exc
        if not isinstance(data, dict) or data.get("schema_version") != GRANTS_SCHEMA_VERSION:
            raise GrantCorruptError(f"unsupported schema_version in {rel}")
        raw_grants = data.get("grants")
        if not isinstance(raw_grants, list):
            raise GrantCorruptError(f"invalid 'grants' field in {rel}; expected list")
        validated = [_validate_grant_record(item, i, rel) for i, item in enumerate(raw_grants)]
        return {"schema_version": GRANTS_SCHEMA_VERSION, "grants": validated}


def inspect_handout_file_safety(
    config: WorkspaceConfig,
    course: CourseConfig,
    rel_path: str,
) -> tuple[Path, int, str]:
    """Verify candidate handout resides safely inside course root and has zero teacher signals."""
    parts = [p for p in str(rel_path or "").split("/") if p]
    if not parts or any(p.startswith(".") for p in parts) or rel_path == "teachinghub.json":
        raise PathSecurityError(f"hidden or configuration path rejected for student handout: {rel_path!r}")

    target = resolve_workspace_path(
        config.workspace_root,
        rel_path,
        allow_missing=False,
        forbid_symlinks=True,
    )
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PathSecurityError(f"student handout must be a regular non-symlink file: {rel_path}")
    if target.suffix.lower() in {".html", ".htm", ".xhtml", ".svg", ".svgz", ".js", ".mjs"}:
        raise GrantPolicyError(f"ACTIVE_CONTENT_FORBIDDEN: active web files cannot be student handouts: {rel_path}")

    course_root = resolve_workspace_path(
        config.workspace_root,
        course.root,
        allow_missing=False,
        forbid_symlinks=True,
    )
    if target != course_root and course_root not in target.parents:
        raise PathSecurityError(f"student handout must reside inside course root {course.root}: {rel_path}")

    # 1. Conservative path/filename audience classification.
    classified = classify_audience(rel_path, target.name)
    if classified == "teacher":
        raise GrantPolicyError(f"TEACHER_SIGNAL_DETECTED: path/filename indicates teacher material: {rel_path}")
    if classified != "student":
        raise GrantPolicyError(
            f"AUDIENCE_NOT_STUDENT: file audience classified as {classified!r}; "
            "unknown-audience files can never be granted for student projection"
        )

    # 2. Fail-closed document metadata verification (PDF /Info + XMP, OOXML docProps, text frontmatter).
    ext = target.suffix.lower().lstrip(".")
    try:
        metadata = inspect_document_metadata(target, ext)
    except MetadataUnverifiableError as exc:
        raise GrantPolicyError(f"METADATA_UNVERIFIABLE: {exc} ({rel_path})") from exc

    role_entries: list[tuple[str, str]] = []
    non_role_entries: list[tuple[str, str]] = []
    for raw_key, raw_val in metadata.items():
        key_l = str(raw_key or "").strip().lower()
        base_key = key_l.split(":")[-1]
        if base_key in ROLE_METADATA_KEYS:
            val_str = str(raw_val or "").strip()
            if val_str and val_str[0] in {'"', "'"}:
                quote = val_str[0]
                if len(val_str) < 2 or val_str[-1] != quote:
                    raise GrantPolicyError(
                        f"METADATA_UNVERIFIABLE: document metadata '{raw_key}' has unterminated quoted role value: {rel_path}"
                    )
                val_str = val_str[1:-1].strip()
            if not val_str:
                raise GrantPolicyError(
                    f"METADATA_UNVERIFIABLE: document metadata '{raw_key}' declares empty role value: {rel_path}"
                )
            role_entries.append((str(raw_key), val_str))
        else:
            val_str = str(raw_val or "").strip()
            if val_str:
                non_role_entries.append((str(raw_key), val_str))

    if len(role_entries) > 1:
        keys_joined = ", ".join(k for k, _ in role_entries)
        raise GrantPolicyError(
            f"METADATA_UNVERIFIABLE: duplicate or conflicting role metadata declarations ({keys_joined}): {rel_path}"
        )

    for raw_key, val_str in role_entries:
        if TEACHER_SIGNAL_RE.search(val_str):
            raise GrantPolicyError(
                f"TEACHER_SIGNAL_DETECTED: document metadata '{raw_key}' indicates teacher material: {rel_path}"
            )
        if val_str.lower() not in ALLOWED_STUDENT_ROLE_VALUES:
            raise GrantPolicyError(
                f"AUDIENCE_NOT_STUDENT: document metadata '{raw_key}' declares non-student role {val_str!r}: {rel_path}"
            )

    for raw_key, val_str in non_role_entries:
        if TEACHER_SIGNAL_RE.search(val_str):
            raise GrantPolicyError(
                f"TEACHER_SIGNAL_DETECTED: document metadata '{raw_key}' indicates teacher material: {rel_path}"
            )

    # 3. Fail-closed document body teacher-signal check (catches renamed answer keys).
    try:
        text, _ = extract_document_text(target, ext, pdf_backend="auto")
    except Exception as exc:
        raise GrantPolicyError(
            f"METADATA_UNVERIFIABLE: failed inspecting document text for teacher signals: {exc} ({rel_path})"
        ) from exc
    if text and TEACHER_SIGNAL_RE.search(text):
        raise GrantPolicyError(
            f"TEACHER_SIGNAL_DETECTED: document text contains teacher/answer-key signal: {rel_path}"
        )

    return target, int(st.st_size), sha256_file(target)


def _find_slot(
    config: WorkspaceConfig,
    course_id: str,
    lesson_id: str,
    schedules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    all_slots = schedules if schedules is not None else load_all_schedules(config)
    for slot in all_slots:
        if slot.get("course_id") == course_id and slot.get("lesson_id") == lesson_id:
            return slot
    raise GrantPolicyError(f"schedule slot not found for ({course_id!r}, {lesson_id!r})")


def grant_student_handout(
    config: WorkspaceConfig,
    *,
    course_id: str,
    lesson_id: str,
    rel_path: str,
    schedules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Explicitly authorize one verified student handout file for `(course_id, lesson_id)`."""
    course = config.course_by_id(course_id)
    if course is None:
        raise GrantPolicyError(f"unknown course_id: {course_id!r}")
    slot = _find_slot(config, course_id, lesson_id, schedules=schedules)

    if config.projection.require_explicit_lesson_id_for_grants and slot["lesson_id_source"] != "explicit":
        raise GrantPolicyError(
            "EXPLICIT_LESSON_ID_REQUIRED: workspace requires explicit lesson_id for student handout grants"
        )

    _, file_bytes, file_sha = inspect_handout_file_safety(config, course, rel_path)
    norm_rel = resolve_workspace_path(
        config.workspace_root, rel_path, allow_missing=False, forbid_symlinks=True
    ).relative_to(config.workspace_root.resolve()).as_posix()

    ops = OperationsStore(config.workspace_root)
    rel_grants = config.projection.student_grants_file

    with _grants_ledger_lock(config):
        now = _utc_now()
        ledger = load_grants_ledger(config)
        # Replace any prior record for this exact (course_id, lesson_id) cleanly so no duplicates remain.
        remaining = [
            g
            for g in ledger["grants"]
            if not (g["course_id"] == course_id and g["lesson_id"] == lesson_id)
        ]
        record = {
            "course_id": course_id,
            "lesson_id": lesson_id,
            "lesson_id_source": slot["lesson_id_source"],
            "lesson_content_sha256": slot["lesson_content_sha256"],
            "audience": "student",
            "rel_path": norm_rel,
            "bytes": file_bytes,
            "sha256": file_sha,
            "status": "active",
            "granted_at": now,
        }
        remaining.append(record)
        ledger["grants"] = remaining

        # Pre-validate audit target BEFORE writing grants file.
        ops.validate_audit_target()
        write_target = resolve_safe_write_target(config.workspace_root, rel_grants)
        atomic_write_json(write_target, ledger)
        ops.append_audit(
            "projection_grant.grant",
            {
                "course_id": course_id,
                "lesson_id": lesson_id,
                "lesson_id_source": record["lesson_id_source"],
                "rel_path": norm_rel,
                "sha256": file_sha[:12],
            },
        )
        return dict(record)


def revoke_student_handout(
    config: WorkspaceConfig,
    *,
    course_id: str,
    lesson_id: str,
) -> dict[str, Any]:
    """Revoke an existing student handout grant for `(course_id, lesson_id)`."""
    ops = OperationsStore(config.workspace_root)
    rel_grants = config.projection.student_grants_file

    with _grants_ledger_lock(config):
        now = _utc_now()
        ledger = load_grants_ledger(config)
        matches = [
            g for g in ledger["grants"] if g["course_id"] == course_id and g["lesson_id"] == lesson_id
        ]
        if not matches:
            raise GrantPolicyError(f"no student handout grant found for ({course_id!r}, {lesson_id!r})")
        for g in matches:
            g["status"] = "revoked"
            g["revoked_at"] = now

        ops.validate_audit_target()
        write_target = resolve_safe_write_target(config.workspace_root, rel_grants)
        atomic_write_json(write_target, ledger)
        ops.append_audit(
            "projection_grant.revoke",
            {"course_id": course_id, "lesson_id": lesson_id},
        )
        return dict(matches[-1])


def evaluate_student_handout_grant(
    config: WorkspaceConfig,
    *,
    course_id: str,
    lesson_id: str,
    slot: dict[str, Any] | None,
    grants_ledger: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed evaluation determining whether student handout display is allowed."""
    def deny(code: str, reason: str, grant: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "allowed": False,
            "reason_code": code,
            "reason": reason,
            "course_id": course_id,
            "lesson_id": lesson_id,
            "file_rel": None,
            "grant": grant,
        }

    course = config.course_by_id(course_id)
    if course is None:
        return deny("UNKNOWN_COURSE", f"Course {course_id!r} not configured.")
    if slot is None or slot.get("course_id") != course_id or slot.get("lesson_id") != lesson_id:
        return deny("UNKNOWN_LESSON", f"Lesson ({course_id}, {lesson_id}) not found in schedule.")

    if grants_ledger is None:
        try:
            grants_ledger = load_grants_ledger(config)
        except (GrantCorruptError, PathSecurityError) as exc:
            return deny("GRANT_LEDGER_INVALID", f"Student grants ledger unreadable or unsafe: {exc}")

    matches = [
        g
        for g in grants_ledger.get("grants", [])
        if g.get("course_id") == course_id and g.get("lesson_id") == lesson_id
    ]
    if not matches:
        return deny(
            "GRANT_MISSING",
            "No explicit student handout grant recorded (BUILD.json or filename hints never auto-grant).",
        )
    if len(matches) > 1:
        return deny(
            "GRANT_CONFLICT",
            f"Multiple conflicting student handout grants found for ({course_id}, {lesson_id}).",
        )

    grant = matches[0]
    if grant.get("status") != "active":
        return deny("GRANT_INACTIVE", f"Grant status is {grant.get('status')!r}, not 'active'.", grant)
    if grant.get("audience") != "student":
        return deny(
            "GRANT_INVALID_AUDIENCE",
            f"Grant audience {grant.get('audience')!r} rejected; only 'student' is permitted.",
            grant,
        )

    if config.projection.require_explicit_lesson_id_for_grants and (
        slot.get("lesson_id_source") != "explicit" or grant.get("lesson_id_source") != "explicit"
    ):
        return deny(
            "EXPLICIT_LESSON_ID_REQUIRED",
            "Workspace policy requires explicit lesson_id for student handout grants.",
            grant,
        )

    # Anti-drift hard rule: slot_derived lessons MUST NOT silently inherit grants after content drift / slot swap.
    if slot.get("lesson_id_source") == "slot_derived" or grant.get("lesson_id_source") == "slot_derived":
        if slot.get("lesson_content_sha256") != grant.get("lesson_content_sha256"):
            return deny(
                "STALE_SLOT_CONTENT_DRIFT",
                "Slot-derived lesson content changed or swapped dates; re-authorization required.",
                grant,
            )

    rel_path = str(grant.get("rel_path") or "")
    try:
        _, live_bytes, live_sha = inspect_handout_file_safety(config, course, rel_path)
    except PathSecurityError as exc:
        return deny("PATH_SECURITY_VIOLATION", str(exc), grant)
    except GrantPolicyError as exc:
        msg = str(exc)
        if msg.startswith("TEACHER_SIGNAL_DETECTED"):
            code = "TEACHER_SIGNAL_DETECTED"
        elif msg.startswith("METADATA_UNVERIFIABLE"):
            code = "METADATA_UNVERIFIABLE"
        elif msg.startswith("ACTIVE_CONTENT_FORBIDDEN"):
            code = "ACTIVE_CONTENT_FORBIDDEN"
        else:
            code = "AUDIENCE_NOT_STUDENT"
        return deny(code, msg, grant)

    if live_bytes != grant.get("bytes"):
        return deny(
            "FILE_SIZE_MISMATCH",
            f"On-disk file size ({live_bytes}) does not match granted bytes ({grant.get('bytes')}).",
            grant,
        )
    if live_sha != grant.get("sha256"):
        return deny(
            "FILE_HASH_MISMATCH",
            "On-disk file SHA-256 changed after grant issuance; re-authorization required.",
            grant,
        )

    return {
        "allowed": True,
        "reason_code": "OK",
        "reason": "Verified active student handout grant.",
        "course_id": course_id,
        "lesson_id": lesson_id,
        "file_rel": rel_path,
        "bytes": live_bytes,
        "sha256": live_sha,
        "grant": dict(grant),
    }
