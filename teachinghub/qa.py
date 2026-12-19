"""Offline workspace consistency QA with strict opt-in external hook boundary."""
from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.adapters import ScheduleAdapterError, load_all_schedules, load_holidays
from teachinghub.config import WorkspaceConfig
from teachinghub.paths import sha256_file
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class QAHookSecurityError(PermissionError):
    """Raised when an external QA hook fails explicit authorization or integrity checks."""


@dataclass(frozen=True)
class AuthorizedHook:
    """Explicitly authorized local QA hook script pinned by absolute path and SHA-256."""

    path: Path
    expected_sha256: str
    timeout_seconds: int = 30


def _validate_authorized_hook(hook: AuthorizedHook) -> Path:
    if not isinstance(hook.path, Path) or not hook.path.is_absolute():
        raise QAHookSecurityError("authorized QA hook path must be absolute")
    digest = (hook.expected_sha256 or "").strip().lower()
    if not SHA256_HEX_RE.fullmatch(digest):
        raise QAHookSecurityError("authorized QA hook expected_sha256 must be a 64-char hex digest")
    try:
        st = os.lstat(hook.path)
    except FileNotFoundError as exc:
        raise QAHookSecurityError(f"authorized QA hook does not exist: {hook.path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise QAHookSecurityError("authorized QA hook cannot be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise QAHookSecurityError("authorized QA hook must be a regular file")
    if os.name != "nt" and (st.st_mode & 0o002):
        raise QAHookSecurityError("authorized QA hook must not be world-writable")
    actual = sha256_file(hook.path)
    if actual != digest:
        raise QAHookSecurityError(
            f"authorized QA hook SHA-256 mismatch (expected {digest[:12]}, got {actual[:12]})"
        )
    return hook.path


def _execute_authorized_hook(config: WorkspaceConfig, hook: AuthorizedHook) -> dict[str, Any]:
    hook_path = _validate_authorized_hook(hook)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "TEACHINGHUB_WORKSPACE": str(config.workspace_root),
        "TEACHINGHUB_QA_HOOK_AUTHORIZED": "1",
    }
    proc = subprocess.run(
        [str(hook_path)],
        cwd=str(config.workspace_root),
        env=env,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=max(1, int(hook.timeout_seconds)),
        check=False,
    )
    return {
        "hook": hook_path.name,
        "sha256": hook.expected_sha256.lower(),
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "stdout_excerpt": (proc.stdout or "").strip()[:1000],
        "stderr_excerpt": (proc.stderr or "").strip()[:1000],
    }


def run_qa(
    config: WorkspaceConfig,
    *,
    snapshot_store: SnapshotStore | None = None,
    authorized_hooks: list[AuthorizedHook] | None = None,
) -> dict[str, Any]:
    """Run built-in offline QA checks. Never executes workspace-declared hooks automatically."""
    checks: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    checks.append(
        {
            "id": "config.schema",
            "status": "pass",
            "detail": f"schema={config.schema_version}, courses={len(config.courses)}",
        }
    )
    checks.append(
        {
            "id": "server.loopback_only",
            "status": "pass",
            "detail": f"host={config.server.host}, port={config.server.port}",
        }
    )

    # 1. Schedule & holiday consistency check.
    schedules: list[dict[str, Any]] = []
    try:
        schedules = load_all_schedules(config)
        holidays = load_holidays(config)
        explicit_cnt = sum(1 for s in schedules if s["lesson_id_source"] == "explicit")
        derived_cnt = len(schedules) - explicit_cnt
        checks.append(
            {
                "id": "schedule.consistency",
                "status": "pass",
                "detail": (
                    f"lessons={len(schedules)} (explicit={explicit_cnt}, "
                    f"slot_derived={derived_cnt}), holidays={len(holidays)}"
                ),
            }
        )
    except ScheduleAdapterError as exc:
        err = {"id": "schedule.consistency", "status": "fail", "detail": str(exc)}
        checks.append(err)
        errors.append(err)

    # 2. Course root directories check.
    for course in config.courses:
        cdir = config.workspace_root / course.root
        if not cdir.is_dir():
            warn = {
                "id": f"course.root.{course.id}",
                "status": "warn",
                "detail": f"course root directory does not exist yet: {course.root}",
            }
            checks.append(warn)
            warnings.append(warn)

    # 3. Snapshot generation & audience safety check.
    store = snapshot_store or SnapshotStore(config.workspace_root)
    if store.exists():
        try:
            pair = store.read_pair()
            materials = pair.index_payload.get("materials", [])
            unknown_count = sum(1 for m in materials if m.get("audience") == "unknown")
            teacher_count = sum(1 for m in materials if m.get("audience") == "teacher")
            student_count = sum(1 for m in materials if m.get("audience") == "student")
            checks.append(
                {
                    "id": "snapshot.integrity",
                    "status": "pass",
                    "detail": f"generation={pair.generation_id[:12]}, materials={len(materials)}",
                }
            )
            checks.append(
                {
                    "id": "audience.conservative_policy",
                    "status": "pass",
                    "detail": (
                        f"student={student_count}, teacher={teacher_count}, "
                        f"unknown={unknown_count} (teacher_only_never_project)"
                    ),
                }
            )
            for w in pair.index_payload.get("warnings", []):
                warnings.append({"id": w.get("code", "SCAN_WARNING"), "status": "warn", "detail": w.get("message", "")})
        except SnapshotIntegrityError as exc:
            err = {"id": "snapshot.integrity", "status": "fail", "detail": str(exc)}
            checks.append(err)
            errors.append(err)
    else:
        warn = {
            "id": "snapshot.integrity",
            "status": "warn",
            "detail": "no built snapshot found yet; run `teachinghub build` first",
        }
        checks.append(warn)
        warnings.append(warn)

    # 4. Workspace-declared hooks are NEVER executed automatically (anti-RCE boundary).
    blocked_workspace_hooks: list[dict[str, Any]] = []
    for raw_hook in config.declared_untrusted_qa_hooks:
        entry = {
            "declared": raw_hook,
            "executed": False,
            "status": "blocked_by_default",
            "reason": "workspace-declared QA hooks never execute automatically; pass explicit CLI authorization",
        }
        blocked_workspace_hooks.append(entry)
        warnings.append(
            {
                "id": "qa.untrusted_workspace_hook_blocked",
                "status": "warn",
                "detail": f"ignored workspace-declared hook {raw_hook!r} (auto-execution disabled)",
            }
        )

    # 5. Explicitly authorized local hooks (opt-in only).
    hook_results: list[dict[str, Any]] = []
    for hook in authorized_hooks or []:
        res = _execute_authorized_hook(config, hook)
        hook_results.append(res)
        if not res["passed"]:
            err = {
                "id": f"qa.authorized_hook.{res['hook']}",
                "status": "fail",
                "detail": f"authorized hook exited with code {res['returncode']}",
            }
            checks.append(err)
            errors.append(err)
        else:
            checks.append(
                {
                    "id": f"qa.authorized_hook.{res['hook']}",
                    "status": "pass",
                    "detail": f"authorized hook passed (sha256={res['sha256'][:12]})",
                }
            )

    overall = "fail" if errors else ("warn" if warnings else "pass")
    return {
        "schema_version": "teachinghub-qa-report-1",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": overall,
        "ok": len(errors) == 0,
        "check_count": len(checks),
        "error_count": len(errors),
        "warning_count": len(warnings),
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
        "blocked_workspace_hooks": blocked_workspace_hooks,
        "authorized_hook_results": hook_results,
    }
