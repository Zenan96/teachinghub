"""Demo workspace runtime isolation (`serve --demo`) and new workspace scaffolding (`init`)."""
from __future__ import annotations

import importlib.resources
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from teachinghub.config import COURSE_ID_RE
from teachinghub.paths import (
    PathSecurityError,
    atomic_write_bytes,
    atomic_write_json,
    ensure_safe_managed_dir,
    resolve_safe_write_target,
)

DEMO_TEMPLATE_REL = Path("examples") / "demo-workspace"
PACKAGED_DEMO_DIRNAME = "_demo_workspace"
SEED_MAPPING = (
    ("feedback.seed.json", ".teachinghub/feedback.json"),
    ("print_state.seed.json", ".teachinghub/print_state.json"),
    ("student_grants.seed.json", ".teachinghub/student_projection_grants.json"),
)


def _is_valid_demo_dir(path: Path) -> bool:
    return path.is_dir() and (path / "teachinghub.json").is_file()


def locate_demo_template(repo_root: Path | None = None) -> Path:
    """Locate the read-only synthetic demo workspace template directory."""
    candidates: list[Path] = []
    if repo_root is not None:
        candidates.append(Path(repo_root).resolve() / DEMO_TEMPLATE_REL)
    pkg_dir = Path(__file__).resolve().parent
    candidates.append(pkg_dir / PACKAGED_DEMO_DIRNAME)
    for cand in candidates:
        if _is_valid_demo_dir(cand):
            return cand

    try:
        traversable = importlib.resources.files("teachinghub").joinpath(PACKAGED_DEMO_DIRNAME)
        if traversable.joinpath("teachinghub.json").is_file() and isinstance(traversable, Path):
            if _is_valid_demo_dir(traversable):
                return traversable
    except Exception:
        pass

    repo_fallback = pkg_dir.parent / DEMO_TEMPLATE_REL
    if _is_valid_demo_dir(repo_fallback):
        return repo_fallback
    raise FileNotFoundError("synthetic demo-workspace template not found")


def _copy_demo_template_dir(template: Path, dest: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(template, followlinks=False):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(template)
        # Materialize seed_state separately into `.teachinghub/` rather than leaving it in course tree.
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in {"seed_state", "__pycache__"}
            and not d.startswith(".")
            and not stat.S_ISLNK(os.lstat(cur / d).st_mode)
        ]
        target_dir = dest / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in sorted(filenames):
            if fname.startswith(".") or fname.endswith((".pyc", ".pyo")):
                continue
            src_file = cur / fname
            st = os.lstat(src_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise PathSecurityError(f"unsafe non-regular entry in demo template: {src_file.name}")
            atomic_write_bytes(target_dir / fname, src_file.read_bytes())

    seed_dir = template / "seed_state"
    if seed_dir.is_dir() and not seed_dir.is_symlink():
        for seed_name, dst_rel in SEED_MAPPING:
            seed_file = seed_dir / seed_name
            if seed_file.is_file() and not seed_file.is_symlink():
                atomic_write_bytes(dest / dst_rel, seed_file.read_bytes())


def prepare_demo_runtime(
    *,
    repo_root: Path | None = None,
    runtime_parent: Path | None = None,
) -> Path:
    """Copy the synthetic demo workspace to a fresh isolated temp dir without writing the source/install dir."""
    dest = Path(
        tempfile.mkdtemp(
            prefix="teachinghub-demo-",
            dir=str(runtime_parent) if runtime_parent is not None else None,
        )
    ).resolve()

    try:
        if repo_root is None:
            try:
                traversable = importlib.resources.files("teachinghub").joinpath(PACKAGED_DEMO_DIRNAME)
                if traversable.joinpath("teachinghub.json").is_file():
                    with importlib.resources.as_file(traversable) as pkg_template:
                        _copy_demo_template_dir(pkg_template.resolve(), dest)
                    return dest
            except FileNotFoundError:
                pass
            except ModuleNotFoundError:
                pass

        template = locate_demo_template(repo_root).resolve()
        _copy_demo_template_dir(template, dest)
        return dest
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def scaffold_workspace(
    target_dir: Path | str,
    *,
    workspace_name: str = "My Teaching Workspace",
    locale: str = "zh-CN",
    course_id: str = "COURSE1",
    course_name: str = "Course 1",
) -> dict[str, Any]:
    """Create a clean starter TeachingHub workspace (zero writes if ANY target conflicts)."""
    if not isinstance(course_id, str) or not COURSE_ID_RE.fullmatch(course_id):
        raise ValueError(f"invalid course_id {course_id!r}; must match {COURSE_ID_RE.pattern}")

    raw_dest = Path(target_dir)
    if raw_dest.is_symlink():
        raise PathSecurityError(f"target workspace directory cannot be a symlink: {raw_dest}")
    if raw_dest.exists() and not raw_dest.is_dir():
        raise FileExistsError(f"target workspace path exists and is not a directory: {raw_dest}")

    schedule_rel = f"schedules/{course_id.lower()}.csv"
    planned_dirs = (
        "schedules",
        "courses",
        f"courses/{course_id}",
        f"courses/{course_id}/slides",
        f"courses/{course_id}/worksheets",
        f"courses/{course_id}/notes",
    )
    planned_files = (
        "teachinghub.json",
        schedule_rel,
        "schedules/holidays.json",
    )

    # Preflight EVERY planned directory and file target before creating or writing anything.
    if raw_dest.exists():
        dest_real = raw_dest.resolve()
        for rel_dir in planned_dirs:
            cursor = dest_real
            for seg in rel_dir.split("/"):
                cursor = cursor / seg
                try:
                    st = os.lstat(cursor)
                except FileNotFoundError:
                    break
                if stat.S_ISLNK(st.st_mode):
                    raise PathSecurityError(f"refusing to scaffold across symlink directory: {rel_dir}")
                if not stat.S_ISDIR(st.st_mode):
                    raise FileExistsError(f"planned directory conflicts with existing file: {rel_dir}")
        for rel_file in planned_files:
            candidate = dest_real / rel_file
            try:
                os.lstat(candidate)
            except FileNotFoundError:
                continue
            raise FileExistsError(f"{rel_file} already exists in {dest_real}; refusing to overwrite")

    raw_dest.mkdir(parents=True, exist_ok=True)
    dest = raw_dest.resolve()
    for rel_dir in planned_dirs:
        ensure_safe_managed_dir(dest, rel_dir)

    sched_target = resolve_safe_write_target(dest, schedule_rel, create_parents=False)
    holidays_target = resolve_safe_write_target(dest, "schedules/holidays.json", create_parents=False)
    cfg_target = resolve_safe_write_target(dest, "teachinghub.json", create_parents=False)

    atomic_write_bytes(
        sched_target,
        (
            "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
            f"{course_id}-L01,2026-09-07,P1,08:30,09:20,First Lesson,lesson,1.1,Starter lesson\n"
        ).encode("utf-8"),
    )
    atomic_write_json(holidays_target, [])

    cfg = {
        "schema_version": "teachinghub-config-1",
        "workspace_name": workspace_name.strip() or "My Teaching Workspace",
        "locale": "en" if locale == "en" else "zh-CN",
        "server": {"host": "127.0.0.1", "port": 8787},
        "courses": [
            {
                "id": course_id,
                "name": course_name,
                "short": course_id,
                "color": "#2C5D82",
                "root": f"courses/{course_id}",
                "schedule": {"format": "csv", "path": schedule_rel},
                "topics": {"1.1": "Introduction"},
            }
        ],
        "taxonomy": {
            "kinds": ["slides", "ws", "hw", "quiz", "exam", "notes", "other"],
            "audiences": ["student", "teacher", "unknown"],
            "unknown_audience_policy": "teacher_only_never_project",
            "ignore_dirs": [".git", "__pycache__", "node_modules", "_archive", "tmp", ".teachinghub"],
        },
        "calendar": {
            "holidays_file": "schedules/holidays.json",
            "hide_ordinary_weekends": True,
        },
        "projection": {
            "enabled": True,
            "static_only": True,
            "allow_sandboxed_active_decks": False,
            "require_explicit_lesson_id_for_grants": False,
            "decks_glob": "courses/**/projection/**/BUILD.json",
            "student_grants_file": ".teachinghub/student_projection_grants.json",
        },
    }
    atomic_write_json(cfg_target, cfg)
    return {
        "ok": True,
        "workspace": str(dest),
        "config": "teachinghub.json",
        "schedule": schedule_rel,
    }
