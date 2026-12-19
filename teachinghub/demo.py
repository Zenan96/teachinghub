"""Demo workspace runtime isolation (`serve --demo`) and new workspace scaffolding (`init`)."""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from teachinghub.config import COURSE_ID_RE
from teachinghub.paths import PathSecurityError, atomic_write_bytes, atomic_write_json

DEMO_TEMPLATE_REL = Path("examples") / "demo-workspace"
SEED_MAPPING = (
    ("feedback.seed.json", ".teachinghub/feedback.json"),
    ("print_state.seed.json", ".teachinghub/print_state.json"),
    ("student_grants.seed.json", ".teachinghub/student_projection_grants.json"),
)


def locate_demo_template(repo_root: Path | None = None) -> Path:
    """Locate the read-only synthetic `examples/demo-workspace` template directory."""
    candidates: list[Path] = []
    if repo_root is not None:
        candidates.append(Path(repo_root).resolve() / DEMO_TEMPLATE_REL)
    pkg_parent = Path(__file__).resolve().parent.parent
    candidates.append(pkg_parent / DEMO_TEMPLATE_REL)
    for cand in candidates:
        if cand.is_dir() and (cand / "teachinghub.json").is_file():
            return cand
    raise FileNotFoundError("synthetic demo-workspace template not found")


def prepare_demo_runtime(
    *,
    repo_root: Path | None = None,
    runtime_parent: Path | None = None,
) -> Path:
    """Copy `examples/demo-workspace/` to a fresh isolated temp dir without touching the source tree."""
    template = locate_demo_template(repo_root).resolve()
    dest = Path(
        tempfile.mkdtemp(
            prefix="teachinghub-demo-",
            dir=str(runtime_parent) if runtime_parent is not None else None,
        )
    ).resolve()

    try:
        for dirpath, dirnames, filenames in os.walk(template, followlinks=False):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(template)
            # Materialize seed_state separately into `.teachinghub/` rather than leaving it in course tree.
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d != "seed_state"
                and not d.startswith(".")
                and not stat.S_ISLNK(os.lstat(cur / d).st_mode)
            ]
            target_dir = dest / rel_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            for fname in sorted(filenames):
                if fname.startswith("."):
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
    """Create a clean starter TeachingHub workspace (fail-closed if teachinghub.json already exists)."""
    if not isinstance(course_id, str) or not COURSE_ID_RE.fullmatch(course_id):
        raise ValueError(f"invalid course_id {course_id!r}; must match {COURSE_ID_RE.pattern}")
    dest = Path(target_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    cfg_path = dest / "teachinghub.json"
    if cfg_path.exists() or cfg_path.is_symlink():
        raise FileExistsError(f"{cfg_path} already exists; refusing to overwrite")

    (dest / "schedules").mkdir(exist_ok=True)
    (dest / "courses" / course_id / "slides").mkdir(parents=True, exist_ok=True)
    (dest / "courses" / course_id / "worksheets").mkdir(parents=True, exist_ok=True)
    (dest / "courses" / course_id / "notes").mkdir(parents=True, exist_ok=True)

    schedule_rel = f"schedules/{course_id.lower()}.csv"
    atomic_write_bytes(
        dest / schedule_rel,
        (
            "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
            f"{course_id}-L01,2026-09-07,P1,08:30,09:20,First Lesson,lesson,1.1,Starter lesson\n"
        ).encode("utf-8"),
    )
    atomic_write_json(dest / "schedules" / "holidays.json", [])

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
    atomic_write_json(cfg_path, cfg)
    return {
        "ok": True,
        "workspace": str(dest),
        "config": "teachinghub.json",
        "schedule": schedule_rel,
    }
