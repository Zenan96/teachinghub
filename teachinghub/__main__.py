"""TeachingHub CLI entrypoint (`python3 -m teachinghub`)."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from teachinghub import __version__
from teachinghub.adapters import load_all_schedules
from teachinghub.config import ConfigError, load_config
from teachinghub.demo import prepare_demo_runtime, scaffold_workspace
from teachinghub.paths import PathSecurityError
from teachinghub.projection_grants import (
    GrantError,
    evaluate_student_handout_grant,
    grant_student_handout,
    load_grants_ledger,
    revoke_student_handout,
)
from teachinghub.qa import AuthorizedHook, QAHookSecurityError, run_qa
from teachinghub.search_catalog import detect_pdf_backend
from teachinghub.server import LoopbackBindingError, create_server
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore


def _cmd_init(args: argparse.Namespace) -> int:
    result = scaffold_workspace(
        args.workspace,
        workspace_name=args.name,
        locale=args.locale,
        course_id=args.course_id,
        course_name=args.course_name,
    )
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    cfg = load_config(args.workspace)
    store = SnapshotStore(cfg.workspace_root)
    pair = store.build_and_commit(cfg, pdf_backend=args.pdf_backend)
    out = {
        "ok": True,
        "generation_id": pair.generation_id,
        "index_sha256": pair.index_sha256,
        "search_index_sha256": pair.search_index_sha256,
        "materials": len(pair.index_payload.get("materials", [])),
        "schedules": len(pair.index_payload.get("schedules", [])),
        "pdf_backend": pair.search_payload.get("pdf_backend"),
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    temp_demo_dir: Path | None = None
    try:
        if args.demo:
            temp_demo_dir = prepare_demo_runtime()
            workspace = temp_demo_dir
        else:
            workspace = args.workspace

        server = create_server(
            workspace,
            host=args.host,
            port=args.port,
            auto_build=not args.no_auto_build,
        )
        host_display = "[::1]" if server.address_family.name == "AF_INET6" else "127.0.0.1"
        stage_info = (
            f" | stage=http://{host_display}:{server.stage_port}/"
            if server.stage_port is not None
            else ""
        )
        sys.stdout.write(
            f"TeachingHub v{__version__} listening on http://{host_display}:{server.bound_port}/ "
            f"(projection: http://{host_display}:{server.bound_port}/projection{stage_info}, "
            f"workspace={server.config.workspace_name})\n"
        )
        sys.stdout.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    finally:
        if temp_demo_dir is not None and temp_demo_dir.exists():
            shutil.rmtree(temp_demo_dir, ignore_errors=True)


def _cmd_qa(args: argparse.Namespace) -> int:
    cfg = load_config(args.workspace)
    hooks: list[AuthorizedHook] = []
    if args.allow_qa_hook:
        if len(args.allow_qa_hook) != len(args.allow_qa_hook_sha256):
            sys.stderr.write(
                "ERROR: every --allow-qa-hook requires a matching --allow-qa-hook-sha256\n"
            )
            return 2
        for hook_path, digest in zip(args.allow_qa_hook, args.allow_qa_hook_sha256):
            hooks.append(AuthorizedHook(path=Path(hook_path), expected_sha256=digest))

    report = run_qa(cfg, authorized_hooks=hooks)
    sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return 0 if report["ok"] else 1


def _cmd_projection_grant(args: argparse.Namespace) -> int:
    cfg = load_config(args.workspace)
    record = grant_student_handout(
        cfg,
        course_id=args.course,
        lesson_id=args.lesson,
        rel_path=args.file,
    )
    sys.stdout.write(json.dumps({"ok": True, "grant": record}, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_projection_revoke(args: argparse.Namespace) -> int:
    cfg = load_config(args.workspace)
    record = revoke_student_handout(cfg, course_id=args.course, lesson_id=args.lesson)
    sys.stdout.write(json.dumps({"ok": True, "grant": record}, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_projection_check(args: argparse.Namespace) -> int:
    cfg = load_config(args.workspace)
    schedules = load_all_schedules(cfg)
    ledger = load_grants_ledger(cfg)
    results = []
    for slot in schedules:
        if args.course and slot["course_id"] != args.course:
            continue
        if args.lesson and slot["lesson_id"] != args.lesson:
            continue
        results.append(
            evaluate_student_handout_grant(
                cfg,
                course_id=slot["course_id"],
                lesson_id=slot["lesson_id"],
                slot=slot,
                grants_ledger=ledger,
            )
        )
    sys.stdout.write(json.dumps({"ok": True, "results": results}, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    info: dict[str, object] = {
        "version": __version__,
        "python": sys.version.split()[0],
        "pdf_backend": detect_pdf_backend("auto"),
    }
    if args.workspace:
        cfg = load_config(args.workspace)
        store = SnapshotStore(cfg.workspace_root)
        snap_ok = False
        snap_gen = None
        if store.exists():
            try:
                pair = store.read_pair()
                snap_ok = True
                snap_gen = pair.generation_id
            except SnapshotIntegrityError as exc:
                info["snapshot_error"] = str(exc)
        info.update(
            {
                "workspace_name": cfg.workspace_name,
                "courses": len(cfg.courses),
                "server_host": cfg.server.host,
                "snapshot_ready": snap_ok,
                "generation_id": snap_gen,
            }
        )
    sys.stdout.write(json.dumps(info, ensure_ascii=False, indent=2) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="teachinghub",
        description="TeachingHub — Local-first, offline-ready teaching workspace.",
    )
    parser.add_argument("--version", action="version", version=f"teachinghub {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a clean starter workspace.")
    p_init.add_argument("--workspace", required=True, type=Path, help="Target directory for the new workspace.")
    p_init.add_argument("--name", default="My Teaching Workspace", help="Display name for the workspace.")
    p_init.add_argument("--locale", default="zh-CN", choices=["zh-CN", "en"], help="Default UI locale.")
    p_init.add_argument("--course-id", default="COURSE1", help="Initial course ID.")
    p_init.add_argument("--course-name", default="Course 1", help="Initial course display name.")
    p_init.set_defaults(func=_cmd_init)

    p_build = sub.add_parser("build", help="Build atomic index + search_index snapshot generation.")
    p_build.add_argument("--workspace", required=True, type=Path, help="Workspace directory containing teachinghub.json.")
    p_build.add_argument(
        "--pdf-backend",
        default="auto",
        choices=["auto", "pypdf", "pdfminer", "stdlib", "pymupdf"],
        help="PDF text extraction backend (default: auto, prefers MIT/BSD pure-Python libraries).",
    )
    p_build.set_defaults(func=_cmd_build)

    p_serve = sub.add_parser("serve", help="Start strict loopback TeachingHub web console & projection stage.")
    target_group = p_serve.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--workspace", type=Path, help="Workspace directory containing teachinghub.json.")
    target_group.add_argument(
        "--demo",
        action="store_true",
        help="Run the built-in synthetic demo workspace in an isolated temporary runtime directory.",
    )
    p_serve.add_argument("--host", default=None, help="Loopback bind address override (127.0.0.1, ::1, localhost).")
    p_serve.add_argument("--port", default=None, type=int, help="Port override.")
    p_serve.add_argument("--no-auto-build", action="store_true", help="Do not auto-build snapshot if missing.")
    p_serve.set_defaults(func=_cmd_serve)

    p_qa = sub.add_parser("qa", help="Run offline workspace consistency QA.")
    p_qa.add_argument("--workspace", required=True, type=Path, help="Workspace directory containing teachinghub.json.")
    p_qa.add_argument(
        "--allow-qa-hook",
        action="append",
        default=[],
        help="Explicitly authorize an external local QA hook by absolute path (requires --allow-qa-hook-sha256).",
    )
    p_qa.add_argument(
        "--allow-qa-hook-sha256",
        action="append",
        default=[],
        help="Pinned 64-hex SHA-256 digest matching each --allow-qa-hook.",
    )
    p_qa.set_defaults(func=_cmd_qa)

    p_proj = sub.add_parser("projection", help="Manage explicit student handout projection grants.")
    proj_sub = p_proj.add_subparsers(dest="projection_cmd", required=True)

    p_grant = proj_sub.add_parser("grant", help="Explicitly grant a verified student handout for one lesson.")
    p_grant.add_argument("--workspace", required=True, type=Path)
    p_grant.add_argument("--course", required=True, help="Course ID.")
    p_grant.add_argument("--lesson", required=True, help="Lesson ID.")
    p_grant.add_argument("--file", required=True, help="Workspace-relative path to student handout file.")
    p_grant.set_defaults(func=_cmd_projection_grant)

    p_revoke = proj_sub.add_parser("revoke", help="Revoke a student handout grant for one lesson.")
    p_revoke.add_argument("--workspace", required=True, type=Path)
    p_revoke.add_argument("--course", required=True, help="Course ID.")
    p_revoke.add_argument("--lesson", required=True, help="Lesson ID.")
    p_revoke.set_defaults(func=_cmd_projection_revoke)

    p_check = proj_sub.add_parser("check", help="Evaluate live student handout grant status.")
    p_check.add_argument("--workspace", required=True, type=Path)
    p_check.add_argument("--course", default=None, help="Optional Course ID filter.")
    p_check.add_argument("--lesson", default=None, help="Optional Lesson ID filter.")
    p_check.set_defaults(func=_cmd_projection_check)

    p_doc = sub.add_parser("doctor", help="Inspect Python environment, PDF backend, and workspace status.")
    p_doc.add_argument("--workspace", default=None, type=Path, help="Optional workspace directory to inspect.")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        ConfigError,
        FileExistsError,
        FileNotFoundError,
        GrantError,
        LoopbackBindingError,
        PathSecurityError,
        QAHookSecurityError,
        SnapshotIntegrityError,
        ValueError,
    ) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
