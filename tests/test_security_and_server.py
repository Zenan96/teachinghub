"""Security, snapshot atomicity, QA hook boundary, and loopback HTTP server tests."""
from __future__ import annotations

import http.client
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.test_core_engine import build_synthetic_workspace
from teachinghub.config import ConfigError, load_config
from teachinghub.operations import FEEDBACK_REL, PRINT_STATE_REL, OperationsStore
from teachinghub.paths import PathSecurityError, resolve_workspace_path, sha256_file, workspace_file_lock
from teachinghub.qa import AuthorizedHook, QAHookSecurityError, run_qa
from teachinghub.server import LoopbackBindingError, create_server
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True)
        hdrs = headers or {}
        if "Host" not in hdrs and "host" not in hdrs:
            conn.putheader("Host", f"127.0.0.1:{port}")
        if body is not None and "Content-Length" not in hdrs:
            conn.putheader("Content-Length", str(len(body)))
        for k, v in hdrs.items():
            if isinstance(v, list):
                for item in v:
                    conn.putheader(k, item)
            else:
                conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


def _try_symlink(target: Path, link_path: Path, *, target_is_directory: bool = False) -> bool:
    """Create symlink; always raises on POSIX, returns False only on unprivileged Windows."""
    try:
        os.symlink(target, link_path, target_is_directory=target_is_directory)
        return True
    except OSError:
        if os.name == "nt":
            return False
        raise


class TestSecurityAndServer(unittest.TestCase):
    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(base / "workspace")
            outside = base / "outside_secret.txt"
            outside.write_text("do-not-read\n", encoding="utf-8")

            # Traversal, absolute paths, NUL bytes, backslashes rejected.
            for bad in ("../outside_secret.txt", "courses/../../outside_secret.txt", "/etc/passwd", "a\\b", "a\x00b"):
                with self.assertRaises(PathSecurityError):
                    resolve_workspace_path(ws, bad, allow_missing=True)

            # Symlink pointing outside workspace rejected.
            sym_file = ws / "courses" / "Calc1" / "escape.txt"
            if _try_symlink(outside, sym_file):
                with self.assertRaises(PathSecurityError):
                    resolve_workspace_path(ws, "courses/Calc1/escape.txt", allow_missing=False)

                # Scanner skips symlinks cleanly and records warning without leaking outside bytes.
                cfg = load_config(ws)
                store = SnapshotStore(ws)
                pair = store.build_and_commit(cfg)
                rels = {m["rel"] for m in pair.index_payload["materials"]}
                self.assertNotIn("courses/Calc1/escape.txt", rels)
                codes = {w["code"] for w in pair.index_payload["warnings"]}
                self.assertIn("SYMLINK_SKIPPED", codes)

    def test_non_loopback_server_host_rejected_fail_closed(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.168.1.50", "example.com", ""):
            with tempfile.TemporaryDirectory() as tmp:
                ws = build_synthetic_workspace(Path(tmp), extra_config={"server": {"host": bad_host, "port": 8787}})
                with self.assertRaises(ConfigError):
                    load_config(ws)

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            with self.assertRaises(LoopbackBindingError):
                create_server(ws, host="0.0.0.0", port=0)

    def test_snapshot_same_generation_atomic_switch_and_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            cfg = load_config(ws)
            store = SnapshotStore(ws)

            gen1 = store.build_and_commit(cfg)
            self.assertEqual(gen1.search_payload["index_sha256"], gen1.index_sha256)

            # Simulate mid-build failure before SNAPSHOT_HEAD commit -> gen1 stays intact.
            def _abort_before_commit(_gen_dir: Path, _head: dict) -> None:
                raise RuntimeError("injected crash prior to HEAD switch")

            with self.assertRaises(RuntimeError):
                store.build_and_commit(cfg, pre_commit_hook=_abort_before_commit)

            still_gen1 = store.read_pair()
            self.assertEqual(still_gen1.generation_id, gen1.generation_id)
            self.assertEqual(still_gen1.index_sha256, gen1.index_sha256)

            # Concurrent readers + writers never observe cross-generation mismatch.
            errors: list[Exception] = []
            stop = threading.Event()

            def _reader() -> None:
                while not stop.is_set():
                    try:
                        p = store.read_pair()
                        assert p.search_payload["index_sha256"] == p.index_sha256
                    except Exception as exc:
                        errors.append(exc)
                        break

            readers = [threading.Thread(target=_reader) for _ in range(4)]
            for r in readers:
                r.start()
            try:
                for i in range(4):
                    (ws / "courses" / "Calc1" / "worksheets" / f"Extra_{i}.md").write_text(
                        f"Concurrent update {i}\n", encoding="utf-8"
                    )
                    store.build_and_commit(cfg)
            finally:
                stop.set()
                for r in readers:
                    r.join(timeout=5)
            self.assertEqual(errors, [])

            # Tampering with search_index.json fails closed on read.
            latest = store.read_pair()
            search_file = store.runtime_dir / latest.head["search_index_rel"]
            search_file.write_bytes(search_file.read_bytes() + b" ")
            with self.assertRaises(SnapshotIntegrityError):
                store.read_pair()

    def test_qa_external_hooks_never_auto_execute_and_require_explicit_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            marker = base / "hook_executed.marker"
            if os.name == "nt":
                untrusted_script = base / "workspace_hook.cmd"
                untrusted_script.write_text(f'@echo off\r\necho pwn > "{marker}"\r\n', encoding="utf-8")
            else:
                untrusted_script = base / "workspace_hook.sh"
                untrusted_script.write_text(f"#!/bin/sh\necho pwn > '{marker}'\n", encoding="utf-8")
                untrusted_script.chmod(0o755)

            ws = build_synthetic_workspace(
                base / "ws",
                extra_config={"qa": {"hooks": [str(untrusted_script)]}},
            )
            cfg = load_config(ws)

            # Default QA run MUST NOT execute workspace-declared hook.
            report = run_qa(cfg)
            self.assertFalse(marker.exists())
            self.assertEqual(len(report["blocked_workspace_hooks"]), 1)
            self.assertFalse(report["blocked_workspace_hooks"][0]["executed"])

            # Wrong SHA-256 fails closed without execution.
            with self.assertRaises(QAHookSecurityError):
                run_qa(cfg, authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256="0" * 64)])
            self.assertFalse(marker.exists())

            real_sha = sha256_file(untrusted_script)
            if os.name != "nt":
                # World-writable hook rejected fail-closed without execution.
                untrusted_script.chmod(0o777)
                with self.assertRaises(QAHookSecurityError):
                    run_qa(cfg, authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256=real_sha)])
                self.assertFalse(marker.exists())
                untrusted_script.chmod(0o755)

            # Symlink hook rejected fail-closed.
            sym_hook = base / ("sym_hook.cmd" if os.name == "nt" else "sym_hook.sh")
            if _try_symlink(untrusted_script, sym_hook):
                with self.assertRaises(QAHookSecurityError):
                    run_qa(cfg, authorized_hooks=[AuthorizedHook(path=sym_hook, expected_sha256=real_sha)])
                self.assertFalse(marker.exists())

            # Explicitly authorized pinned hook executes cleanly.
            ok_report = run_qa(
                cfg,
                authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256=real_sha)],
            )
            self.assertTrue(ok_report["ok"])
            self.assertTrue(marker.exists())

    def test_http_get_and_post_host_origin_csrf_and_file_containment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(base / "ws")
            outside = base / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            sym_created = _try_symlink(outside, ws / "courses" / "Calc1" / "sym.txt")
            (ws / "courses" / "Calc1" / "untrusted.html").write_text(
                "<script>alert(1)</script>", encoding="utf-8"
            )

            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. GET Host / Origin / Sec-Fetch-Site checks.
                code, _, _ = _http_request(port, "GET", "/api/index", headers={"Host": f"evil.example:{port}"})
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port,
                    "GET",
                    "/api/index",
                    headers={"Host": [f"127.0.0.1:{port}", f"evil.example:{port}"]},  # type: ignore[dict-item]
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port, "GET", "/api/index", headers={"Origin": "https://evil.example"}
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port, "GET", "/api/index", headers={"Sec-Fetch-Site": "cross-site"}
                )
                self.assertEqual(code, 403)

                # 2. Valid GET index + paired search-index + stale index_sha256 -> 409.
                code, hdrs, raw = _http_request(port, "GET", "/api/index")
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                idx = json.loads(raw)
                code, _, sraw = _http_request(
                    port, "GET", f"/api/search-index?index_sha256={idx['index_sha256']}"
                )
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(sraw)["index_sha256"], idx["index_sha256"])

                code, _, _ = _http_request(port, "GET", "/api/search-index?index_sha256=" + ("0" * 64))
                self.assertEqual(code, 409)

                # 3. UI HTML (including /calendar, /materials, /recent aliases), adapter.js, search.js, and i18n JSON serve cleanly;
                #    retired /classic & /classic.html return 404.
                for url in ("/", "/calendar", "/materials", "/recent", "/adapter.js", "/search.js", "/i18n/zh-CN.json", "/i18n/en.json", "/api/operations", "/api/recent"):
                    code, _, _ = _http_request(port, "GET", url)
                    self.assertEqual(code, 200, f"failed GET {url}")
                code_root, hdrs_root, raw_root = _http_request(port, "GET", "/")
                self.assertEqual(code_root, 200)
                self.assertIn('id="hub-chrome"', raw_root.decode("utf-8"))
                self.assertIn("default-src 'self'", hdrs_root.get("content-security-policy", ""))
                for retired_url in ("/classic", "/classic.html"):
                    code_ret, _, _ = _http_request(port, "GET", retired_url)
                    self.assertEqual(code_ret, 404, f"retired route {retired_url} must return 404")
                code_adp, hdrs_adp, raw_adp = _http_request(port, "GET", "/adapter.js")
                self.assertEqual(code_adp, 200)
                self.assertIn("javascript", hdrs_adp.get("content-type", ""))
                self.assertIn("TeachingHubAdapter", raw_adp.decode("utf-8"))

                # 4. File containment: traversal, symlink, config, dotfile rejected; HTML neutralized.
                blocked_rels = [
                    "../secret.txt",
                    "teachinghub.json",
                    ".teachinghub/runtime/SNAPSHOT_HEAD.json",
                ]
                if sym_created:
                    blocked_rels.insert(1, "courses/Calc1/sym.txt")
                for blocked_rel in blocked_rels:
                    code, _, _ = _http_request(port, "GET", f"/api/file?rel={blocked_rel}")
                    self.assertEqual(code, 403, f"expected 403 for {blocked_rel}")

                code, hdrs, _ = _http_request(port, "GET", "/api/file?rel=courses/Calc1/untrusted.html")
                self.assertEqual(code, 200)
                self.assertTrue(hdrs.get("content-type", "").startswith("text/plain"))
                self.assertIn("attachment", hdrs.get("content-disposition", ""))
                self.assertIn("sandbox", hdrs.get("content-security-policy", ""))

                # 5. POST dual same-origin credential & CSRF checks.
                payload = json.dumps({"course_id": "CALC1", "scope": "course", "note": "Check"}).encode("utf-8")
                same_origin_headers = {
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }

                # Missing Origin (even with Sec-Fetch-Site: same-origin) -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Missing Sec-Fetch-Site (even with valid Origin) -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Missing both Origin and Sec-Fetch-Site -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Content-Type": "application/json"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Wrong Origin -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={
                        "Origin": "https://attacker.example",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Host/Origin mismatch (127.0.0.1 Host vs localhost Origin) -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://localhost:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Non-same-origin Sec-Fetch-Site -> 403.
                for bad_site in ("cross-site", "same-site", "none"):
                    code, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/feedback",
                        headers={
                            "Origin": f"http://127.0.0.1:{port}",
                            "Sec-Fetch-Site": bad_site,
                            "Content-Type": "application/json",
                        },
                        body=payload,
                    )
                    self.assertEqual(code, 403, f"expected 403 for Sec-Fetch-Site={bad_site}")

                # Wrong Content-Type -> 403.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "text/plain",
                    },
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Legitimate same-origin JSON POST succeeds.
                code, _, raw = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin_headers,
                    body=payload,
                )
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(raw)["ok"])

                # Rebuild endpoint succeeds with dual same-origin headers and rejects missing Sec-Fetch-Site.
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/rebuild",
                    headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"},
                    body=b"{}",
                )
                self.assertEqual(code, 403)

                code, _, raw = _http_request(
                    port,
                    "POST",
                    "/api/rebuild",
                    headers=same_origin_headers,
                    body=b"{}",
                )
                self.assertEqual(code, 200)
                self.assertNotEqual(json.loads(raw)["generation_id"], idx["generation_id"])
            finally:
                server.shutdown()
                server.server_close()

    def test_managed_path_boundaries_symlink_defense_and_verified_generation_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside_target"
            outside.mkdir()
            outside_sentinel = outside / "do_not_touch.txt"
            outside_sentinel.write_text("original-outside-bytes\n", encoding="utf-8")

            # Case A: symlinked .teachinghub pointing outside workspace fails closed for config, ops & snapshot.
            ws_sym_root = build_synthetic_workspace(base / "ws_sym_root")
            cfg_a = load_config(ws_sym_root)
            if _try_symlink(outside, ws_sym_root / ".teachinghub", target_is_directory=True):
                with self.assertRaises(ConfigError):
                    load_config(ws_sym_root)
                ops_a = OperationsStore(ws_sym_root)
                with self.assertRaises(PathSecurityError):
                    ops_a.upsert_feedback(course_id="CALC1", scope="course", note="escape")
                with self.assertRaises(PathSecurityError):
                    ops_a.set_print_state(item_key="lesson:CALC1:L01", ready=True)
                with self.assertRaises(PathSecurityError):
                    ops_a.append_audit("test", {})
                with self.assertRaises(PathSecurityError):
                    SnapshotStore(ws_sym_root).build_and_commit(cfg_a)
                self.assertEqual(sorted(p.name for p in outside.iterdir()), ["do_not_touch.txt"])
                self.assertEqual(outside_sentinel.read_text(encoding="utf-8"), "original-outside-bytes\n")

            # Case B: symlinked .teachinghub/feedback.json and audit_log.jsonl fail closed.
            ws_sym_file = build_synthetic_workspace(base / "ws_sym_file")
            (ws_sym_file / ".teachinghub").mkdir()
            if _try_symlink(outside_sentinel, ws_sym_file / ".teachinghub" / "feedback.json") and _try_symlink(
                outside_sentinel, ws_sym_file / ".teachinghub" / "audit_log.jsonl"
            ):
                ops_b = OperationsStore(ws_sym_file)
                with self.assertRaises(PathSecurityError):
                    ops_b.upsert_feedback(course_id="CALC1", scope="course", note="symlink-file")
                with self.assertRaises(PathSecurityError):
                    ops_b.append_audit("test", {})
                self.assertEqual(outside_sentinel.read_text(encoding="utf-8"), "original-outside-bytes\n")

            # Case C: symlinked .teachinghub/runtime/generations pointing outside workspace fails closed.
            ws_sym_gen = build_synthetic_workspace(base / "ws_sym_gen")
            (ws_sym_gen / ".teachinghub" / "runtime").mkdir(parents=True)
            if _try_symlink(outside, ws_sym_gen / ".teachinghub" / "runtime" / "generations", target_is_directory=True):
                with self.assertRaises(PathSecurityError):
                    SnapshotStore(ws_sym_gen).build_and_commit(load_config(ws_sym_gen))
                self.assertEqual(sorted(p.name for p in outside.iterdir()), ["do_not_touch.txt"])

            # Case D: old generation pruning ONLY deletes verified tool-created generations,
            # leaving unrelated dirs, unmarked hex dirs, and dirs with extra user files untouched.
            ws_prune = build_synthetic_workspace(base / "ws_prune")
            cfg_p = load_config(ws_prune)
            store_p = SnapshotStore(ws_prune, keep_generations=1)
            gen1 = store_p.build_and_commit(cfg_p)
            gens_dir = ws_prune / ".teachinghub" / "runtime" / "generations"

            unrelated_dir = gens_dir / "user_backup_notes"
            unrelated_dir.mkdir()
            (unrelated_dir / "keep.txt").write_text("keep-me\n", encoding="utf-8")

            unmarked_hex = gens_dir / ("a" * 32)
            unmarked_hex.mkdir()
            (unmarked_hex / "index.json").write_text("{}\n", encoding="utf-8")

            extra_file_hex = gens_dir / ("b" * 32)
            extra_file_hex.mkdir()
            (extra_file_hex / ".teachinghub-generation.json").write_text(
                json.dumps(
                    {
                        "schema_version": "teachinghub-generation-marker-1",
                        "creator": "teachinghub.snapshot",
                        "generation_id": "b" * 32,
                    }
                ),
                encoding="utf-8",
            )
            (extra_file_hex / "unexpected_user_note.txt").write_text("do-not-delete\n", encoding="utf-8")

            gen2 = store_p.build_and_commit(cfg_p)
            self.assertFalse((gens_dir / gen1.generation_id).exists())
            self.assertTrue((gens_dir / gen2.generation_id).is_dir())
            self.assertTrue((unrelated_dir / "keep.txt").is_file())
            self.assertTrue((unmarked_hex / "index.json").is_file())
            self.assertTrue((extra_file_hex / "unexpected_user_note.txt").is_file())

    def test_cross_course_same_lesson_id_and_corrupt_ledger_http_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            # Give both CALC1 and PHYS1 the exact same lesson_id "L01".
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,title,kind,topics\n"
                "L01,2026-09-07,P1,Calc Limits L01,lesson,1.1\n",
                encoding="utf-8",
            )
            (ws / "schedules" / "phys1.json").write_text(
                json.dumps(
                    {
                        "lessons": [
                            {
                                "lesson_id": "L01",
                                "date": "2026-09-07",
                                "period": "P2",
                                "title": "Physics Kinematics L01",
                                "kind": "lesson",
                                "topics": ["1.1"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (ws / "courses" / "Calc1" / "worksheets" / "L01_Calc_Handout_Student.md").write_text(
                "Calc L01", encoding="utf-8"
            )
            (ws / "courses" / "Phys1" / "notes" / "L01_Phys_Handout_Student.md").write_text(
                "Phys L01", encoding="utf-8"
            )

            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            same_origin = {
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Create lesson feedback for both courses using lesson_id="L01".
                c1, _, r1 = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {"course_id": "CALC1", "scope": "lesson", "lesson_id": "L01", "note": "Calc L01 note"}
                    ).encode("utf-8"),
                )
                self.assertEqual(c1, 200)
                fb_calc_id = json.loads(r1)["entry"]["id"]

                c2, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {"course_id": "PHYS1", "scope": "lesson", "lesson_id": "L01", "note": "Phys L01 note"}
                    ).encode("utf-8"),
                )
                self.assertEqual(c2, 200)

                # Updating CALC1's entry with course_id=PHYS1 must be rejected.
                c_bad, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_calc_id,
                            "course_id": "PHYS1",
                            "scope": "lesson",
                            "lesson_id": "L01",
                            "status": "addressed",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_bad, 400)

                # Print states keyed by (course_id, lesson_id) remain isolated.
                for key, printed in (("lesson:CALC1:L01", True), ("lesson:PHYS1:L01", False)):
                    c_p, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/print-state",
                        headers=same_origin,
                        body=json.dumps({"item_key": key, "printed": printed, "ready": True}).encode("utf-8"),
                    )
                    self.assertEqual(c_p, 200)

                _, _, ops_raw = _http_request(port, "GET", "/api/operations")
                ops_data = json.loads(ops_raw)["operations"]
                self.assertTrue(ops_data["print_state"]["lesson:CALC1:L01"]["printed"])
                self.assertFalse(ops_data["print_state"]["lesson:PHYS1:L01"]["printed"])

                _, _, fb_calc_raw = _http_request(port, "GET", "/api/feedback?course_id=CALC1&lesson_id=L01")
                fb_calc = json.loads(fb_calc_raw)["entries"]
                self.assertEqual(len(fb_calc), 1)
                self.assertEqual(fb_calc[0]["note"], "Calc L01 note")

                # Corrupt feedback.json on disk -> HTTP 409 fail-closed & bytes preserved.
                fb_file = ws / ".teachinghub" / "feedback.json"
                corrupt_bytes = b"{CORRUPT_LEDGER_BYTES"
                fb_file.write_bytes(corrupt_bytes)
                c_corrupt_get, _, _ = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_corrupt_get, 409)
                c_corrupt_post, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "scope": "course", "note": "Should fail"}).encode("utf-8"),
                )
                self.assertEqual(c_corrupt_post, 409)
                self.assertEqual(fb_file.read_bytes(), corrupt_bytes)

                # Restore clean feedback.json; test invalid print_state field type ("printed": "false") via HTTP.
                fb_file.unlink()
                ps_file = ws / ".teachinghub" / "print_state.json"
                bad_ps_bytes = (
                    json.dumps(
                        {
                            "schema_version": "teachinghub-print-state-1",
                            "items": {"lesson:CALC1:L01": {"printed": "false"}},
                        },
                        indent=2,
                    )
                    + "\n"
                ).encode("utf-8")
                ps_file.write_bytes(bad_ps_bytes)

                c_ps_get, _, _ = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_ps_get, 409)
                self.assertEqual(ps_file.read_bytes(), bad_ps_bytes)

                c_ps_post, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/print-state",
                    headers=same_origin,
                    body=json.dumps({"item_key": "lesson:PHYS1:L01", "printed": True}).encode("utf-8"),
                )
                self.assertEqual(c_ps_post, 409)
                self.assertEqual(ps_file.read_bytes(), bad_ps_bytes)
            finally:
                server.shutdown()
                server.server_close()

    def test_invalid_audit_target_blocks_feedback_print_and_rebuild_before_state_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_target = base / "outside_audit.txt"
            outside_target.write_text("outside-untouched\n", encoding="utf-8")
            ws = build_synthetic_workspace(base / "ws")

            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            same_origin = {
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Seed valid feedback, print state, and initial snapshot HEAD.
                c1, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "scope": "course", "note": "Initial"}).encode("utf-8"),
                )
                self.assertEqual(c1, 200)
                c2, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/print-state",
                    headers=same_origin,
                    body=json.dumps({"item_key": "lesson:CALC1:CALC1-L01", "ready": True}).encode("utf-8"),
                )
                self.assertEqual(c2, 200)

                fb_file = ws / ".teachinghub" / "feedback.json"
                ps_file = ws / ".teachinghub" / "print_state.json"
                head_file = ws / ".teachinghub" / "runtime" / "SNAPSHOT_HEAD.json"
                audit_file = ws / ".teachinghub" / "audit_log.jsonl"

                before_fb = fb_file.read_bytes()
                before_ps = ps_file.read_bytes()
                before_head = head_file.read_bytes()

                # Add a new workspace file so a successful rebuild would otherwise create a new HEAD.
                (ws / "courses" / "Calc1" / "worksheets" / "New_After_Seed.md").write_text(
                    "Triggers new generation if rebuild runs", encoding="utf-8"
                )

                # Test both non-compliant audit targets: (1) symlink outside workspace, (2) directory.
                for mode in ("symlink", "directory"):
                    if audit_file.is_symlink() or audit_file.is_file():
                        audit_file.unlink()
                    elif audit_file.is_dir():
                        audit_file.rmdir()

                    if mode == "symlink":
                        if not _try_symlink(outside_target, audit_file):
                            continue
                    else:
                        audit_file.mkdir()

                    c_fb, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/feedback",
                        headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "scope": "course", "note": f"Blocked {mode}"}).encode("utf-8"),
                    )
                    self.assertEqual(c_fb, 403, f"expected 403 for feedback with {mode} audit target")
                    self.assertEqual(fb_file.read_bytes(), before_fb)

                    c_ps, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/print-state",
                        headers=same_origin,
                        body=json.dumps({"item_key": "lesson:CALC1:CALC1-L01", "printed": True}).encode("utf-8"),
                    )
                    self.assertEqual(c_ps, 403, f"expected 403 for print_state with {mode} audit target")
                    self.assertEqual(ps_file.read_bytes(), before_ps)

                    c_rb, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/rebuild",
                        headers=same_origin,
                        body=b"{}",
                    )
                    self.assertEqual(c_rb, 403, f"expected 403 for rebuild with {mode} audit target")
                    self.assertEqual(head_file.read_bytes(), before_head)
                    self.assertEqual(outside_target.read_text(encoding="utf-8"), "outside-untouched\n")
            finally:
                server.shutdown()
                server.server_close()

    def test_rebuild_audit_missing_readonly_state_dir_and_first_create_in_writable_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws")
            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            same_origin = {
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            state_dir = ws / ".teachinghub"
            runtime_dir = state_dir / "runtime"
            head_file = runtime_dir / "SNAPSHOT_HEAD.json"
            audit_file = state_dir / "audit_log.jsonl"
            self.assertFalse(audit_file.exists())
            before_head = head_file.read_bytes()
            before_gen_id = json.loads(before_head)["generation_id"]

            # Add a file so a successful rebuild would switch SNAPSHOT_HEAD.json.
            (ws / "courses" / "Calc1" / "worksheets" / "Added_For_Rebuild.md").write_text(
                "New file for rebuild check\n", encoding="utf-8"
            )

            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Audit log missing, .teachinghub read-only (0555), runtime/ writable (0755):
                # rebuild MUST fail closed (403) BEFORE switching SNAPSHOT_HEAD.json (POSIX non-root).
                if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
                    runtime_dir.chmod(0o755)
                    state_dir.chmod(0o555)
                    try:
                        c_ro, _, _ = _http_request(
                            port,
                            "POST",
                            "/api/rebuild",
                            headers=same_origin,
                            body=b"{}",
                        )
                        self.assertEqual(c_ro, 403)
                        self.assertEqual(head_file.read_bytes(), before_head)
                        self.assertFalse(audit_file.exists())
                    finally:
                        state_dir.chmod(0o755)

                # 2. Restoring writable .teachinghub (0755) allows first-time audit log creation
                # and completes rebuild, switching SNAPSHOT_HEAD.json and logging the audit record.
                c_ok, _, raw_ok = _http_request(
                    port,
                    "POST",
                    "/api/rebuild",
                    headers=same_origin,
                    body=b"{}",
                )
                self.assertEqual(c_ok, 200)
                new_gen_id = json.loads(raw_ok)["generation_id"]
                self.assertNotEqual(new_gen_id, before_gen_id)
                self.assertEqual(json.loads(head_file.read_bytes())["generation_id"], new_gen_id)
                self.assertTrue(audit_file.is_file())
                lines = [json.loads(ln) for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(lines), 1)
                self.assertEqual(lines[0]["action"], "snapshot.rebuild")
                self.assertEqual(lines[0]["details"]["generation_id"], new_gen_id)
            finally:
                try:
                    state_dir.chmod(0o755)
                except OSError:
                    pass
                server.shutdown()
                server.server_close()

    def test_cli_build_qa_doctor_and_non_loopback_serve_rejection(self) -> None:
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))

            p_build = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "build", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_build.returncode, 0, p_build.stderr)
            self.assertTrue(json.loads(p_build.stdout)["ok"])

            p_qa = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "qa", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_qa.returncode, 0, p_qa.stderr)
            self.assertTrue(json.loads(p_qa.stdout)["ok"])

            p_doc = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "doctor", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_doc.returncode, 0, p_doc.stderr)
            self.assertTrue(json.loads(p_doc.stdout)["snapshot_ready"])

            p_bad_serve = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "serve", "--workspace", str(ws), "--host", "0.0.0.0"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad_serve.returncode, 2)
            self.assertIn("loopback", p_bad_serve.stderr.lower())

    def test_slot_derived_print_and_feedback_do_not_carry_over_on_reschedule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            sched_path = ws / "schedules" / "calc1.csv"
            # Two slot_derived lessons (one rescheduled A->B, one untouched) + one explicit lesson.
            sched_path.write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                "CALC1-L01,2026-09-07,P1,08:30,09:20,Explicit Limits,lesson,1.1,\n"
                ",2026-09-08,P1,08:30,09:20,Limits Slot A,lesson,1.1,\n"
                ",2026-09-10,P2,10:00,10:50,Untouched Continuity,lesson,1.2,\n",
                encoding="utf-8",
            )
            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            same_origin = {
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                def get_slots() -> dict[tuple[str, str], dict]:
                    code, _, raw = _http_request(port, "GET", "/api/index")
                    self.assertEqual(code, 200)
                    data = json.loads(raw)
                    return {(s["course_id"], s["date"]): s for s in data["schedules"]}

                slots_a = get_slots()
                slot_a = slots_a[("CALC1", "2026-09-08")]
                slot_keep = slots_a[("CALC1", "2026-09-10")]
                slot_exp = slots_a[("CALC1", "2026-09-07")]
                sha_a = slot_a["lesson_content_sha256"]
                sha_keep = slot_keep["lesson_content_sha256"]
                key_a = f"lesson:CALC1:{slot_a['lesson_id']}#{sha_a}"
                key_keep = f"lesson:CALC1:{slot_keep['lesson_id']}#{sha_keep}"
                key_exp = "lesson:CALC1:CALC1-L01"

                # Record print state & feedback for A, untouched slot, explicit slot, and course-level feedback.
                for key in (key_a, key_keep, key_exp):
                    c_p, _, raw_p = _http_request(
                        port,
                        "POST",
                        "/api/print-state",
                        headers=same_origin,
                        body=json.dumps({"item_key": key, "ready": True, "printed": True}).encode("utf-8"),
                    )
                    self.assertEqual(c_p, 200, raw_p)

                c_fa, _, raw_fa = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": slot_a["lesson_id"],
                            "lesson_content_sha256": sha_a,
                            "note": "Old Limits note",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_fa, 200, raw_fa)
                fb_a_id = json.loads(raw_fa)["entry"]["id"]

                c_fk, _, raw_fk = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": slot_keep["lesson_id"],
                            "lesson_content_sha256": sha_keep,
                            "note": "Untouched note",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_fk, 200, raw_fk)

                c_fe, _, raw_fe = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": "CALC1-L01",
                            "note": "Explicit lesson note",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_fe, 200, raw_fe)

                c_fc, _, raw_fc = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {"course_id": "CALC1", "scope": "course", "note": "Course-wide note"}
                    ).encode("utf-8"),
                )
                self.assertEqual(c_fc, 200, raw_fc)

                # Explicit lesson print_state rejects #sha256 suffix (400).
                c_exp_bad, _, raw_exp_bad = _http_request(
                    port,
                    "POST",
                    "/api/print-state",
                    headers=same_origin,
                    body=json.dumps(
                        {"item_key": f"{key_exp}#{'0' * 64}", "ready": True}
                    ).encode("utf-8"),
                )
                self.assertEqual(c_exp_bad, 400, raw_exp_bad)

                # Reschedule 2026-09-08 P1 from Limits A -> Derivatives B and rename explicit lesson.
                sched_path.write_text(
                    "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                    "CALC1-L01,2026-09-07,P1,08:30,09:20,Explicit Limits Revised,lesson,1.1,\n"
                    ",2026-09-08,P1,08:30,09:20,Derivatives Slot B,lesson,2.1,\n"
                    ",2026-09-10,P2,10:00,10:50,Untouched Continuity,lesson,1.2,\n",
                    encoding="utf-8",
                )
                c_rb, _, raw_rb = _http_request(
                    port, "POST", "/api/rebuild", headers=same_origin, body=b"{}"
                )
                self.assertEqual(c_rb, 200, raw_rb)

                slots_b = get_slots()
                slot_b = slots_b[("CALC1", "2026-09-08")]
                sha_b = slot_b["lesson_content_sha256"]
                self.assertEqual(slot_b["lesson_id"], slot_a["lesson_id"])
                self.assertNotEqual(sha_b, sha_a)
                key_b = f"lesson:CALC1:{slot_b['lesson_id']}#{sha_b}"

                # /api/operations preserves A's print record and feedback with sha_a; B has no print record.
                c_ops, _, raw_ops = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_ops, 200, raw_ops)
                ops = json.loads(raw_ops)["operations"]
                self.assertIn(key_a, ops["print_state"])
                self.assertTrue(ops["print_state"][key_a]["ready"])
                self.assertTrue(ops["print_state"][key_a]["printed"])
                self.assertEqual(ops["print_state"][key_a]["lesson_content_sha256"], sha_a)
                self.assertNotIn(key_b, ops["print_state"])
                # Untouched slot and explicit slot persist normally.
                self.assertIn(key_keep, ops["print_state"])
                self.assertEqual(ops["print_state"][key_keep]["lesson_content_sha256"], sha_keep)
                self.assertIn(key_exp, ops["print_state"])

                old_fb = next(e for e in ops["feedback"] if e["id"] == fb_a_id)
                self.assertEqual(old_fb["lesson_content_sha256"], sha_a)
                self.assertEqual(old_fb["note"], "Old Limits note")
                self.assertTrue(
                    any(e["scope"] == "course" and e["note"] == "Course-wide note" for e in ops["feedback"])
                )

                # Posting with stale key / legacy bare key / stale sha / missing sha -> 409 STALE_SLOT_CONTENT_DRIFT.
                for stale_key in (key_a, f"lesson:CALC1:{slot_b['lesson_id']}"):
                    c_st, _, raw_st = _http_request(
                        port,
                        "POST",
                        "/api/print-state",
                        headers=same_origin,
                        body=json.dumps({"item_key": stale_key, "ready": False}).encode("utf-8"),
                    )
                    self.assertEqual(c_st, 409, raw_st)
                    self.assertIn("STALE_SLOT_CONTENT_DRIFT", raw_st.decode("utf-8"))

                for stale_sha in (sha_a, None):
                    payload_fb = {
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": slot_b["lesson_id"],
                        "note": "Should be rejected",
                    }
                    if stale_sha is not None:
                        payload_fb["lesson_content_sha256"] = stale_sha
                    c_st_fb, _, raw_st_fb = _http_request(
                        port,
                        "POST",
                        "/api/feedback",
                        headers=same_origin,
                        body=json.dumps(payload_fb).encode("utf-8"),
                    )
                    self.assertEqual(c_st_fb, 409, raw_st_fb)
                    self.assertIn("STALE_SLOT_CONTENT_DRIFT", raw_st_fb.decode("utf-8"))

                # Posting with unknown lesson -> 409 UNKNOWN_LESSON.
                c_unk, _, raw_unk = _http_request(
                    port,
                    "POST",
                    "/api/print-state",
                    headers=same_origin,
                    body=json.dumps({"item_key": "lesson:CALC1:NOPE", "ready": True}).encode("utf-8"),
                )
                self.assertEqual(c_unk, 409, raw_unk)
                self.assertIn("UNKNOWN_LESSON", raw_unk.decode("utf-8"))

                # Posting for B with sha_b succeeds and leaves A intact.
                c_bp, _, raw_bp = _http_request(
                    port,
                    "POST",
                    "/api/print-state",
                    headers=same_origin,
                    body=json.dumps({"item_key": key_b, "ready": True, "printed": False}).encode("utf-8"),
                )
                self.assertEqual(c_bp, 200, raw_bp)
                c_bf, _, raw_bf = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": slot_b["lesson_id"],
                            "lesson_content_sha256": sha_b,
                            "note": "New Derivatives note",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_bf, 200, raw_bf)
                fb_b_id = json.loads(raw_bf)["entry"]["id"]

                # Updating old feedback A by entry_id WITHOUT lesson_content_sha256 MUST fail closed (409)
                # and preserve A's original status and sha_a (strictly read-only historical record).
                c_upd_old, _, raw_upd_old = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_a_id,
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": slot_a["lesson_id"],
                            "status": "addressed",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_upd_old, 409, raw_upd_old)
                self.assertIn("STALE_SLOT_CONTENT_DRIFT", raw_upd_old.decode("utf-8"))

                # Updating current feedback B WITH sha_b succeeds and preserves sha_b.
                c_upd_b, _, raw_upd_b = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_b_id,
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": slot_b["lesson_id"],
                            "lesson_content_sha256": sha_b,
                            "status": "addressed",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_upd_b, 200, raw_upd_b)
                updated_b = json.loads(raw_upd_b)["entry"]
                self.assertEqual(updated_b["status"], "addressed")
                self.assertEqual(updated_b["lesson_content_sha256"], sha_b)

                # Verify A and B coexist without overwriting each other and historical A stayed untouched.
                _, _, raw_ops2 = _http_request(port, "GET", "/api/operations")
                ops2 = json.loads(raw_ops2)["operations"]
                self.assertTrue(ops2["print_state"][key_a]["printed"])
                self.assertFalse(ops2["print_state"][key_b]["printed"])
                self.assertEqual(ops2["print_state"][key_b]["lesson_content_sha256"], sha_b)
                fb_a_after = next(e for e in ops2["feedback"] if e["id"] == fb_a_id)
                self.assertEqual(fb_a_after["status"], "open")
                self.assertEqual(fb_a_after["lesson_content_sha256"], sha_a)

                # Invalid lesson_content_sha256 in ledgers fails closed (409).
                ps_file = ws / ".teachinghub" / "print_state.json"
                bad_ps = json.dumps(
                    {
                        "schema_version": "teachinghub-print-state-1",
                        "items": {key_exp: {"ready": True, "lesson_content_sha256": "not-a-sha"}},
                    }
                ).encode("utf-8")
                ps_file.write_bytes(bad_ps)
                c_bad_ps, _, _ = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_bad_ps, 409)
                self.assertEqual(ps_file.read_bytes(), bad_ps)

                ps_file.unlink()
                fb_file = ws / ".teachinghub" / "feedback.json"
                bad_fb = json.dumps(
                    {
                        "schema_version": "teachinghub-feedback-1",
                        "entries": [
                            {
                                "id": "fb-badsha",
                                "scope": "lesson",
                                "course_id": "CALC1",
                                "lesson_id": "CALC1-L01",
                                "status": "open",
                                "note": "bad",
                                "lesson_content_sha256": "XYZ",
                            }
                        ],
                    }
                ).encode("utf-8")
                fb_file.write_bytes(bad_fb)
                c_bad_fb, _, _ = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_bad_fb, 409)
                self.assertEqual(fb_file.read_bytes(), bad_fb)
            finally:
                server.shutdown()
                server.server_close()

    def test_local_file_actions_disabled_by_default_and_strictly_bounded_when_enabled(self) -> None:
        # 1. Invalid non-boolean server.allow_local_file_actions fails closed.
        with tempfile.TemporaryDirectory() as tmp:
            ws_bad = build_synthetic_workspace(
                Path(tmp),
                extra_config={"server": {"host": "127.0.0.1", "port": 0, "allow_local_file_actions": "yes"}},
            )
            with self.assertRaises(ConfigError):
                load_config(ws_bad)

        # 2. Default config (allow_local_file_actions omitted) -> disabled (403) and launcher never called.
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_default")
            server = create_server(ws, port=0)
            launched: list[tuple[str, Path]] = []
            server.local_file_launcher = lambda action, target: launched.append((action, target))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                valid_headers = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_idx, _, raw_idx = _http_request(port, "GET", "/api/index")
                self.assertEqual(c_idx, 200)
                idx_payload = json.loads(raw_idx)
                self.assertFalse(idx_payload["capabilities"]["allow_local_file_actions"])
                first_pdf = next(m["rel"] for m in idx_payload["materials"] if m["ext"] == "pdf")

                for ep in ("/api/open", "/api/reveal"):
                    code, _, raw = _http_request(
                        port, "POST", ep, headers=valid_headers, body=json.dumps({"rel": first_pdf}).encode("utf-8")
                    )
                    self.assertEqual(code, 403, raw)
                    self.assertEqual(json.loads(raw)["reason_code"], "LOCAL_FILE_ACTIONS_DISABLED")
                self.assertEqual(launched, [])
            finally:
                server.shutdown()
                server.server_close()

        # 3. Explicitly enabled -> enforces CSRF, indexed-only, containment, no-symlink, safe-ext for open, and audit.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(
                base / "ws_enabled",
                extra_config={"server": {"host": "127.0.0.1", "port": 0, "allow_local_file_actions": True}},
            )
            outside = base / "outside_secret.pdf"
            outside.write_bytes(b"%PDF-1.4\n%%EOF\n")
            script_file = ws / "courses" / "Calc1" / "worksheets" / "unsafe_helper.sh"
            script_file.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            unindexed_file = ws / "schedules" / "calc1.csv"
            self.assertTrue(unindexed_file.is_file())

            server = create_server(ws, port=0)
            launched2: list[tuple[str, Path]] = []
            server.local_file_launcher = lambda action, target: launched2.append((action, target))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                valid_headers = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_idx, _, raw_idx = _http_request(port, "GET", "/api/index")
                self.assertEqual(c_idx, 200)
                idx_payload = json.loads(raw_idx)
                self.assertTrue(idx_payload["capabilities"]["allow_local_file_actions"])
                first_pdf = next(m["rel"] for m in idx_payload["materials"] if m["ext"] == "pdf")

                # Missing CSRF rejected before action.
                c_csrf, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/open",
                    headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"},
                    body=json.dumps({"rel": first_pdf}).encode("utf-8"),
                )
                self.assertEqual(c_csrf, 403)

                # Traversal, hidden, config, and unindexed paths rejected.
                for bad_rel in ("../outside_secret.pdf", "teachinghub.json", ".teachinghub/feedback.json", "schedules/calc1.csv", ""):
                    c_bad, _, _ = _http_request(
                        port,
                        "POST",
                        "/api/open",
                        headers=valid_headers,
                        body=json.dumps({"rel": bad_rel}).encode("utf-8"),
                    )
                    self.assertEqual(c_bad, 403, f"expected 403 for {bad_rel}")

                # Indexed non-document script (.sh) rejected for /api/open (never executes scripts!).
                c_sh_open, _, raw_sh = _http_request(
                    port,
                    "POST",
                    "/api/open",
                    headers=valid_headers,
                    body=json.dumps({"rel": "courses/Calc1/worksheets/unsafe_helper.sh"}).encode("utf-8"),
                )
                self.assertEqual(c_sh_open, 403, raw_sh)
                self.assertEqual(json.loads(raw_sh)["reason_code"], "UNSAFE_FILE_TYPE_FOR_LOCAL_OPEN")
                self.assertEqual(launched2, [])

                # Symlink swap after snapshot build rejected fail-closed.
                pdf_path = ws / first_pdf
                pdf_bytes = pdf_path.read_bytes()
                pdf_path.unlink()
                if _try_symlink(outside, pdf_path):
                    c_sym, _, raw_sym = _http_request(
                        port,
                        "POST",
                        "/api/open",
                        headers=valid_headers,
                        body=json.dumps({"rel": first_pdf}).encode("utf-8"),
                    )
                    self.assertEqual(c_sym, 403, raw_sym)
                    self.assertEqual(json.loads(raw_sym)["reason_code"], "PATH_SECURITY_VIOLATION")
                    pdf_path.unlink()
                pdf_path.write_bytes(pdf_bytes)

                # Valid indexed PDF succeeds for both open & reveal and appends audit log.
                c_open, _, raw_open = _http_request(
                    port,
                    "POST",
                    "/api/open",
                    headers=valid_headers,
                    body=json.dumps({"rel": first_pdf}).encode("utf-8"),
                )
                self.assertEqual(c_open, 200, raw_open)
                c_rev, _, raw_rev = _http_request(
                    port,
                    "POST",
                    "/api/reveal",
                    headers=valid_headers,
                    body=json.dumps({"rel": first_pdf}).encode("utf-8"),
                )
                self.assertEqual(c_rev, 200, raw_rev)
                self.assertEqual(len(launched2), 2)
                self.assertEqual(launched2[0][0], "open")
                self.assertEqual(launched2[1][0], "reveal")
                self.assertEqual(launched2[0][1], pdf_path.resolve())
                audit_lines = (ws / ".teachinghub" / "audit_log.jsonl").read_text(encoding="utf-8")
                self.assertIn('"action": "file.open"', audit_lines)
                self.assertIn('"action": "file.reveal"', audit_lines)
            finally:
                server.shutdown()
                server.server_close()

    def test_feedback_extended_metadata_and_run_quality_gate_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(
                Path(tmp),
                extra_config={"qa": {"hooks": ["scripts/untrusted_hook.sh"]}},
            )
            server = create_server(ws, port=0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                valid_headers = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # Create course feedback with category, priority, title, note.
                c_create, _, raw_create = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=valid_headers,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "course",
                            "status": "open",
                            "category": "assessment",
                            "priority": "high",
                            "title": "Round decimals consistently",
                            "note": "Keep 3 decimal places in rubric answers",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_create, 200, raw_create)
                entry = json.loads(raw_create)["entry"]
                self.assertEqual(entry["category"], "assessment")
                self.assertEqual(entry["priority"], "high")
                self.assertEqual(entry["title"], "Round decimals consistently")

                # Invalid category rejected 400.
                c_bad_cat, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=valid_headers,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "course",
                            "category": "unknown_cat",
                            "note": "bad",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_bad_cat, 400)

                # Mark addressed with addressed_by evidence, then reopen clears addressed_by.
                c_addr, _, raw_addr = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=valid_headers,
                    body=json.dumps(
                        {
                            "id": entry["id"],
                            "course_id": "CALC1",
                            "scope": "course",
                            "status": "addressed",
                            "addressed_by": "courses/Calc1/worksheets/U1_v2.pdf",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_addr, 200, raw_addr)
                self.assertEqual(json.loads(raw_addr)["entry"]["addressed_by"], "courses/Calc1/worksheets/U1_v2.pdf")

                c_reopen, _, raw_reopen = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=valid_headers,
                    body=json.dumps(
                        {
                            "id": entry["id"],
                            "course_id": "CALC1",
                            "scope": "course",
                            "status": "open",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_reopen, 200, raw_reopen)
                self.assertNotIn("addressed_by", json.loads(raw_reopen)["entry"])

                # /api/run-quality-gate alias runs built-in QA and blocks workspace hooks.
                c_qa, _, raw_qa = _http_request(port, "POST", "/api/run-quality-gate", headers=valid_headers, body=b"{}")
                self.assertEqual(c_qa, 200, raw_qa)
                qa_body = json.loads(raw_qa)
                self.assertTrue(qa_body["ok"])
                self.assertEqual(qa_body["qa"]["schema_version"], "teachinghub-qa-report-1")
                self.assertEqual(len(qa_body["qa"]["blocked_workspace_hooks"]), 1)
                self.assertFalse(qa_body["qa"]["blocked_workspace_hooks"][0]["executed"])

                # /api/stale includes compatibility flags.
                c_stale, _, raw_stale = _http_request(port, "GET", "/api/stale")
                self.assertEqual(c_stale, 200)
                stale_body = json.loads(raw_stale)
                self.assertIn("files_stale", stale_body)
                self.assertEqual(stale_body["authority_stale"], False)
            finally:
                server.shutdown()
                server.server_close()

    def test_feedback_status_update_enforces_slot_fingerprint_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            sched_path = ws / "schedules" / "calc1.csv"
            sched_path.write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                ",2026-09-09,P1,08:30,09:20,Limits Review,quiz,1.1,Original slot\n",
                encoding="utf-8",
            )
            server = create_server(ws, port=0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                same_origin = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                _, _, raw_idx1 = _http_request(port, "GET", "/api/index")
                slot_a = next(s for s in json.loads(raw_idx1)["schedules"] if s["course_id"] == "CALC1")
                sha_a = slot_a["lesson_content_sha256"]
                lid = slot_a["lesson_id"]

                # Create 2 lesson entries on Limits (one open, one addressed with evidence) + 1 course entry.
                c1, _, r1 = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": lid,
                            "lesson_content_sha256": sha_a,
                            "note": "Limits open feedback",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c1, 200, r1)
                fb_open_id = json.loads(r1)["entry"]["id"]

                c2, _, r2 = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": lid,
                            "lesson_content_sha256": sha_a,
                            "note": "Limits already addressed feedback",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c2, 200, r2)
                fb_addr_id = json.loads(r2)["entry"]["id"]
                c2u, _, r2u = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_addr_id,
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": lid,
                            "status": "addressed",
                            "addressed_by": "orig_limits_ev.pdf",
                            "lesson_content_sha256": sha_a,
                            "expected_lesson_id_source": "slot_derived",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c2u, 200, r2u)

                c3, _, r3 = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "course",
                            "note": "Course-level rule",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c3, 200, r3)
                fb_course_id = json.loads(r3)["entry"]["id"]

                # Reschedule same slot from Limits -> Continuity and rebuild.
                sched_path.write_text(
                    "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                    ",2026-09-09,P1,08:30,09:20,Continuity Review,quiz,1.2,Updated slot\n",
                    encoding="utf-8",
                )
                c_rb, _, r_rb = _http_request(port, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_rb, 200, r_rb)
                _, _, raw_idx2 = _http_request(port, "GET", "/api/index")
                slot_b = next(s for s in json.loads(raw_idx2)["schedules"] if s["course_id"] == "CALC1")
                sha_b = slot_b["lesson_content_sha256"]
                self.assertNotEqual(sha_a, sha_b)

                # Stale modal & omitted-field updates (declined, addressed+evidence, reopen) with sha_a, null sha,
                # omitted fingerprint fields (Prep & QA / Classic legacy calls), or even sha_b against old entry -> ALL 409!
                stale_attempts = [
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "declined",
                        "lesson_content_sha256": sha_a,
                        "expected_lesson_id_source": "slot_derived",
                    },
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "declined",
                    },
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "addressed",
                        "addressed_by": "bad_stale_ev.pdf",
                        "lesson_content_sha256": sha_a,
                        "expected_lesson_id_source": "slot_derived",
                    },
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "addressed",
                        "addressed_by": "bad_omitted_sha_ev.pdf",
                    },
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "declined",
                        "lesson_content_sha256": None,
                        "expected_lesson_id_source": "slot_derived",
                    },
                    {
                        "id": fb_open_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "declined",
                        "lesson_content_sha256": sha_b,
                        "expected_lesson_id_source": "slot_derived",
                    },
                    {
                        "id": fb_addr_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "open",
                        "lesson_content_sha256": sha_a,
                        "expected_lesson_id_source": "slot_derived",
                    },
                    {
                        "id": fb_addr_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "open",
                    },
                    {
                        "id": fb_addr_id,
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "open",
                        "lesson_content_sha256": sha_b,
                        "expected_lesson_id_source": "slot_derived",
                    },
                ]
                for payload in stale_attempts:
                    c_st, _, raw_st = _http_request(
                        port, "POST", "/api/feedback", headers=same_origin, body=json.dumps(payload).encode("utf-8")
                    )
                    self.assertEqual(c_st, 409, f"Expected 409 for {payload}, got {c_st}: {raw_st}")
                    self.assertIn("STALE_SLOT_CONTENT_DRIFT", raw_st.decode("utf-8"))

                # Direct OperationsStore update omitting lesson_content_sha256 on a fingerprinted entry also fails closed.
                from teachinghub.operations import OperationsConflictError

                with self.assertRaises(OperationsConflictError):
                    server.operations.upsert_feedback(
                        course_id="CALC1",
                        scope="lesson",
                        lesson_id=lid,
                        entry_id=fb_addr_id,
                        status="open",
                        lesson_content_sha256=None,
                    )

                # Legacy sha-less lesson entry on a slot_derived slot is also historical read-only (409 even with sha_b).
                fb_ledger_path = ws / ".teachinghub" / "feedback.json"
                raw_fb_ledger = json.loads(fb_ledger_path.read_text(encoding="utf-8"))
                raw_fb_ledger["entries"].append(
                    {
                        "id": "fb-legacy-nosha",
                        "scope": "lesson",
                        "course_id": "CALC1",
                        "lesson_id": lid,
                        "status": "open",
                        "misconception": "Legacy no-sha entry",
                        "material_action": "",
                        "note": "",
                        "created_at": "2026-09-08T00:00:00Z",
                        "updated_at": "2026-09-08T00:00:00Z",
                    }
                )
                fb_ledger_path.write_text(json.dumps(raw_fb_ledger, indent=2), encoding="utf-8")
                for legacy_payload in (
                    {"id": "fb-legacy-nosha", "course_id": "CALC1", "scope": "lesson", "lesson_id": lid, "status": "declined"},
                    {
                        "id": "fb-legacy-nosha",
                        "course_id": "CALC1",
                        "scope": "lesson",
                        "lesson_id": lid,
                        "status": "declined",
                        "lesson_content_sha256": sha_b,
                    },
                ):
                    c_leg, _, raw_leg = _http_request(
                        port, "POST", "/api/feedback", headers=same_origin, body=json.dumps(legacy_payload).encode("utf-8")
                    )
                    self.assertEqual(c_leg, 409, raw_leg)
                    self.assertIn("STALE_SLOT_CONTENT_DRIFT", raw_leg.decode("utf-8"))

                # Deleted / unknown lesson update -> 409 UNKNOWN_LESSON even when sha is omitted.
                c_del, _, raw_del = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_open_id,
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": "CALC1@2099-01-01@P9",
                            "status": "declined",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_del, 409, raw_del)
                self.assertIn("UNKNOWN_LESSON", raw_del.decode("utf-8"))

                # Scope mismatch bypass attempt rejected 400.
                c_scope, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {"id": fb_open_id, "course_id": "CALC1", "scope": "course", "status": "declined"}
                    ).encode("utf-8"),
                )
                self.assertEqual(c_scope, 400)

                # Verify historical entries remained completely untouched (status & addressed_by).
                _, _, raw_ops = _http_request(port, "GET", "/api/operations")
                entries_by_id = {e["id"]: e for e in json.loads(raw_ops)["operations"]["feedback"]}
                self.assertEqual(entries_by_id[fb_open_id]["status"], "open")
                self.assertNotIn("addressed_by", entries_by_id[fb_open_id])
                self.assertEqual(entries_by_id[fb_addr_id]["status"], "addressed")
                self.assertEqual(entries_by_id[fb_addr_id]["addressed_by"], "orig_limits_ev.pdf")

                # New Continuity lesson feedback & course-level feedback update normally.
                c_new, _, r_new = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": lid,
                            "lesson_content_sha256": sha_b,
                            "note": "Continuity feedback",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_new, 200, r_new)
                fb_new_id = json.loads(r_new)["entry"]["id"]

                c_new_u, _, r_new_u = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_new_id,
                            "course_id": "CALC1",
                            "scope": "lesson",
                            "lesson_id": lid,
                            "status": "addressed",
                            "addressed_by": "continuity_v2.pdf",
                            "lesson_content_sha256": sha_b,
                            "expected_lesson_id_source": "slot_derived",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_new_u, 200, r_new_u)
                self.assertEqual(json.loads(r_new_u)["entry"]["addressed_by"], "continuity_v2.pdf")

                c_course_u, _, r_course_u = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "id": fb_course_id,
                            "course_id": "CALC1",
                            "scope": "course",
                            "status": "addressed",
                            "addressed_by": "course_rule_updated",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_course_u, 200, r_course_u)
                self.assertEqual(json.loads(r_course_u)["entry"]["status"], "addressed")
            finally:
                server.shutdown()
                server.server_close()

    def test_two_server_processes_concurrent_feedback_and_print_preserve_all_records(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)

        def _start_serve_proc(ws_dir: Path) -> tuple[subprocess.Popen[str], int]:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-m", "teachinghub", "serve", "--workspace", str(ws_dir), "--port", "0"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert proc.stdout is not None
            banner = proc.stdout.readline()
            m = re.search(r"http://127\.0\.0\.1:(\d+)/", banner)
            if not m:
                err = proc.stderr.read() if proc.stderr else ""
                proc.kill()
                proc.wait(timeout=5)
                raise AssertionError(f"failed to parse serve banner {banner!r} stderr={err!r}")
            return proc, int(m.group(1))

        def _stop_proc(proc: subprocess.Popen[str]) -> None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_dual_servers")
            proc_a, port_a = _start_serve_proc(ws)
            proc_b, port_b = _start_serve_proc(ws)
            try:
                hdr_a = {
                    "Host": f"127.0.0.1:{port_a}",
                    "Origin": f"http://127.0.0.1:{port_a}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                hdr_b = {
                    "Host": f"127.0.0.1:{port_b}",
                    "Origin": f"http://127.0.0.1:{port_b}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }

                # 1. Deterministic cross-process serialization on feedback.json:
                # Child holds feedback lock, signals LOCKED, sleeps 0.25s, writes a distinct entry;
                # Server A concurrently posts a second entry and MUST block & preserve both!
                fb_holder = (
                    "import sys, time\n"
                    "from pathlib import Path\n"
                    "from teachinghub.operations import FEEDBACK_REL, OperationsStore\n"
                    "from teachinghub.paths import workspace_file_lock\n"
                    "ws = Path(sys.argv[1])\n"
                    "with workspace_file_lock(ws, FEEDBACK_REL):\n"
                    "    sys.stdout.write('LOCKED\\n'); sys.stdout.flush()\n"
                    "    time.sleep(0.25)\n"
                    "    OperationsStore(ws).upsert_feedback(course_id='CALC1', scope='course', note='child-fb-lock')\n"
                )
                p_fb = subprocess.Popen(
                    [sys.executable, "-B", "-c", fb_holder, str(ws)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert p_fb.stdout is not None
                    self.assertEqual(p_fb.stdout.readline().strip(), "LOCKED")
                    # Separate per-ledger lock proof: holding feedback.json lock does NOT block print_state.json!
                    t_ps = time.monotonic()
                    c_ps_ind, _, raw_ps_ind = _http_request(
                        port_b,
                        "POST",
                        "/api/print-state",
                        headers=hdr_b,
                        body=json.dumps({"item_key": "independent-print-check", "printed": True}).encode("utf-8"),
                    )
                    self.assertEqual(c_ps_ind, 200, raw_ps_ind)
                    self.assertLess(time.monotonic() - t_ps, 0.20, "feedback lock must not serialize print_state writes")

                    t0 = time.monotonic()
                    c_fb_a, _, raw_fb_a = _http_request(
                        port_a,
                        "POST",
                        "/api/feedback",
                        headers=hdr_a,
                        body=json.dumps({"course_id": "PHYS1", "scope": "course", "note": "serverA-fb-after-lock"}).encode("utf-8"),
                    )
                    fb_wait = time.monotonic() - t0
                    _, fb_err = p_fb.communicate(timeout=10)
                    self.assertEqual(p_fb.returncode, 0, fb_err)
                finally:
                    if p_fb.poll() is None:
                        p_fb.kill()
                        p_fb.wait(timeout=5)
                self.assertEqual(c_fb_a, 200, raw_fb_a)
                self.assertGreaterEqual(fb_wait, 0.15)

                # 2. Deterministic cross-process serialization on print_state.json:
                ps_holder = (
                    "import sys, time\n"
                    "from pathlib import Path\n"
                    "from teachinghub.operations import PRINT_STATE_REL, OperationsStore\n"
                    "from teachinghub.paths import workspace_file_lock\n"
                    "ws = Path(sys.argv[1])\n"
                    "with workspace_file_lock(ws, PRINT_STATE_REL):\n"
                    "    sys.stdout.write('LOCKED\\n'); sys.stdout.flush()\n"
                    "    time.sleep(0.25)\n"
                    "    OperationsStore(ws).set_print_state(item_key='child-ps-lock', printed=True, copies=12)\n"
                )
                p_ps = subprocess.Popen(
                    [sys.executable, "-B", "-c", ps_holder, str(ws)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert p_ps.stdout is not None
                    self.assertEqual(p_ps.stdout.readline().strip(), "LOCKED")
                    t0 = time.monotonic()
                    c_ps_b, _, raw_ps_b = _http_request(
                        port_b,
                        "POST",
                        "/api/print-state",
                        headers=hdr_b,
                        body=json.dumps({"item_key": "serverB-ps-after-lock", "printed": True, "copies": 24}).encode("utf-8"),
                    )
                    ps_wait = time.monotonic() - t0
                    _, ps_err = p_ps.communicate(timeout=10)
                    self.assertEqual(p_ps.returncode, 0, ps_err)
                finally:
                    if p_ps.poll() is None:
                        p_ps.kill()
                        p_ps.wait(timeout=5)
                self.assertEqual(c_ps_b, 200, raw_ps_b)
                self.assertGreaterEqual(ps_wait, 0.15)

                # 3. Interleaved dual-server parallel writes (3 rounds each for feedback & print_state):
                expected_fb_notes = {"child-fb-lock", "serverA-fb-after-lock"}
                expected_ps_keys = {"independent-print-check", "child-ps-lock", "serverB-ps-after-lock"}
                for rnd in range(3):
                    barrier_fb = threading.Barrier(2)
                    fb_results: list[tuple[int, bytes]] = []

                    def _post_fb(port: int, hdr: dict[str, str], course: str, note: str) -> None:
                        barrier_fb.wait(timeout=5)
                        code, _, raw = _http_request(
                            port,
                            "POST",
                            "/api/feedback",
                            headers=hdr,
                            body=json.dumps({"course_id": course, "scope": "course", "note": note}).encode("utf-8"),
                        )
                        fb_results.append((code, raw))

                    note_a, note_b = f"dual-srvA-fb-r{rnd}", f"dual-srvB-fb-r{rnd}"
                    expected_fb_notes.update({note_a, note_b})
                    ta = threading.Thread(target=_post_fb, args=(port_a, hdr_a, "CALC1", note_a))
                    tb = threading.Thread(target=_post_fb, args=(port_b, hdr_b, "PHYS1", note_b))
                    ta.start(); tb.start(); ta.join(timeout=10); tb.join(timeout=10)
                    self.assertEqual(len(fb_results), 2)
                    for code, raw in fb_results:
                        self.assertEqual(code, 200, raw)

                    barrier_ps = threading.Barrier(2)
                    ps_results: list[tuple[int, bytes]] = []

                    def _post_ps(port: int, hdr: dict[str, str], item_key: str, copies: int) -> None:
                        barrier_ps.wait(timeout=5)
                        code, _, raw = _http_request(
                            port,
                            "POST",
                            "/api/print-state",
                            headers=hdr,
                            body=json.dumps({"item_key": item_key, "printed": True, "copies": copies}).encode("utf-8"),
                        )
                        ps_results.append((code, raw))

                    key_a, key_b = f"dual-srvA-ps-r{rnd}", f"dual-srvB-ps-r{rnd}"
                    expected_ps_keys.update({key_a, key_b})
                    pa = threading.Thread(target=_post_ps, args=(port_a, hdr_a, key_a, 10 + rnd))
                    pb = threading.Thread(target=_post_ps, args=(port_b, hdr_b, key_b, 20 + rnd))
                    pa.start(); pb.start(); pa.join(timeout=10); pb.join(timeout=10)
                    self.assertEqual(len(ps_results), 2)
                    for code, raw in ps_results:
                        self.assertEqual(code, 200, raw)

                # 4. Verify via a THIRD independent OperationsStore reader that ALL records survived.
                reader = OperationsStore(ws)
                read_fb_notes = {e["note"] for e in reader.list_feedback()}
                read_ps_keys = set(reader.get_print_state()["items"].keys())
                self.assertTrue(expected_fb_notes.issubset(read_fb_notes), f"missing fb: {expected_fb_notes - read_fb_notes}")
                self.assertTrue(expected_ps_keys.issubset(read_ps_keys), f"missing ps: {expected_ps_keys - read_ps_keys}")
                # Verify per-ledger distinct lock files and intact audit JSONL.
                self.assertTrue((ws / ".teachinghub" / ".feedback.json.lock").is_file())
                self.assertTrue((ws / ".teachinghub" / ".print_state.json.lock").is_file())
                audit_lines = (ws / ".teachinghub" / "audit_log.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertGreaterEqual(len(audit_lines), len(expected_fb_notes) + len(expected_ps_keys))
                for line in audit_lines:
                    parsed = json.loads(line)
                    self.assertIn("action", parsed)
            finally:
                _stop_proc(proc_a)
                _stop_proc(proc_b)

    def test_config_only_edit_reports_stale_until_rebuild_and_corrupt_config_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_config_stale")
            server = create_server(ws, port=0, auto_build=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                same_origin = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # Initially fresh.
                c0, _, r0 = _http_request(port, "GET", "/api/stale")
                self.assertEqual(c0, 200)
                st0 = json.loads(r0)
                self.assertFalse(st0["stale"])
                self.assertFalse(st0["config_stale"])
                self.assertFalse(st0["files_stale"])
                self.assertFalse(st0["authority_stale"])
                self.assertIsNone(st0["config_error"])

                c_op0, _, r_op0 = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_op0, 200)
                self.assertFalse(json.loads(r_op0)["stale"])

                # Edit ONLY teachinghub.json (rename first course), leaving all schedules & materials untouched.
                cfg_path = ws / "teachinghub.json"
                raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                orig_name = raw_cfg["courses"][0]["name"]
                raw_cfg["courses"][0]["name"] = "Renamed Calculus Course"
                cfg_path.write_text(json.dumps(raw_cfg, indent=2), encoding="utf-8")

                # /api/index still serves the indexed course name (does NOT auto-apply unbuilt config).
                _, _, idx_before = _http_request(port, "GET", "/api/index")
                self.assertEqual(json.loads(idx_before)["courses"][0]["name"], orig_name)

                # Both /api/stale and /api/operations MUST immediately flag stale + config_stale.
                c1, _, r1 = _http_request(port, "GET", "/api/stale")
                self.assertEqual(c1, 200)
                st1 = json.loads(r1)
                self.assertTrue(st1["stale"])
                self.assertTrue(st1["config_stale"])
                self.assertTrue(st1["authority_stale"])
                self.assertFalse(st1["files_stale"])
                self.assertIsNone(st1["config_error"])

                c_op1, _, r_op1 = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_op1, 200)
                op1 = json.loads(r_op1)
                self.assertTrue(op1["stale"])
                self.assertTrue(op1["config_stale"])

                # Corrupt teachinghub.json on disk -> MUST fail closed (never report stale=False!).
                valid_renamed = cfg_path.read_text(encoding="utf-8")
                cfg_path.write_text("{corrupt config json", encoding="utf-8")
                c_err, _, r_err = _http_request(port, "GET", "/api/stale")
                self.assertEqual(c_err, 200)
                st_err = json.loads(r_err)
                self.assertTrue(st_err["stale"])
                self.assertTrue(st_err["config_stale"])
                self.assertTrue(st_err["authority_stale"])
                self.assertTrue(st_err["config_error"])
                self.assertIsNone(st_err["now"])

                c_op_err, _, r_op_err = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_op_err, 200)
                op_err = json.loads(r_op_err)
                self.assertTrue(op_err["stale"])
                self.assertTrue(op_err["config_error"])

                # Restore valid renamed config and explicitly rebuild -> new name appears and stale clears.
                cfg_path.write_text(valid_renamed, encoding="utf-8")
                c_rb, _, r_rb = _http_request(port, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_rb, 200, r_rb)

                _, _, idx_after = _http_request(port, "GET", "/api/index")
                self.assertEqual(json.loads(idx_after)["courses"][0]["name"], "Renamed Calculus Course")

                c2, _, r2 = _http_request(port, "GET", "/api/stale")
                self.assertEqual(c2, 200)
                st2 = json.loads(r2)
                self.assertFalse(st2["stale"])
                self.assertFalse(st2["config_stale"])
                self.assertFalse(st2["files_stale"])
                self.assertFalse(st2["authority_stale"])
                self.assertIsNone(st2["config_error"])

                c_op2, _, r_op2 = _http_request(port, "GET", "/api/operations")
                self.assertEqual(c_op2, 200)
                self.assertFalse(json.loads(r_op2)["stale"])
            finally:
                server.shutdown()
                server.server_close()

    def test_existing_writable_audit_log_with_uncreatable_audit_lock_blocks_all_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_audit_lock_fail")
            calc_rel = "courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf"
            server = create_server(ws, port=0, stage_port=0, auto_build=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                same_origin = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # Seed existing writable ledgers, ledger locks, and audit_log.jsonl.
                self.assertEqual(
                    _http_request(
                        port, "POST", "/api/feedback", headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "scope": "course", "note": "seed-fb"}).encode("utf-8"),
                    )[0],
                    200,
                )
                self.assertEqual(
                    _http_request(
                        port, "POST", "/api/print-state", headers=same_origin,
                        body=json.dumps({"item_key": "seed-ps", "printed": True}).encode("utf-8"),
                    )[0],
                    200,
                )
                self.assertEqual(
                    _http_request(
                        port, "POST", "/api/projection/grant", headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01", "rel_path": calc_rel}).encode("utf-8"),
                    )[0],
                    200,
                )

                state_dir = ws / ".teachinghub"
                runtime_dir = state_dir / "runtime"
                head_file = runtime_dir / "SNAPSHOT_HEAD.json"
                audit_file = state_dir / "audit_log.jsonl"
                audit_lock = state_dir / ".audit_log.jsonl.lock"
                fb_file = state_dir / "feedback.json"
                ps_file = state_dir / "print_state.json"
                grants_file = state_dir / "student_projection_grants.json"
                self.assertTrue(audit_file.is_file())
                self.assertTrue(audit_lock.is_file())

                # Plant a new file so a rebuild would switch SNAPSHOT_HEAD.json if allowed.
                (ws / "courses" / "Calc1" / "worksheets" / "New_For_Audit_Lock_Test.md").write_text(
                    "Pending rebuild\n", encoding="utf-8"
                )

                def _assert_all_blocked_unchanged() -> None:
                    before_head = head_file.read_bytes()
                    before_audit = audit_file.read_bytes()
                    before_fb = fb_file.read_bytes()
                    before_ps = ps_file.read_bytes()
                    before_grants = grants_file.read_bytes()

                    c_rb, _, _ = _http_request(port, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                    self.assertEqual(c_rb, 403)
                    self.assertEqual(head_file.read_bytes(), before_head)
                    self.assertEqual(audit_file.read_bytes(), before_audit)

                    c_fb, _, _ = _http_request(
                        port, "POST", "/api/feedback", headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "scope": "course", "note": "must-not-write"}).encode("utf-8"),
                    )
                    self.assertEqual(c_fb, 403)
                    self.assertEqual(fb_file.read_bytes(), before_fb)
                    self.assertEqual(audit_file.read_bytes(), before_audit)

                    c_ps, _, _ = _http_request(
                        port, "POST", "/api/print-state", headers=same_origin,
                        body=json.dumps({"item_key": "must-not-write", "printed": True}).encode("utf-8"),
                    )
                    self.assertEqual(c_ps, 403)
                    self.assertEqual(ps_file.read_bytes(), before_ps)
                    self.assertEqual(audit_file.read_bytes(), before_audit)

                    c_rev, _, _ = _http_request(
                        port, "POST", "/api/projection/revoke", headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01"}).encode("utf-8"),
                    )
                    self.assertEqual(c_rev, 403)
                    self.assertEqual(grants_file.read_bytes(), before_grants)
                    self.assertEqual(audit_file.read_bytes(), before_audit)

                    c_gr, _, _ = _http_request(
                        port, "POST", "/api/projection/grant", headers=same_origin,
                        body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01", "rel_path": calc_rel}).encode("utf-8"),
                    )
                    self.assertEqual(c_gr, 403)
                    self.assertEqual(grants_file.read_bytes(), before_grants)
                    self.assertEqual(audit_file.read_bytes(), before_audit)

                # Case A (POSIX non-root): existing audit_log.jsonl is writable, but .teachinghub/ is 0555
                # so missing .audit_log.jsonl.lock cannot be created.
                if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
                    audit_lock.unlink()
                    runtime_dir.chmod(0o755)
                    state_dir.chmod(0o555)
                    try:
                        _assert_all_blocked_unchanged()
                    finally:
                        state_dir.chmod(0o755)

                # Case B (all platforms incl. Windows): .audit_log.jsonl.lock replaced by a directory
                # while audit_log.jsonl itself remains a regular writable file.
                if audit_lock.exists():
                    audit_lock.unlink()
                audit_lock.mkdir()
                try:
                    _assert_all_blocked_unchanged()
                finally:
                    audit_lock.rmdir()

                # Restoring clean state allows rebuild + audit log append to succeed.
                c_ok, _, _ = _http_request(port, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_ok, 200)
            finally:
                server.shutdown()
                server.server_close()

    def test_invalid_config_types_return_structured_error_without_dropping_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_bad_cfg_types")
            cfg_path = ws / "teachinghub.json"
            good_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            server = create_server(ws, port=0, auto_build=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.bound_port
                bad_cases: list[tuple[str, dict]] = [
                    ("locale-list", {**good_cfg, "locale": ["en"]}),
                    ("locale-dict", {**good_cfg, "locale": {"lang": "en"}}),
                    (
                        "audiences-list-item",
                        {
                            **good_cfg,
                            "taxonomy": {
                                **good_cfg["taxonomy"],
                                "audiences": ["student", "teacher", "unknown", ["bad"]],
                            },
                        },
                    ),
                    (
                        "audiences-int-item",
                        {
                            **good_cfg,
                            "taxonomy": {
                                **good_cfg["taxonomy"],
                                "audiences": ["student", "teacher", "unknown", 123],
                            },
                        },
                    ),
                    (
                        "course-topics-list",
                        {
                            **good_cfg,
                            "courses": [{**good_cfg["courses"][0], "topics": ["1.1"]}, *good_cfg["courses"][1:]],
                        },
                    ),
                    (
                        "course-schedule-format-list",
                        {
                            **good_cfg,
                            "courses": [
                                {
                                    **good_cfg["courses"][0],
                                    "schedule": {**good_cfg["courses"][0]["schedule"], "format": ["csv"]},
                                },
                                *good_cfg["courses"][1:],
                            ],
                        },
                    ),
                ]
                for label, payload in bad_cases:
                    cfg_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                    with self.assertRaises(ConfigError, msg=f"{label} must raise ConfigError, not TypeError"):
                        load_config(ws)

                    c_st, _, r_st = _http_request(port, "GET", "/api/stale")
                    self.assertEqual(c_st, 200, f"{label} /api/stale failed")
                    st = json.loads(r_st)
                    self.assertTrue(st["ok"])
                    self.assertTrue(st["stale"], label)
                    self.assertTrue(st["config_stale"], label)
                    self.assertTrue(st["authority_stale"], label)
                    self.assertTrue(st["config_error"], label)
                    self.assertIsNone(st["now"], label)

                    c_op, _, r_op = _http_request(port, "GET", "/api/operations")
                    self.assertEqual(c_op, 200, f"{label} /api/operations failed")
                    op = json.loads(r_op)
                    self.assertTrue(op["ok"])
                    self.assertTrue(op["stale"], label)
                    self.assertTrue(op["config_stale"], label)
                    self.assertTrue(op["config_error"], label)
            finally:
                server.shutdown()
                server.server_close()

    def test_concurrent_cli_builds_pruning_active_read_recover_or_503_without_disconnect(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_prune_race")
            server = create_server(ws, port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                port = server.bound_port
                old_pair = server.snapshot_store.read_pair()
                old_gen = old_pair.generation_id

                # 1. Pause a live GET /api/index right after resolving old_gen's index.json,
                #    run 3 real external CLI builds so old_gen is pruned on disk, then unblock!
                reached_old_read = threading.Event()
                release_old_read = threading.Event()
                orig_read_bytes = Path.read_bytes

                def _barrier_read_bytes(path_obj: Path) -> bytes:
                    if path_obj.name == "index.json" and path_obj.parent.name == old_gen:
                        reached_old_read.set()
                        release_old_read.wait(timeout=10)
                    return orig_read_bytes(path_obj)

                result_box: dict[str, object] = {}

                def _fetch_index() -> None:
                    try:
                        code, _, raw = _http_request(port, "GET", "/api/index")
                        result_box["code"] = code
                        result_box["body"] = json.loads(raw)
                    except Exception as exc:
                        result_box["exc"] = exc

                from unittest.mock import patch

                with patch.object(Path, "read_bytes", _barrier_read_bytes):
                    req_t = threading.Thread(target=_fetch_index)
                    req_t.start()
                    self.assertTrue(reached_old_read.wait(timeout=5), "HTTP /api/index never reached old generation read")

                    # Trigger 3 real external CLI builds so keep_generations=3 prunes old_gen!
                    for _ in range(3):
                        proc = subprocess.run(
                            [sys.executable, "-B", "-m", "teachinghub", "build", "--workspace", str(ws)],
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        self.assertEqual(proc.returncode, 0, f"CLI build failed: {proc.stderr}")

                    old_gen_dir = ws / ".teachinghub" / "runtime" / "generations" / old_gen
                    self.assertFalse(old_gen_dir.exists(), "expected old generation to be pruned after 3 CLI builds")

                    release_old_read.set()
                    req_t.join(timeout=10)

                self.assertNotIn("exc", result_box, f"in-flight /api/index dropped connection: {result_box.get('exc')!r}")
                self.assertEqual(result_box.get("code"), 200)
                body = result_box["body"]
                assert isinstance(body, dict)
                latest_pair = server.snapshot_store.read_pair()
                self.assertEqual(body["generation_id"], latest_pair.generation_id)
                self.assertEqual(body["index_sha256"], latest_pair.index_sha256)
                self.assertNotEqual(body["generation_id"], old_gen)

                # 2. When retries are exhausted during rotation, server returns structured retryable 503 (never disconnect).
                gen_before_503 = server.snapshot_store.read_pair().generation_id
                reached_503 = threading.Event()
                release_503 = threading.Event()
                orig_read_pair = server.snapshot_store.read_pair

                def _zero_retry_read_pair() -> object:
                    return orig_read_pair(max_rotation_retries=0)

                def _barrier_503(path_obj: Path) -> bytes:
                    if path_obj.name == "index.json" and path_obj.parent.name == gen_before_503:
                        reached_503.set()
                        release_503.wait(timeout=10)
                    return orig_read_bytes(path_obj)

                res_503: dict[str, object] = {}

                def _fetch_503() -> None:
                    try:
                        code, _, raw = _http_request(port, "GET", "/api/index")
                        res_503["code"] = code
                        res_503["body"] = json.loads(raw)
                    except Exception as exc:
                        res_503["exc"] = exc

                with (
                    patch.object(server.snapshot_store, "read_pair", _zero_retry_read_pair),
                    patch.object(Path, "read_bytes", _barrier_503),
                ):
                    req2 = threading.Thread(target=_fetch_503)
                    req2.start()
                    self.assertTrue(reached_503.wait(timeout=5))
                    for _ in range(3):
                        proc = subprocess.run(
                            [sys.executable, "-B", "-m", "teachinghub", "build", "--workspace", str(ws)],
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                    release_503.set()
                    req2.join(timeout=10)

                self.assertNotIn("exc", res_503, f"exhausted retry dropped connection: {res_503.get('exc')!r}")
                self.assertEqual(res_503.get("code"), 503)
                b503 = res_503["body"]
                assert isinstance(b503, dict)
                self.assertFalse(b503["ok"])
                self.assertTrue(b503["retryable"])

                # 3. Genuine corruption (HEAD unchanged, file deleted OR SHA-256 tampered) fails immediately as 503.
                cur_pair = server.snapshot_store.read_pair()
                cur_idx = ws / ".teachinghub" / "runtime" / cur_pair.head["index_rel"]
                saved_bytes = cur_idx.read_bytes()
                cur_idx.write_bytes(saved_bytes + b" ")
                c_tamper, _, r_tamper = _http_request(port, "GET", "/api/index")
                self.assertEqual(c_tamper, 503)
                self.assertIn("SHA-256 mismatch", r_tamper.decode("utf-8"))

                cur_idx.unlink()
                c_miss, _, r_miss = _http_request(port, "GET", "/api/index")
                self.assertEqual(c_miss, 503)
                self.assertEqual(json.loads(r_miss)["ok"], False)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
