"""Phase 2 backend tests: student handout grant negative controls, stage server, CLI & --demo."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.test_core_engine import _write_minimal_pdf, build_synthetic_workspace
from tests.test_security_and_server import _http_request
from teachinghub.adapters import load_all_schedules
from teachinghub.config import load_config
from teachinghub.demo import locate_demo_template, prepare_demo_runtime, scaffold_workspace
from teachinghub.paths import PathSecurityError
from teachinghub.projection_grants import (
    GrantCorruptError,
    GrantPolicyError,
    evaluate_student_handout_grant,
    grant_student_handout,
    revoke_student_handout,
)
from teachinghub.server import create_server
from teachinghub.snapshot import SnapshotStore
from teachinghub.stage_server import sanitize_static_html

REPO_ROOT = Path(__file__).resolve().parent.parent


def _dir_snapshot_hashes(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class TestStudentProjectionGrantsNegativeControls(unittest.TestCase):
    def test_five_mandatory_grant_negative_controls_and_graceful_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(base / "ws")

            # Add two slot_derived lessons to CALC1 for the date-swap drift negative control,
            # plus explicit CALC1-L01 and a deck BUILD.json referencing a student PDF without grant.
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,title,kind,topics\n"
                "CALC1-L01,2026-09-07,P1,Limits Intro,lesson,1.1\n"
                ",2026-09-09,P1,Limits Practice Slot,lesson,1.1\n"
                ",2026-09-11,P1,Derivatives Slot,lesson,2.1\n",
                encoding="utf-8",
            )
            ws_dir = ws / "courses" / "Calc1" / "worksheets"
            student_pdf = ws_dir / "L01_Limits_Student.pdf"
            _write_minimal_pdf(student_pdf, "Calculus Limits Student Handout")
            teacher_pdf = ws_dir / "L01_Limits_Teacher_Key.pdf"
            _write_minimal_pdf(teacher_pdf, "Teacher Answer Key Solutions")
            renamed_teacher_pdf = ws_dir / "L01_Disguised_Student.pdf"
            _write_minimal_pdf(renamed_teacher_pdf, "Teacher Answer Key Do Not Project")
            unknown_pdf = ws_dir / "L01_Unlabeled_Practice.pdf"
            _write_minimal_pdf(unknown_pdf, "Generic Practice Sheet")

            deck_dir = ws / "courses" / "Calc1" / "projection" / "L01"
            (deck_dir / "deck.html").write_text(
                "<!doctype html><html><body><h1>Static Limits Deck</h1></body></html>\n",
                encoding="utf-8",
            )
            (deck_dir / "BUILD.json").write_text(
                json.dumps(
                    {
                        "title": "Limits Deck",
                        "lesson_id": "CALC1-L01",
                        "entry_html": "deck.html",
                        "ws_pdf": "../../worksheets/L01_Limits_Student.pdf",
                    }
                ),
                encoding="utf-8",
            )

            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            stage_port = server.stage_port
            assert stage_port is not None
            same_origin = {
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                cfg = load_config(ws)
                slots = load_all_schedules(cfg)
                slot_l01 = next(s for s in slots if s["lesson_id"] == "CALC1-L01")
                slot_sep09 = next(s for s in slots if s["lesson_id"] == "CALC1@2026-09-09@P1")

                # Neg 4: BUILD.json self-declaration without independent grant MUST be rejected.
                v_missing = evaluate_student_handout_grant(
                    cfg, course_id="CALC1", lesson_id="CALC1-L01", slot=slot_l01
                )
                self.assertFalse(v_missing["allowed"])
                self.assertEqual(v_missing["reason_code"], "GRANT_MISSING")
                code, _, raw = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
                )
                self.assertEqual(code, 403)
                self.assertEqual(json.loads(raw)["reason_code"], "GRANT_MISSING")

                # Neg 1a: Teacher answer key filename rejected at grant time.
                with self.assertRaises(GrantPolicyError) as ctx1:
                    grant_student_handout(
                        cfg,
                        course_id="CALC1",
                        lesson_id="CALC1-L01",
                        rel_path="courses/Calc1/worksheets/L01_Limits_Teacher_Key.pdf",
                    )
                self.assertIn("TEACHER_SIGNAL_DETECTED", str(ctx1.exception))

                # Neg 1b: Renamed PDF containing teacher answer key text rejected at grant time.
                with self.assertRaises(GrantPolicyError) as ctx1b:
                    grant_student_handout(
                        cfg,
                        course_id="CALC1",
                        lesson_id="CALC1-L01",
                        rel_path="courses/Calc1/worksheets/L01_Disguised_Student.pdf",
                    )
                self.assertIn("TEACHER_SIGNAL_DETECTED", str(ctx1b.exception))

                # Neg 2: Unknown-audience PDF rejected at grant time.
                with self.assertRaises(GrantPolicyError) as ctx2:
                    grant_student_handout(
                        cfg,
                        course_id="CALC1",
                        lesson_id="CALC1-L01",
                        rel_path="courses/Calc1/worksheets/L01_Unlabeled_Practice.pdf",
                    )
                self.assertIn("AUDIENCE_NOT_STUDENT", str(ctx2.exception))

                # Positive: Grant verified student handout for CALC1-L01 via CSRF-protected POST API.
                c_grant, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "lesson_id": "CALC1-L01",
                            "rel_path": "courses/Calc1/worksheets/L01_Limits_Student.pdf",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_grant, 200)

                c_ho, _, ho_bytes = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
                )
                self.assertEqual(c_ho, 200)
                self.assertTrue(ho_bytes.startswith(b"%PDF-"))

                # Neg 3: Replace/tamper granted file contents after grant -> SHA mismatch -> 403.
                orig_bytes = student_pdf.read_bytes()
                tampered_bytes = orig_bytes.replace(b"Handout", b"Changed")
                self.assertEqual(len(tampered_bytes), len(orig_bytes))
                student_pdf.write_bytes(tampered_bytes)
                c_sha, _, raw_sha = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
                )
                self.assertEqual(c_sha, 403)
                self.assertEqual(json.loads(raw_sha)["reason_code"], "FILE_HASH_MISMATCH")
                # Restore original student_pdf bytes for next test.
                student_pdf.write_bytes(orig_bytes)

                # Neg 5: Slot-derived lesson grant invalidated (STALE_SLOT_CONTENT_DRIFT) when two
                # lessons swap dates in the same course, while calendar/search/slides stay functional!
                grant_student_handout(
                    cfg,
                    course_id="CALC1",
                    lesson_id=slot_sep09["lesson_id"],
                    rel_path="courses/Calc1/worksheets/L01_Limits_Student.pdf",
                )
                c_before_swap, _, _ = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_before_swap, 200)

                # Swap 2026-09-09 and 2026-09-11 lesson contents in calc1.csv and rebuild.
                (ws / "schedules" / "calc1.csv").write_text(
                    "lesson_id,date,period,title,kind,topics\n"
                    "CALC1-L01,2026-09-07,P1,Limits Intro,lesson,1.1\n"
                    ",2026-09-09,P1,Derivatives Slot,lesson,2.1\n"
                    ",2026-09-11,P1,Limits Practice Slot,lesson,1.1\n",
                    encoding="utf-8",
                )
                c_rb, _, _ = _http_request(port, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_rb, 200)

                c_drift, _, raw_drift = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_drift, 403)
                self.assertEqual(json.loads(raw_drift)["reason_code"], "STALE_SLOT_CONTENT_DRIFT")

                # Verify graceful degradation: calendar, search, projection catalog & slide deck still work!
                c_idx, _, _ = _http_request(port, "GET", "/api/index")
                self.assertEqual(c_idx, 200)
                c_cat, _, raw_cat = _http_request(port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                cat = json.loads(raw_cat)
                drifted_entry = next(
                    l for l in cat["lessons"] if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1@2026-09-09@P1"
                )
                self.assertFalse(drifted_entry["handout_grant"]["allowed"])
                self.assertEqual(drifted_entry["handout_grant"]["reason_code"], "STALE_SLOT_CONTENT_DRIFT")

                # Slide deck on isolated stage still serves 200.
                l01_entry = next(l for l in cat["lessons"] if l["lesson_id"] == "CALC1-L01")
                stage_path = "/" + l01_entry["decks"][0]["stage_url"].split("/", 3)[3]
                c_stage, stage_hdrs, stage_body = _http_request(stage_port, "GET", stage_path)
                self.assertEqual(c_stage, 200)
                self.assertIn("Static Limits Deck", stage_body.decode("utf-8"))
                self.assertIn("script-src 'none'", stage_hdrs.get("content-security-policy", ""))
                self.assertNotIn("access-control-allow-origin", stage_hdrs)
            finally:
                server.shutdown()
                server.server_close()

    def test_explicit_lesson_id_policy_conflict_corrupt_ledger_and_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(
                Path(tmp) / "ws",
                extra_config={
                    "projection": {
                        "enabled": True,
                        "static_only": True,
                        "allow_sandboxed_active_decks": False,
                        "require_explicit_lesson_id_for_grants": True,
                        "decks_glob": "courses/**/projection/**/BUILD.json",
                        "student_grants_file": ".teachinghub/student_projection_grants.json",
                    }
                },
            )
            cfg = load_config(ws)
            # slot_derived lesson CALC1@2026-09-09@P1 MUST be rejected when require_explicit_lesson_id_for_grants=True.
            with self.assertRaises(GrantPolicyError) as ctx:
                grant_student_handout(
                    cfg,
                    course_id="CALC1",
                    lesson_id="CALC1@2026-09-09@P1",
                    rel_path="courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf",
                )
            self.assertIn("EXPLICIT_LESSON_ID_REQUIRED", str(ctx.exception))

            # Explicit CALC1-L01 succeeds, then revoke disables it cleanly.
            rec = grant_student_handout(
                cfg,
                course_id="CALC1",
                lesson_id="CALC1-L01",
                rel_path="courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf",
            )
            self.assertEqual(rec["status"], "active")
            revoke_student_handout(cfg, course_id="CALC1", lesson_id="CALC1-L01")
            slots = load_all_schedules(cfg)
            slot_l01 = next(s for s in slots if s["lesson_id"] == "CALC1-L01")
            v_revoked = evaluate_student_handout_grant(
                cfg, course_id="CALC1", lesson_id="CALC1-L01", slot=slot_l01
            )
            self.assertFalse(v_revoked["allowed"])
            self.assertEqual(v_revoked["reason_code"], "GRANT_INACTIVE")

            # Duplicate conflicting records in grants JSON -> GRANT_CONFLICT.
            grants_path = ws / ".teachinghub" / "student_projection_grants.json"
            data = json.loads(grants_path.read_text(encoding="utf-8"))
            rec["status"] = "active"
            data["grants"] = [dict(rec), dict(rec)]
            grants_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            v_conflict = evaluate_student_handout_grant(
                cfg, course_id="CALC1", lesson_id="CALC1-L01", slot=slot_l01
            )
            self.assertFalse(v_conflict["allowed"])
            self.assertEqual(v_conflict["reason_code"], "GRANT_CONFLICT")

            # Corrupt grants ledger -> fail-closed without overwriting original bytes.
            corrupt_raw = b'{"schema_version": "teachinghub-student-grants-1", "grants": [BROKEN'
            grants_path.write_bytes(corrupt_raw)
            with self.assertRaises(GrantCorruptError):
                grant_student_handout(
                    cfg,
                    course_id="CALC1",
                    lesson_id="CALC1-L01",
                    rel_path="courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf",
                )
            self.assertEqual(grants_path.read_bytes(), corrupt_raw)


class TestStageServerAndDemoCli(unittest.TestCase):
    def test_stage_server_containment_static_sanitization_and_no_api(self) -> None:
        raw_evil = (
            '<!doctype html><html><head>'
            '<meta http-equiv="refresh" content="0;url=http://evil.example/meta">'
            '</head><body onload="fetch(\'http://evil.example\')">'
            '<script>window.location="http://evil.example/js"</script>'
            '<iframe src="http://evil.example/frame"></iframe>'
            '<a href="https://evil.example/link">Link</a>'
            '<h1>Safe Title</h1></body></html>'
        )
        cleaned = sanitize_static_html(raw_evil)
        self.assertIn("Safe Title", cleaned)
        self.assertNotIn("<script", cleaned.lower())
        self.assertNotIn("http-equiv", cleaned.lower())
        self.assertNotIn("<iframe", cleaned.lower())
        self.assertNotIn("onload=", cleaned.lower())
        self.assertNotIn("evil.example", cleaned.lower())

        with tempfile.TemporaryDirectory() as tmp:
            ws = prepare_demo_runtime(repo_root=REPO_ROOT, runtime_parent=Path(tmp))
            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            stage_port = server.stage_port
            assert stage_port is not None
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Stage has ZERO /api/* routes and rejects POST/OPTIONS/bad Host/BUILD.json/traversal.
                c_api, _, _ = _http_request(stage_port, "GET", "/api/index")
                self.assertEqual(c_api, 404)
                c_post, _, _ = _http_request(stage_port, "POST", "/decks/0123456789abcdef/deck.html", body=b"{}")
                self.assertEqual(c_post, 405)
                c_host, _, _ = _http_request(
                    stage_port, "GET", "/decks/0123456789abcdef/deck.html", headers={"Host": f"evil.example:{stage_port}"}
                )
                self.assertEqual(c_host, 403)

                # Parent /projection response enforces frame-src strictly bound to stage origin.
                c_proj, proj_hdrs, _ = _http_request(port, "GET", "/projection")
                self.assertEqual(c_proj, 200)
                csp = proj_hdrs.get("content-security-policy", "")
                self.assertIn(f"frame-src http://127.0.0.1:{stage_port}", csp)
                self.assertIn(f"child-src http://127.0.0.1:{stage_port}", csp)

                # Deck asset works, while BUILD.json and traversal inside deck are rejected.
                _, _, cat_raw = _http_request(port, "GET", "/api/projection/catalog")
                cat = json.loads(cat_raw)
                deck = next(l["decks"][0] for l in cat["lessons"] if l["decks"])
                deck_id = deck["deck_id"]
                c_build, _, _ = _http_request(stage_port, "GET", f"/decks/{deck_id}/BUILD.json")
                self.assertEqual(c_build, 403)
                c_trav, _, _ = _http_request(stage_port, "GET", f"/decks/{deck_id}/../../teachinghub.json")
                self.assertEqual(c_trav, 403)

                # Even if a PDF or teacher-named asset is planted inside a deck directory, stage rejects it.
                deck_dir = ws / "courses" / "Calculus_I" / "projection" / "L01_limits"
                _write_minimal_pdf(deck_dir / "leaked_handout.pdf", "Should not serve from stage")
                (deck_dir / "teacher_notes.html").write_text("<h1>Teacher Notes</h1>", encoding="utf-8")
                c_pdf, _, _ = _http_request(stage_port, "GET", f"/decks/{deck_id}/leaked_handout.pdf")
                self.assertEqual(c_pdf, 403)
                c_tea, _, _ = _http_request(stage_port, "GET", f"/decks/{deck_id}/teacher_notes.html")
                self.assertEqual(c_tea, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_serve_demo_starts_within_5s_and_never_modifies_tracked_demo_workspace(self) -> None:
        demo_template = locate_demo_template(REPO_ROOT)
        before_hashes = _dir_snapshot_hashes(demo_template)

        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        t0 = time.monotonic()
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "teachinghub", "serve", "--demo", "--port", "0"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            banner = proc.stdout.readline()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0, f"serve --demo took {elapsed:.2f}s (> 5s budget)")
            m = re.search(r"http://127\.0\.0\.1:(\d+)/", banner)
            self.assertIsNotNone(m, f"unexpected startup banner: {banner!r}")
            port = int(m.group(1))

            # Verify live demo endpoints work cleanly including pre-seeded verified student handout.
            c_health, _, _ = _http_request(port, "GET", "/api/health")
            self.assertEqual(c_health, 200)
            c_proj, _, _ = _http_request(port, "GET", "/projection")
            self.assertEqual(c_proj, 200)
            c_ho, _, ho_bytes = _http_request(
                port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
            )
            self.assertEqual(c_ho, 200)
            self.assertTrue(ho_bytes.startswith(b"%PDF-"))
        finally:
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

        # Source `examples/demo-workspace/` MUST remain 100% unmodified.
        after_hashes = _dir_snapshot_hashes(demo_template)
        self.assertEqual(before_hashes, after_hashes)

    def test_cli_init_and_projection_grant_check_revoke(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "new_ws"
            p_init = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "init", "--workspace", str(ws), "--name", "Starter"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_init.returncode, 0, p_init.stderr)
            self.assertTrue((ws / "teachinghub.json").is_file())

            # Refuses overwriting existing workspace.
            p_dup = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "init", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_dup.returncode, 2)

            # Create student handout and run CLI grant -> check -> revoke.
            handout = ws / "courses" / "COURSE1" / "worksheets" / "L01_Student.pdf"
            _write_minimal_pdf(handout, "Starter Course Student Handout")

            p_grant = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "teachinghub",
                    "projection",
                    "grant",
                    "--workspace",
                    str(ws),
                    "--course",
                    "COURSE1",
                    "--lesson",
                    "COURSE1-L01",
                    "--file",
                    "courses/COURSE1/worksheets/L01_Student.pdf",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_grant.returncode, 0, p_grant.stderr)

            p_chk = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "teachinghub",
                    "projection",
                    "check",
                    "--workspace",
                    str(ws),
                    "--course",
                    "COURSE1",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_chk.returncode, 0, p_chk.stderr)
            self.assertTrue(json.loads(p_chk.stdout)["results"][0]["allowed"])

            p_rev = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "teachinghub",
                    "projection",
                    "revoke",
                    "--workspace",
                    str(ws),
                    "--course",
                    "COURSE1",
                    "--lesson",
                    "COURSE1-L01",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_rev.returncode, 0, p_rev.stderr)


if __name__ == "__main__":
    unittest.main()
