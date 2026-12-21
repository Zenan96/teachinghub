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
import urllib.parse
import zipfile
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
    _grants_lock_rel_path,
    evaluate_student_handout_grant,
    grant_student_handout,
    load_grants_ledger,
    revoke_student_handout,
)
from teachinghub.server import _select_pointer_lesson, create_server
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

                # Slide deck on isolated stage requires per-session active lease; blanket /decks/ is gone.
                l01_entry = next(l for l in cat["lessons"] if l["lesson_id"] == "CALC1-L01")
                l01_deck_id = l01_entry["decks"][0]["deck_id"]
                c_sel, _, raw_sel = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"deck_id": l01_deck_id}).encode("utf-8"),
                )
                self.assertEqual(c_sel, 200)
                stage_path = "/" + json.loads(raw_sel)["stage_url"].split("/", 3)[3]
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

    def test_document_metadata_verification_allows_student_and_rejects_teacher_or_unverifiable(self) -> None:
        def make_pdf_with_metadata(
            body_text: str,
            *,
            info_dict_raw: bytes | None = None,
            xmp_xml: bytes | None = None,
            extra_raw: bytes = b"",
            include_eof: bool = True,
        ) -> bytes:
            objs: list[bytes] = [
                b"<< /Type /Catalog /Pages 2 0 R" + (b" /Metadata 6 0 R" if xmp_xml else b"") + b" >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
                f"<< /Length {len(body_text) + 12} >>\nstream\nBT ({body_text}) Tj ET\nendstream".encode("ascii"),
            ]
            info_ref = b""
            if info_dict_raw is not None:
                objs.append(info_dict_raw)
                info_ref = b" /Info 5 0 R"
            else:
                objs.append(b"<< >>")
            if xmp_xml is not None:
                objs.append(
                    f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_xml)} >>\nstream\n".encode("ascii")
                    + xmp_xml
                    + b"\nendstream"
                )
            out = bytearray(b"%PDF-1.4\n")
            for idx, body in enumerate(objs, start=1):
                out.extend(f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n")
            out.extend(extra_raw)
            out.extend(b"trailer\n<< /Root 1 0 R" + info_ref + b" >>\n")
            if include_eof:
                out.extend(b"%%EOF\n")
            return bytes(out)

        def make_docx_with_core_xml(body_text: str, core_xml: str) -> bytes:
            import io
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(
                    "word/document.xml",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    f"<w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p></w:body></w:document>",
                )
                zf.writestr("docProps/core.xml", core_xml)
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws")
            ws_dir = ws / "courses" / "Calc1" / "worksheets"

            # 1. Valid student PDF with explicit student /Info metadata -> ALLOWED.
            ok_pdf = ws_dir / "L01_MetaValid_Student.pdf"
            ok_pdf.write_bytes(
                make_pdf_with_metadata(
                    "Evaluate limits from table",
                    info_dict_raw=b"<< /Title (Limits Handout) /Subject (Student Handout) /Audience (student) >>",
                )
            )

            # 2. Clean body + student filename, but /Info metadata declares teacher role -> REJECTED.
            meta_teacher_pdf = ws_dir / "L01_MetaTeacher_Student.pdf"
            meta_teacher_pdf.write_bytes(
                make_pdf_with_metadata(
                    "Evaluate x + 2 as x approaches 3",
                    info_dict_raw=b"<< /Title (Limits Practice) /Subject (Teacher Answer Key) /Role /Teacher >>",
                )
            )

            # 3. Clean body + student filename, but UTF-16BE hex /Title declares Teacher -> REJECTED.
            utf16_teacher_hex = (b"\xfe\xff" + "Teacher Edition".encode("utf-16-be")).hex().encode("ascii")
            hex_teacher_pdf = ws_dir / "L01_HexMeta_Student.pdf"
            hex_teacher_pdf.write_bytes(
                make_pdf_with_metadata(
                    "Clean problem statement",
                    info_dict_raw=b"<< /Title <" + utf16_teacher_hex + b"> >>",
                )
            )

            # 4. Clean body + student filename, but XMP /Metadata stream declares Teacher Solutions -> REJECTED.
            xmp_teacher = (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
                b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
                b'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                b'<rdf:Description><dc:subject>Teacher Solutions</dc:subject></rdf:Description>'
                b'</rdf:RDF></x:xmpmeta>'
            )
            xmp_teacher_pdf = ws_dir / "L01_XmpMeta_Student.pdf"
            xmp_teacher_pdf.write_bytes(
                make_pdf_with_metadata("Clean practice sheet", xmp_xml=xmp_teacher)
            )

            # 5. Clean DOCX body + student filename, but docProps/core.xml declares Teacher Answer Key -> REJECTED.
            teacher_docx = ws_dir / "L01_CoreMeta_Student.docx"
            teacher_docx.write_bytes(
                make_docx_with_core_xml(
                    "Clean student problem",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                    'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                    '<dc:title>Teacher Answer Key</dc:title></cp:coreProperties>',
                )
            )

            # 6. Clean Markdown + student filename:
            #    (a) frontmatter declares single role: teacher -> TEACHER_SIGNAL_DETECTED;
            #    (b) valid unquoted / quoted student frontmatter & single comment header -> ALLOWED;
            #    (c) plain student markdown without frontmatter -> ALLOWED;
            #    (d) unclosed / malformed / nested / blank-after-unquoting / duplicate / conflicting role
            #        declarations -> METADATA_UNVERIFIABLE at both grant and display time.
            teacher_md = ws_dir / "L01_Frontmatter_Student.md"
            teacher_md.write_text("---\ntitle: Practice\nrole: teacher\n---\nEvaluate lim x->0 x.\n", encoding="utf-8")

            valid_fm_md = ws_dir / "L01_ValidFrontmatter_Student.md"
            valid_fm_md.write_text(
                "---\ntitle: Limits Student Handout\naudience: student\n---\nEvaluate lim x->2 (x+2).\n",
                encoding="utf-8",
            )
            quoted_student_md = ws_dir / "L01_QuotedStudentFrontmatter_Student.md"
            quoted_student_md.write_text(
                '---\ntitle: "Limits Practice"\nrole: "student"\n---\nEvaluate lim x->2 (x+2).\n',
                encoding="utf-8",
            )
            comment_student_md = ws_dir / "L01_CommentStudent_Student.md"
            comment_student_md.write_text(
                "<!-- audience: student -->\n# Limits Practice\nEvaluate lim x->2 (x+2).\n",
                encoding="utf-8",
            )
            plain_student_md = ws_dir / "L01_Plain_Student.md"
            plain_student_md.write_text("# Limits Practice\nEvaluate lim x->2 (x+2).\n", encoding="utf-8")

            unclosed_fm_md = ws_dir / "L01_UnclosedFrontmatter_Student.md"
            unclosed_fm_md.write_text("---\ntitle: Practice\nrole: teacher\nEvaluate lim x->0 x.\n", encoding="utf-8")

            nested_fm_md = ws_dir / "L01_NestedFrontmatter_Student.md"
            nested_fm_md.write_text("---\nmeta:\n  role: teacher\n---\nEvaluate lim x->0 x.\n", encoding="utf-8")

            unquoted_fm_md = ws_dir / "L01_BrokenQuoteFrontmatter_Student.md"
            unquoted_fm_md.write_text('---\ntitle: "Unclosed quote\n---\nEvaluate lim x->0 x.\n', encoding="utf-8")

            empty_quoted_role_md = ws_dir / "L01_EmptyQuotedRole_Student.md"
            empty_quoted_role_md.write_text(
                '---\ntitle: Practice\nrole: ""\n---\nEvaluate lim x->0 x.\n',
                encoding="utf-8",
            )

            ws_quoted_role_md = ws_dir / "L01_WhitespaceQuotedRole_Student.md"
            ws_quoted_role_md.write_text(
                '---\ntitle: Practice\nrole: "   "\n---\nEvaluate lim x->0 x.\n',
                encoding="utf-8",
            )

            sq_blank_role_md = ws_dir / "L01_SingleQuoteBlankRole_Student.md"
            sq_blank_role_md.write_text(
                "---\ntitle: Practice\naudience: ' \t '\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            blank_comment_role_md = ws_dir / "L01_BlankCommentRole_Student.md"
            blank_comment_role_md.write_text(
                '<!-- role: "   " -->\nEvaluate lim x->0 x.\n',
                encoding="utf-8",
            )

            dup_conflict_role_md = ws_dir / "L01_DuplicateConflictRole_Student.md"
            dup_conflict_role_md.write_text(
                "---\ntitle: Practice\nrole: teacher\nrole: student\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            dup_same_role_md = ws_dir / "L01_DuplicateSameRole_Student.md"
            dup_same_role_md.write_text(
                "---\ntitle: Practice\nrole: student\nrole: student\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            case_dup_role_md = ws_dir / "L01_CaseDuplicateRole_Student.md"
            case_dup_role_md.write_text(
                "---\ntitle: Practice\nRole: teacher\nrole: student\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            conflict_alias_role_md = ws_dir / "L01_ConflictingRoleKeys_Student.md"
            conflict_alias_role_md.write_text(
                "---\ntitle: Practice\nrole: teacher\naudience: student\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            dup_alias_role_md = ws_dir / "L01_DuplicateRoleKeys_Student.md"
            dup_alias_role_md.write_text(
                "---\ntitle: Practice\nrole: student\naudience: student\n---\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            fm_comment_conflict_md = ws_dir / "L01_FrontmatterCommentRoleConflict_Student.md"
            fm_comment_conflict_md.write_text(
                "---\ntitle: Practice\nrole: teacher\n---\n<!-- role: student -->\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            dup_comment_role_md = ws_dir / "L01_DuplicateCommentRole_Student.md"
            dup_comment_role_md.write_text(
                "<!-- role: teacher -->\n<!-- role: student -->\nEvaluate lim x->0 x.\n",
                encoding="utf-8",
            )

            # 7. Unverifiable / ambiguous PDF & binary documents:
            #    truncated PDF, encrypted PDF, dangling /Info ref, blank /Role, conflicting /Info+XMP role, .bin.
            corrupt_pdf = ws_dir / "L01_Truncated_Student.pdf"
            corrupt_pdf.write_bytes(make_pdf_with_metadata("Clean", include_eof=False))

            encrypted_pdf = ws_dir / "L01_Encrypted_Student.pdf"
            encrypted_pdf.write_bytes(make_pdf_with_metadata("Clean", extra_raw=b"9 0 obj << /Encrypt 10 0 R >> endobj\n"))

            dangling_info_pdf = ws_dir / "L01_DanglingInfo_Student.pdf"
            dangling_info_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R /Info 99 0 R >>\n%%EOF\n")

            blank_role_pdf = ws_dir / "L01_EmptyPdfRole_Student.pdf"
            blank_role_pdf.write_bytes(
                make_pdf_with_metadata("Clean practice", info_dict_raw=b"<< /Title (Limits) /Role (   ) >>")
            )

            quoted_blank_role_pdf = ws_dir / "L01_QuotedBlankPdfRole_Student.pdf"
            quoted_blank_role_pdf.write_bytes(
                make_pdf_with_metadata("Clean practice", info_dict_raw=b'<< /Title (Limits) /Role ("   ") >>')
            )

            xmp_role_teacher = (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
                b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
                b'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                b'<rdf:Description><dc:role>teacher</dc:role></rdf:Description>'
                b'</rdf:RDF></x:xmpmeta>'
            )
            conflict_role_pdf = ws_dir / "L01_PdfConflictingRole_Student.pdf"
            conflict_role_pdf.write_bytes(
                make_pdf_with_metadata(
                    "Clean practice",
                    info_dict_raw=b"<< /Title (Limits) /Audience (student) >>",
                    xmp_xml=xmp_role_teacher,
                )
            )

            opaque_bin = ws_dir / "L01_Opaque_Student.bin"
            opaque_bin.write_bytes(b"\x00\x01\x02binary-payload")

            cfg = load_config(ws)
            slots = load_all_schedules(cfg)
            slot_l01 = next(s for s in slots if s["lesson_id"] == "CALC1-L01")

            # Valid synthetic student PDF & normal student Markdown (with and without valid frontmatter/comment) pass cleanly.
            for valid_rel in (
                "courses/Calc1/worksheets/L01_MetaValid_Student.pdf",
                "courses/Calc1/worksheets/L01_ValidFrontmatter_Student.md",
                "courses/Calc1/worksheets/L01_QuotedStudentFrontmatter_Student.md",
                "courses/Calc1/worksheets/L01_CommentStudent_Student.md",
                "courses/Calc1/worksheets/L01_Plain_Student.md",
            ):
                rec = grant_student_handout(
                    cfg,
                    course_id="CALC1",
                    lesson_id="CALC1-L01",
                    rel_path=valid_rel,
                )
                self.assertEqual(rec["status"], "active")
                v_ok = evaluate_student_handout_grant(cfg, course_id="CALC1", lesson_id="CALC1-L01", slot=slot_l01)
                self.assertTrue(v_ok["allowed"], f"expected allow for {valid_rel}")

            # Every teacher-metadata document MUST be rejected with TEACHER_SIGNAL_DETECTED.
            for fname in (
                "L01_MetaTeacher_Student.pdf",
                "L01_HexMeta_Student.pdf",
                "L01_XmpMeta_Student.pdf",
                "L01_CoreMeta_Student.docx",
                "L01_Frontmatter_Student.md",
            ):
                rel = f"courses/Calc1/worksheets/{fname}"
                with self.assertRaises(GrantPolicyError, msg=f"expected rejection for {fname}") as ctx:
                    grant_student_handout(cfg, course_id="CALC1", lesson_id="CALC1-L01", rel_path=rel)
                self.assertIn("TEACHER_SIGNAL_DETECTED", str(ctx.exception))

            # Every unverifiable or ambiguous-role document MUST be rejected fail-closed with
            # METADATA_UNVERIFIABLE at BOTH grant time AND runtime evaluation (display).
            grants_path = ws / ".teachinghub" / "student_projection_grants.json"
            for fname in (
                "L01_Truncated_Student.pdf",
                "L01_Encrypted_Student.pdf",
                "L01_DanglingInfo_Student.pdf",
                "L01_EmptyPdfRole_Student.pdf",
                "L01_QuotedBlankPdfRole_Student.pdf",
                "L01_PdfConflictingRole_Student.pdf",
                "L01_Opaque_Student.bin",
                "L01_UnclosedFrontmatter_Student.md",
                "L01_NestedFrontmatter_Student.md",
                "L01_BrokenQuoteFrontmatter_Student.md",
                "L01_EmptyQuotedRole_Student.md",
                "L01_WhitespaceQuotedRole_Student.md",
                "L01_SingleQuoteBlankRole_Student.md",
                "L01_BlankCommentRole_Student.md",
                "L01_DuplicateConflictRole_Student.md",
                "L01_DuplicateSameRole_Student.md",
                "L01_CaseDuplicateRole_Student.md",
                "L01_ConflictingRoleKeys_Student.md",
                "L01_DuplicateRoleKeys_Student.md",
                "L01_FrontmatterCommentRoleConflict_Student.md",
                "L01_DuplicateCommentRole_Student.md",
            ):
                rel = f"courses/Calc1/worksheets/{fname}"
                with self.assertRaises(GrantPolicyError, msg=f"expected METADATA_UNVERIFIABLE for {fname}") as ctx:
                    grant_student_handout(cfg, course_id="CALC1", lesson_id="CALC1-L01", rel_path=rel)
                self.assertIn("METADATA_UNVERIFIABLE", str(ctx.exception))

                # Manually plant a matching SHA grant and confirm runtime evaluation still refuses display.
                raw_f = (ws / rel).read_bytes()
                planted = {
                    "schema_version": "teachinghub-student-grants-1",
                    "grants": [
                        {
                            "course_id": "CALC1",
                            "lesson_id": "CALC1-L01",
                            "lesson_id_source": "explicit",
                            "lesson_content_sha256": slot_l01["lesson_content_sha256"],
                            "audience": "student",
                            "rel_path": rel,
                            "bytes": len(raw_f),
                            "sha256": hashlib.sha256(raw_f).hexdigest(),
                            "status": "active",
                            "granted_at": "2026-09-07T08:00:00Z",
                        }
                    ],
                }
                grants_path.write_text(json.dumps(planted, indent=2), encoding="utf-8")
                v_unver = evaluate_student_handout_grant(cfg, course_id="CALC1", lesson_id="CALC1-L01", slot=slot_l01)
                self.assertFalse(v_unver["allowed"])
                self.assertEqual(v_unver["reason_code"], "METADATA_UNVERIFIABLE")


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
                same_origin = {
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # Stage has ZERO /api/* or blanket /decks/* routes and rejects POST/bad Host.
                c_api, _, _ = _http_request(stage_port, "GET", "/api/index")
                self.assertEqual(c_api, 404)
                c_old_decks, _, _ = _http_request(stage_port, "GET", "/decks/0123456789abcdef/deck.html")
                self.assertEqual(c_old_decks, 404)
                c_unauth_lease, _, _ = _http_request(stage_port, "GET", "/s/" + ("a" * 32) + "/deck.html")
                self.assertEqual(c_unauth_lease, 403)
                c_post, _, _ = _http_request(stage_port, "POST", "/s/" + ("a" * 32) + "/deck.html", body=b"{}")
                self.assertEqual(c_post, 405)
                c_host, _, _ = _http_request(
                    stage_port, "GET", "/s/" + ("a" * 32) + "/deck.html", headers={"Host": f"evil.example:{stage_port}"}
                )
                self.assertEqual(c_host, 403)

                # Parent /projection response enforces frame-src strictly bound to stage origin.
                c_proj, proj_hdrs, _ = _http_request(port, "GET", "/projection")
                self.assertEqual(c_proj, 200)
                csp = proj_hdrs.get("content-security-policy", "")
                self.assertIn(f"frame-src http://127.0.0.1:{stage_port}", csp)
                self.assertIn(f"child-src http://127.0.0.1:{stage_port}", csp)

                # Catalog returns deck metadata WITHOUT pre-authorized stage URLs.
                _, _, cat_raw = _http_request(port, "GET", "/api/projection/catalog")
                cat = json.loads(cat_raw)
                all_decks = [d for l in cat["lessons"] for d in l["decks"]]
                self.assertGreaterEqual(len(all_decks), 2)
                for d in all_decks:
                    self.assertNotIn("stage_url", d)
                deck_a, deck_b = all_decks[0], all_decks[1]

                # Session selection requires dual same-origin CSRF headers.
                c_csrf, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"},
                    body=json.dumps({"deck_id": deck_a["deck_id"]}).encode("utf-8"),
                )
                self.assertEqual(c_csrf, 403)

                # Session 1 selects Deck A -> authorized; Session 2 selects Deck B -> isolated.
                c_s1a, _, raw_s1a = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"deck_id": deck_a["deck_id"]}).encode("utf-8"),
                )
                self.assertEqual(c_s1a, 200)
                s1a = json.loads(raw_s1a)
                s1_id = s1a["session_id"]
                s1_path_a = "/" + s1a["stage_url"].split("/", 3)[3]
                s1_token_a = s1_path_a.split("/")[2]

                c_s2b, _, raw_s2b = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"deck_id": deck_b["deck_id"]}).encode("utf-8"),
                )
                self.assertEqual(c_s2b, 200)
                s2b = json.loads(raw_s2b)
                self.assertNotEqual(s2b["session_id"], s1_id)
                s2_path_b = "/" + s2b["stage_url"].split("/", 3)[3]

                # Both sessions can access ONLY their own active deck.
                self.assertEqual(_http_request(stage_port, "GET", s1_path_a)[0], 200)
                self.assertEqual(_http_request(stage_port, "GET", s2_path_b)[0], 200)

                # Session 1 switches A -> B (seq=2), then an out-of-order stale seq=1 for A arrives:
                # B remains active (200), old A lease is revoked (403), stale seq=1 is ignored!
                c_s1b, _, raw_s1b = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": s1_id, "deck_id": deck_b["deck_id"], "seq": 2}).encode("utf-8"),
                )
                self.assertEqual(c_s1b, 200)
                s1_path_b = "/" + json.loads(raw_s1b)["stage_url"].split("/", 3)[3]
                self.assertEqual(_http_request(stage_port, "GET", s1_path_b)[0], 200)
                self.assertEqual(_http_request(stage_port, "GET", s1_path_a)[0], 403)
                self.assertEqual(_http_request(stage_port, "GET", s2_path_b)[0], 200)

                c_stale, _, raw_stale = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": s1_id, "deck_id": deck_a["deck_id"], "seq": 1}).encode("utf-8"),
                )
                self.assertEqual(c_stale, 200)
                self.assertTrue(json.loads(raw_stale)["stale"])
                self.assertIsNone(json.loads(raw_stale)["stage_url"])
                self.assertEqual(_http_request(stage_port, "GET", s1_path_b)[0], 200)
                self.assertEqual(_http_request(stage_port, "GET", s1_path_a)[0], 403)

                # Clearing Session 1 revokes Session 1's B lease while leaving Session 2's lease intact.
                c_s1_clr, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": s1_id, "deck_id": None}).encode("utf-8"),
                )
                self.assertEqual(c_s1_clr, 200)
                self.assertEqual(_http_request(stage_port, "GET", s1_path_b)[0], 403)
                self.assertEqual(_http_request(stage_port, "GET", s2_path_b)[0], 200)

                # Re-select Deck A on Session 1 to test BUILD.json, traversal, PDF & teacher asset blocks.
                _, _, raw_s1a2 = _http_request(
                    port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": s1_id, "deck_id": deck_a["deck_id"]}).encode("utf-8"),
                )
                tok_a2 = json.loads(raw_s1a2)["stage_url"].split("/")[4]
                self.assertNotEqual(tok_a2, s1_token_a)
                c_build, _, _ = _http_request(stage_port, "GET", f"/s/{tok_a2}/BUILD.json")
                self.assertEqual(c_build, 403)
                c_trav, _, _ = _http_request(stage_port, "GET", f"/s/{tok_a2}/../../teachinghub.json")
                self.assertEqual(c_trav, 403)

                # Even if a PDF or teacher-named asset is planted inside a deck directory, stage rejects it.
                deck_dir = ws / "courses" / "Calculus_I" / "projection" / "L01_limits"
                _write_minimal_pdf(deck_dir / "leaked_handout.pdf", "Should not serve from stage")
                (deck_dir / "teacher_notes.html").write_text("<h1>Teacher Notes</h1>", encoding="utf-8")
                c_pdf, _, _ = _http_request(stage_port, "GET", f"/s/{tok_a2}/leaked_handout.pdf")
                self.assertEqual(c_pdf, 403)
                c_tea, _, _ = _http_request(stage_port, "GET", f"/s/{tok_a2}/teacher_notes.html")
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

    def test_scaffold_workspace_preflights_all_targets_with_zero_writes_on_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # Case 1: existing schedules/course1.csv (no teachinghub.json) -> fail closed, ZERO writes!
            ws_sched_conflict = base / "ws_sched_conflict"
            (ws_sched_conflict / "schedules").mkdir(parents=True)
            existing_csv = b"lesson_id,date,period,title,kind\nKEEP-1,2026-09-01,P1,Keep Me,lesson\n"
            csv_path = ws_sched_conflict / "schedules" / "course1.csv"
            csv_path.write_bytes(existing_csv)

            with self.assertRaises(FileExistsError):
                scaffold_workspace(ws_sched_conflict)

            self.assertEqual(csv_path.read_bytes(), existing_csv)
            self.assertFalse((ws_sched_conflict / "teachinghub.json").exists())
            self.assertFalse((ws_sched_conflict / "schedules" / "holidays.json").exists())
            self.assertFalse((ws_sched_conflict / "courses").exists())

            # Case 2: existing schedules/holidays.json (no teachinghub.json) -> fail closed, ZERO writes!
            ws_hol_conflict = base / "ws_hol_conflict"
            (ws_hol_conflict / "schedules").mkdir(parents=True)
            existing_hol = b'[{"date":"2026-10-01","name":"Keep Holiday"}]\n'
            hol_path = ws_hol_conflict / "schedules" / "holidays.json"
            hol_path.write_bytes(existing_hol)

            with self.assertRaises(FileExistsError):
                scaffold_workspace(ws_hol_conflict)

            self.assertEqual(hol_path.read_bytes(), existing_hol)
            self.assertFalse((ws_hol_conflict / "teachinghub.json").exists())
            self.assertFalse((ws_hol_conflict / "schedules" / "course1.csv").exists())
            self.assertFalse((ws_hol_conflict / "courses").exists())

            # Case 3: existing empty directory still initializes cleanly.
            ws_empty = base / "ws_empty"
            ws_empty.mkdir()
            res = scaffold_workspace(ws_empty, workspace_name="Empty Init")
            self.assertTrue(res["ok"])
            self.assertTrue((ws_empty / "teachinghub.json").is_file())
            self.assertTrue((ws_empty / "schedules" / "course1.csv").is_file())
            self.assertTrue((ws_empty / "schedules" / "holidays.json").is_file())

    def test_schedule_edit_invalidates_grant_across_catalog_handout_grant_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws")
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,title,kind,topics\n"
                "CALC1-L01,2026-09-07,P1,Limits Intro,lesson,1.1\n"
                ",2026-09-09,P1,Limits Practice Slot,lesson,1.1\n"
                ",2026-09-11,P1,Derivatives Slot,lesson,2.1\n",
                encoding="utf-8",
            )
            student_pdf = ws / "courses" / "Calc1" / "worksheets" / "L01_Limits_Student.pdf"
            _write_minimal_pdf(student_pdf, "Calculus Limits Student Handout")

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
                # 1. Grant slot-derived lesson CALC1@2026-09-09@P1 and verify 200 + allowed=True.
                c_g1, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "lesson_id": "CALC1@2026-09-09@P1",
                            "rel_path": "courses/Calc1/worksheets/L01_Limits_Student.pdf",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_g1, 200)
                c_ok, _, _ = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_ok, 200)
                c_cat0, _, raw_cat0 = _http_request(port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat0, 200)
                cat0 = json.loads(raw_cat0)
                self.assertFalse(cat0["schedule_stale"])
                entry0 = next(
                    l for l in cat0["lessons"] if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1@2026-09-09@P1"
                )
                self.assertTrue(entry0["handout_grant"]["allowed"])

                # 2. Edit calc1.csv directly WITHOUT calling /api/rebuild (swap 09-09 and 09-11).
                (ws / "schedules" / "calc1.csv").write_text(
                    "lesson_id,date,period,title,kind,topics\n"
                    "CALC1-L01,2026-09-07,P1,Limits Intro,lesson,1.1\n"
                    ",2026-09-09,P1,Derivatives Slot,lesson,2.1\n"
                    ",2026-09-11,P1,Limits Practice Slot,lesson,1.1\n",
                    encoding="utf-8",
                )
                c_drift, _, raw_drift = _http_request(
                    port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_drift, 403)
                self.assertEqual(json.loads(raw_drift)["reason_code"], "STALE_SLOT_CONTENT_DRIFT")

                c_cat1, _, raw_cat1 = _http_request(port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat1, 200)
                cat1 = json.loads(raw_cat1)
                self.assertTrue(cat1["schedule_stale"])
                entry1 = next(
                    l for l in cat1["lessons"] if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1@2026-09-09@P1"
                )
                self.assertFalse(entry1["handout_grant"]["allowed"])
                self.assertEqual(entry1["handout_grant"]["reason_code"], "STALE_SLOT_CONTENT_DRIFT")
                self.assertEqual(entry1["title"], "Derivatives Slot")
                self.assertNotEqual(entry1["lesson_content_sha256"], entry0["lesson_content_sha256"])
            finally:
                server.shutdown()
                server.server_close()

            # 3. Restart server (snapshot already exists, so auto_build does NOT rebuild):
            #    stale grant MUST remain blocked consistently, and re-granting against live schedule works.
            server2 = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port2 = server2.bound_port
            same_origin2 = {
                "Origin": f"http://127.0.0.1:{port2}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            t2 = threading.Thread(target=server2.serve_forever, daemon=True)
            t2.start()
            try:
                c_drift2, _, raw_drift2 = _http_request(
                    port2, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_drift2, 403)
                self.assertEqual(json.loads(raw_drift2)["reason_code"], "STALE_SLOT_CONTENT_DRIFT")

                c_cat2, _, raw_cat2 = _http_request(port2, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat2, 200)
                cat2 = json.loads(raw_cat2)
                self.assertTrue(cat2["schedule_stale"])
                entry2 = next(
                    l for l in cat2["lessons"] if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1@2026-09-09@P1"
                )
                self.assertFalse(entry2["handout_grant"]["allowed"])
                self.assertEqual(entry2["handout_grant"]["reason_code"], "STALE_SLOT_CONTENT_DRIFT")

                # Re-granting against live schedule succeeds immediately and matches CLI check.
                c_g2, _, _ = _http_request(
                    port2,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin2,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "lesson_id": "CALC1@2026-09-09@P1",
                            "rel_path": "courses/Calc1/worksheets/L01_Limits_Student.pdf",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_g2, 200)
                c_regranted, _, _ = _http_request(
                    port2, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_regranted, 200)

                # CLI projection check agrees with HTTP.
                env = dict(os.environ)
                env["PYTHONPATH"] = str(REPO_ROOT)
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
                        "CALC1",
                        "--lesson",
                        "CALC1@2026-09-09@P1",
                    ],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=True,
                )
                chk_results = json.loads(p_chk.stdout)["results"]
                self.assertEqual(len(chk_results), 1)
                self.assertTrue(chk_results[0]["allowed"])

                # 4. Corrupt schedule on disk (duplicate slot_derived conflict) -> fail closed everywhere.
                (ws / "schedules" / "calc1.csv").write_text(
                    "date,period,title,kind\n"
                    "2026-09-09,P1,Conflict A,lesson\n"
                    "2026-09-09,P1,Conflict B,lesson\n",
                    encoding="utf-8",
                )
                c_bad_ho, _, raw_bad_ho = _http_request(
                    port2, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1@2026-09-09@P1"
                )
                self.assertEqual(c_bad_ho, 403)
                self.assertEqual(json.loads(raw_bad_ho)["reason_code"], "SCHEDULE_UNREADABLE_REBUILD_REQUIRED")

                c_bad_cat, _, raw_bad_cat = _http_request(port2, "GET", "/api/projection/catalog")
                self.assertEqual(c_bad_cat, 200)
                bad_cat = json.loads(raw_bad_cat)
                self.assertTrue(bad_cat["schedule_stale"])
                self.assertIsNotNone(bad_cat["schedule_error"])
                self.assertTrue(
                    all(
                        (not l["handout_grant"]["allowed"])
                        and l["handout_grant"]["reason_code"] == "SCHEDULE_UNREADABLE_REBUILD_REQUIRED"
                        for l in bad_cat["lessons"]
                    )
                )

                c_bad_gr, _, raw_bad_gr = _http_request(
                    port2,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin2,
                    body=json.dumps(
                        {
                            "course_id": "CALC1",
                            "lesson_id": "CALC1@2026-09-09@P1",
                            "rel_path": "courses/Calc1/worksheets/L01_Limits_Student.pdf",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(c_bad_gr, 409)
                self.assertEqual(json.loads(raw_bad_gr)["reason_code"], "SCHEDULE_UNREADABLE_REBUILD_REQUIRED")
            finally:
                server2.shutdown()
                server2.server_close()

    def test_pointer_lesson_prefers_today_or_next_and_never_falls_back_to_history(self) -> None:
        today = "2026-12-19"
        self.assertEqual(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "H1", "date": "2026-12-18"},
                    {"course_id": "C1", "lesson_id": "T1", "date": "2026-12-19"},
                    {"course_id": "C1", "lesson_id": "F1", "date": "2026-12-20"},
                ],
                today_iso=today,
            ),
            {"course_id": "C1", "lesson_id": "T1"},
        )
        self.assertEqual(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "H1", "date": "2026-12-18"},
                    {"course_id": "C1", "lesson_id": "F1", "date": "2026-12-22"},
                ],
                today_iso=today,
            ),
            {"course_id": "C1", "lesson_id": "F1"},
        )
        self.assertIsNone(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "H1", "date": "2026-09-07"},
                    {"course_id": "C1", "lesson_id": "H2", "date": "2026-09-09"},
                ],
                today_iso=today,
            )
        )

        # Verify live HTTP /api/projection/catalog returns pointer_lesson=None on all-history demo.
        with tempfile.TemporaryDirectory() as tmp:
            ws = prepare_demo_runtime(repo_root=REPO_ROOT, runtime_parent=Path(tmp))
            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                code, _, raw = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(code, 200)
                cat = json.loads(raw)
                self.assertIsNone(cat["pointer_lesson"])
                self.assertEqual(cat["capabilities"]["allow_local_file_actions"], False)
                self.assertGreaterEqual(len(cat["courses"]), 2)
                calc_l01 = next(l for l in cat["lessons"] if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1-L01")
                self.assertEqual(calc_l01["topics"], ["1.1", "1.2"])
                self.assertTrue(calc_l01["handout_grant"]["allowed"])
                self.assertGreaterEqual(len(calc_l01["decks"]), 1)

                # Verify real sanitized AB U1 student handout PDF is delivered 200 and starts with %PDF-.
                c_ho, _, raw_ho = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01",
                )
                self.assertEqual(c_ho, 200)
                self.assertTrue(raw_ho.startswith(b"%PDF-"))
                self.assertGreater(len(raw_ho), 10000)

                # Verify static_only stage delivers multi-screen vector AB U1 Continuity deck with zero scripts.
                same_origin = {
                    "Origin": f"http://127.0.0.1:{server.bound_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_sel, _, raw_sel = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": None, "deck_id": calc_l01["decks"][0]["deck_id"], "seq": 1}).encode("utf-8"),
                )
                self.assertEqual(c_sel, 200, raw_sel)
                sel_data = json.loads(raw_sel)
                stage_url = sel_data["stage_url"]
                parsed = urllib.parse.urlparse(stage_url)

                # Step 4 R3 P1: Before stage entry HTML is delivered, session/status must report delivered=False!
                c_st0, _, raw_st0 = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/status",
                    headers=same_origin,
                    body=json.dumps({
                        "session_id": sel_data["session_id"],
                        "lease_token": sel_data["lease_token"],
                        "deck_id": sel_data["deck_id"],
                        "seq": sel_data["seq"],
                    }).encode("utf-8"),
                )
                self.assertEqual(c_st0, 200)
                st0 = json.loads(raw_st0)
                self.assertEqual(st0["active"], True)
                self.assertEqual(st0["delivered"], False)
                self.assertEqual(st0["reason_code"], "ENTRY_NOT_DELIVERED")

                c_deck, hdrs_deck, raw_deck = _http_request(parsed.port, "GET", parsed.path)
                self.assertEqual(c_deck, 200)
                self.assertNotIn("access-control-allow-origin", hdrs_deck)
                self.assertIn(f"http://127.0.0.1:{server.bound_port}", hdrs_deck.get("timing-allow-origin", ""))

                # After 200 delivery, session/status confirms delivered=True with exact entry_bytes.
                c_st1, _, raw_st1 = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/status",
                    headers=same_origin,
                    body=json.dumps({
                        "session_id": sel_data["session_id"],
                        "lease_token": sel_data["lease_token"],
                        "deck_id": sel_data["deck_id"],
                        "seq": sel_data["seq"],
                    }).encode("utf-8"),
                )
                self.assertEqual(c_st1, 200)
                st1 = json.loads(raw_st1)
                self.assertEqual(st1["active"], True)
                self.assertEqual(st1["delivered"], True)
                self.assertEqual(st1["delivery_status"], 200)
                self.assertEqual(st1["entry_bytes"], len(raw_deck))
                self.assertEqual(st1["reason_code"], "DELIVERED")

                # Switching session to None immediately invalidates prior lease status (LEASE_INACTIVE).
                c_clr, _, _ = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"session_id": sel_data["session_id"], "deck_id": None, "seq": 2}).encode("utf-8"),
                )
                self.assertEqual(c_clr, 200)
                c_st2, _, raw_st2 = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/status",
                    headers=same_origin,
                    body=json.dumps({
                        "session_id": sel_data["session_id"],
                        "lease_token": sel_data["lease_token"],
                        "deck_id": sel_data["deck_id"],
                        "seq": sel_data["seq"],
                    }).encode("utf-8"),
                )
                self.assertEqual(c_st2, 200)
                st2 = json.loads(raw_st2)
                self.assertEqual(st2["active"], False)
                self.assertEqual(st2["delivered"], False)
                self.assertEqual(st2["reason_code"], "LEASE_INACTIVE")
                deck_txt = raw_deck.decode("utf-8")
                self.assertIn("Limits and Continuity", deck_txt)
                self.assertIn("data:image/svg+xml;base64,", deck_txt)
                self.assertNotIn("<script", deck_txt.lower())
                self.assertIn("script-src 'none'", hdrs_deck.get("content-security-policy", ""))

                # Real Dec 2026 R3 U1L4 16-screen Continuity deck: verify Q4/K4 jump discontinuity at x=0
                # matches the embedded TikZ SVG (left limit = 2, right limit = -1, f(0) = -1) with KaTeX typography.
                self.assertEqual(calc_l01["decks"][0]["screens"], 16)
                self.assertEqual(calc_l01["decks"][0]["code"], "U1L4")
                self.assertEqual(calc_l01["decks"][0]["core"], ["K1–K7", "Q1–Q7"])
                self.assertIn("KaTeX_Main", deck_txt)
                self.assertEqual(len(re.findall(r'<section class="th-screen"', deck_txt)), 16)
                m_q4 = re.search(
                    r'<section class="th-screen" id="screen-6" data-key="Q4">([\s\S]*?)</section>\n<section class="th-screen" id="screen-7"',
                    deck_txt,
                )
                self.assertIsNotNone(m_q4)
                q4_html = m_q4.group(1)
                self.assertIn(r"\lim\limits_{x\to0^-}f(x)=2", q4_html)
                self.assertIn(r"\lim\limits_{x\to0^+}f(x)=-1", q4_html)
                self.assertIn("f(0)=-1", q4_html)
                self.assertNotIn(r"\lim\limits_{x\to0^+}f(x)=1", q4_html)
                m_svg4 = re.search(r'data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)', q4_html)
                self.assertIsNotNone(m_svg4)
                import base64
                svg4_xml = base64.b64decode(m_svg4.group(1)).decode("utf-8")
                # SVG open circle at (0, 2) -> (200.74463, 117.09961) and solid dot at (0, -1) -> (200.74463, 54.36768).
                self.assertIn("M200.74463 117.09961", svg4_xml)
                self.assertIn("M200.74463 54.36768", svg4_xml)

                # Step 4 R2 P1-3: CALC1-L02 schedule, index, and opened practice PDF must match Derivatives / Rate of Change.
                c_idx, _, raw_idx = _http_request(server.bound_port, "GET", "/api/index")
                self.assertEqual(c_idx, 200)
                idx_payload = json.loads(raw_idx)
                l02_slot = next(s for s in idx_payload["schedules"] if s["course_id"] == "CALC1" and s["lesson_id"] == "CALC1-L02")
                self.assertEqual(l02_slot["title"], "Derivatives as Instantaneous Rates")
                self.assertEqual(l02_slot["topics"], ["2.1"])
                l02_mat = next(
                    m for m in idx_payload["materials"]
                    if m["rel"] == "courses/Calculus_I/worksheets/CALC1-L02_Derivatives_Practice.pdf"
                )
                self.assertEqual(l02_mat["lesson_id"], "CALC1-L02")
                c_l02, _, raw_l02 = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/file?rel=courses/Calculus_I/worksheets/CALC1-L02_Derivatives_Practice.pdf",
                )
                self.assertEqual(c_l02, 200)
                self.assertTrue(raw_l02.startswith(b"%PDF-"))
                self.assertIn(b"Average and Instantaneous Rate of Change", raw_l02)
                self.assertIn(b"Unit 2 Lesson 1 Derivatives Practice", raw_l02)
                self.assertNotIn(b"Limit Laws", raw_l02)

                # APMath-grade Physics I R3 demo deck + granted 2-page student worksheet PDF.
                phys_l01 = next(l for l in cat["lessons"] if l["course_id"] == "PHYS1" and l["lesson_id"] == "PHYS1-L01")
                self.assertEqual(phys_l01["decks"][0]["screens"], 4)
                self.assertEqual(phys_l01["decks"][0]["code"], "U1L1")
                self.assertTrue(phys_l01["handout_grant"]["allowed"])
                c_pho, _, raw_pho = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01",
                )
                self.assertEqual(c_pho, 200)
                self.assertTrue(raw_pho.startswith(b"%PDF-"))
                self.assertIn(b"audience:student; course:PHYS1; lesson:PHYS1-L01; topic:1.1", raw_pho)

                c_psel, _, raw_psel = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({
                        "session_id": sel_data["session_id"],
                        "deck_id": phys_l01["decks"][0]["deck_id"],
                        "seq": 3,
                    }).encode("utf-8"),
                )
                self.assertEqual(c_psel, 200, raw_psel)
                psel_data = json.loads(raw_psel)
                p_parsed = urllib.parse.urlparse(psel_data["stage_url"])
                c_pdeck, hdrs_pdeck, raw_pdeck = _http_request(p_parsed.port, "GET", p_parsed.path)
                self.assertEqual(c_pdeck, 200)
                pdeck_txt = raw_pdeck.decode("utf-8")
                self.assertEqual(len(re.findall(r'<section class="th-screen"', pdeck_txt)), 4)
                self.assertIn("Physics Kinematics Deck", pdeck_txt)
                self.assertIn("KaTeX_Main", pdeck_txt)
                self.assertIn("data:image/svg+xml;base64,", pdeck_txt)
                self.assertNotIn("<script", pdeck_txt.lower())
                self.assertIn("script-src 'none'", hdrs_pdeck.get("content-security-policy", ""))
                # Prompt screens (<article class="paper">) must NEVER reveal ws-fill answers before Answer is toggled.
                for label, html_doc in (("CALC1", deck_txt), ("PHYS1", pdeck_txt)):
                    papers = re.findall(r'<article class="paper"[^>]*>([\s\S]*?)</article>', html_doc)
                    self.assertGreater(len(papers), 0, label)
                    for paper in papers:
                        self.assertNotIn("ws-fill", paper, f"{label} student prompt leaked ws-fill answer")
                self.assertIn('<mark class="ws-fill', pdeck_txt)

                # Markdown notes must serve inline as text/plain; charset=utf-8 so browsers preview instead of downloading.
                c_md, hdrs_md, raw_md = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/file?rel=courses/Physics_I/notes/PHYS1-L01_Kinematics_Booklet_Student_v2.md",
                )
                self.assertEqual(c_md, 200)
                self.assertEqual(hdrs_md.get("content-type"), "text/plain; charset=utf-8")
                self.assertIn("inline", hdrs_md.get("content-disposition", ""))
                self.assertIn(b"Physics I Unit 1 Kinematics Booklet", raw_md)
            finally:
                server.shutdown()
                server.server_close()

    def test_stage_url_percent_encoding_and_delivery_status_for_spaces_and_cjk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_url_encoding")
            space_dir = ws / "courses" / "Calc1" / "projection" / "L01_space"
            cjk_dir = ws / "courses" / "Phys1" / "projection" / "L01_cjk"
            space_dir.mkdir(parents=True, exist_ok=True)
            cjk_dir.mkdir(parents=True, exist_ok=True)
            (space_dir / "BUILD.json").write_text(
                json.dumps({"title": "Continuity Space Deck", "lesson_id": "CALC1-L01", "entry_html": "Continuity lesson.html"}),
                encoding="utf-8",
            )
            (space_dir / "Continuity lesson.html").write_text(
                "<!doctype html><html><body><h1>Continuity Space Entry</h1></body></html>",
                encoding="utf-8",
            )
            (cjk_dir / "BUILD.json").write_text(
                json.dumps({"title": "微积分中文课件", "lesson_id": "PHYS1-L01", "entry_html": "微积分 连续性.html"}),
                encoding="utf-8",
            )
            (cjk_dir / "微积分 连续性.html").write_text(
                "<!doctype html><html><head><meta charset='utf-8'></head><body><h1>微积分连续性</h1></body></html>",
                encoding="utf-8",
            )
            server = create_server(ws, port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                c_cat, _, raw_cat = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                cat = json.loads(raw_cat)
                space_deck = next(
                    d for l in cat["lessons"] for d in l["decks"] if d["entry_rel"] == "Continuity lesson.html"
                )
                cjk_deck = next(
                    d for l in cat["lessons"] for d in l["decks"] if d["entry_rel"] == "微积分 连续性.html"
                )
                same_origin = {
                    "Origin": f"http://127.0.0.1:{server.bound_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                sid = None
                for seq_num, (deck, expected_suffix) in enumerate(
                    [
                        (space_deck, "/Continuity%20lesson.html"),
                        (cjk_deck, "/%E5%BE%AE%E7%A7%AF%E5%88%86%20%E8%BF%9E%E7%BB%AD%E6%80%A7.html"),
                    ],
                    start=1,
                ):
                    c_sel, _, raw_sel = _http_request(
                        server.bound_port,
                        "POST",
                        "/api/projection/session/select",
                        headers=same_origin,
                        body=json.dumps({"session_id": sid, "deck_id": deck["deck_id"], "seq": seq_num}).encode("utf-8"),
                    )
                    self.assertEqual(c_sel, 200, raw_sel)
                    sel_data = json.loads(raw_sel)
                    sid = sel_data["session_id"]
                    self.assertTrue(sel_data["stage_url"].endswith(expected_suffix), sel_data["stage_url"])
                    parsed = urllib.parse.urlparse(sel_data["stage_url"])
                    c_doc, hdrs_doc, raw_doc = _http_request(parsed.port, "GET", parsed.path)
                    self.assertEqual(c_doc, 200)
                    self.assertIn(f"http://127.0.0.1:{server.bound_port}", hdrs_doc.get("timing-allow-origin", ""))
                    c_st, _, raw_st = _http_request(
                        server.bound_port,
                        "POST",
                        "/api/projection/session/status",
                        headers=same_origin,
                        body=json.dumps({
                            "session_id": sid,
                            "lease_token": sel_data["lease_token"],
                            "deck_id": sel_data["deck_id"],
                            "seq": sel_data["seq"],
                        }).encode("utf-8"),
                    )
                    self.assertEqual(c_st, 200)
                    st = json.loads(raw_st)
                    self.assertEqual(st["active"], True)
                    self.assertEqual(st["delivered"], True)
                    self.assertEqual(st["delivery_status"], 200)
                    self.assertEqual(st["entry_bytes"], len(raw_doc))
            finally:
                server.shutdown()
                server.server_close()

    def test_revoke_uses_live_config_ledger_and_blocks_handout_display(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(
                Path(tmp) / "ws_live_revoke",
                extra_config={
                    "projection": {
                        "enabled": True,
                        "static_only": True,
                        "student_grants_file": ".teachinghub/grants_old.json",
                    }
                },
            )
            calc_rel = "courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf"
            server = create_server(ws, port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                same_origin = {
                    "Origin": f"http://127.0.0.1:{server.bound_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # 1. Seed an active grant in the initial (old) ledger.
                c_g1, _, raw_g1 = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01", "rel_path": calc_rel}).encode("utf-8"),
                )
                self.assertEqual(c_g1, 200, raw_g1)
                self.assertTrue((ws / ".teachinghub" / "grants_old.json").is_file())

                # 2. Switch teachinghub.json on disk to a new ledger WITHOUT calling /api/rebuild.
                cfg_path = ws / "teachinghub.json"
                cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
                cfg_data["projection"]["student_grants_file"] = ".teachinghub/grants_new.json"
                cfg_path.write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")

                # 3. Grant through HTTP -> writes active grant to live grants_new.json and serves handout.
                c_g2, _, raw_g2 = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01", "rel_path": calc_rel}).encode("utf-8"),
                )
                self.assertEqual(c_g2, 200, raw_g2)
                c_ho_before, _, ho_bytes = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01",
                )
                self.assertEqual(c_ho_before, 200)
                self.assertTrue(ho_bytes.startswith(b"%PDF-"))

                # 4. Revoke through HTTP -> MUST revoke live grants_new.json so actual display endpoint rejects.
                c_rev, _, raw_rev = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/revoke",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01"}).encode("utf-8"),
                )
                self.assertEqual(c_rev, 200, raw_rev)
                self.assertEqual(json.loads(raw_rev)["grant"]["status"], "revoked")

                c_ho_after, _, ho_denied_raw = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01",
                )
                self.assertEqual(c_ho_after, 403, ho_denied_raw)
                self.assertEqual(json.loads(ho_denied_raw)["reason_code"], "GRANT_INACTIVE")

                c_cat, _, cat_raw = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                calc_slot = next(
                    l for l in json.loads(cat_raw)["lessons"]
                    if l["course_id"] == "CALC1" and l["lesson_id"] == "CALC1-L01"
                )
                self.assertFalse(calc_slot["handout_grant"]["allowed"])
                self.assertEqual(calc_slot["handout_grant"]["reason_code"], "GRANT_INACTIVE")

                # Confirm grants_new.json was revoked while stale grants_old.json remained untouched.
                new_ledger = json.loads((ws / ".teachinghub" / "grants_new.json").read_text(encoding="utf-8"))
                old_ledger = json.loads((ws / ".teachinghub" / "grants_old.json").read_text(encoding="utf-8"))
                self.assertEqual(new_ledger["grants"][0]["status"], "revoked")
                self.assertEqual(old_ledger["grants"][0]["status"], "active")

                # 5. Negative controls: unreadable live config fails closed (409), disabled projection returns 403.
                cfg_backup = cfg_path.read_text(encoding="utf-8")
                cfg_path.write_text("{corrupt json", encoding="utf-8")
                c_corrupt, _, raw_corrupt = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/revoke",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01"}).encode("utf-8"),
                )
                self.assertEqual(c_corrupt, 409, raw_corrupt)
                self.assertEqual(json.loads(raw_corrupt)["reason_code"], "CONFIG_UNREADABLE_REBUILD_REQUIRED")

                cfg_disabled = json.loads(cfg_backup)
                cfg_disabled["projection"]["enabled"] = False
                cfg_path.write_text(json.dumps(cfg_disabled, indent=2), encoding="utf-8")
                c_dis, _, _ = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/revoke",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01"}).encode("utf-8"),
                )
                self.assertEqual(c_dis, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_cross_process_concurrent_cli_and_web_grant_revoke_preserve_both(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_concurrent_grants")
            calc_rel = "courses/Calc1/worksheets/U1_1.1_Limits_Worksheet_Student_v2.pdf"
            phys_rel = "courses/Phys1/worksheets/U1_Kinematics_Worksheet_Student.pdf"
            _write_minimal_pdf(ws / phys_rel, "Synthetic Kinematics Student Handout")

            server = create_server(ws, port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                same_origin = {
                    "Origin": f"http://127.0.0.1:{server.bound_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                # Seed CALC1-L01 as active first.
                c_seed, _, raw_seed = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/grant",
                    headers=same_origin,
                    body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01", "rel_path": calc_rel}).encode("utf-8"),
                )
                self.assertEqual(c_seed, 200, raw_seed)

                # Part A: Deterministic cross-process serialization proof.
                # Child process acquires the shared OS ledger lock, signals LOCKED, sleeps 0.25s,
                # revokes CALC1-L01 via revoke_student_handout logic, and releases lock.
                # Meanwhile parent Web server immediately issues POST /api/projection/grant for PHYS1-L01.
                child_script = (
                    "import json, sys, time\n"
                    "from pathlib import Path\n"
                    "from teachinghub.config import load_config\n"
                    "from teachinghub.paths import atomic_write_json, resolve_safe_write_target\n"
                    "from teachinghub.projection_grants import _grants_ledger_lock, load_grants_ledger\n"
                    "cfg = load_config(Path(sys.argv[1]))\n"
                    "with _grants_ledger_lock(cfg):\n"
                    "    sys.stdout.write('LOCKED\\n')\n"
                    "    sys.stdout.flush()\n"
                    "    time.sleep(0.25)\n"
                    "    ledger = load_grants_ledger(cfg)\n"
                    "    for g in ledger['grants']:\n"
                    "        if g['course_id'] == 'CALC1' and g['lesson_id'] == 'CALC1-L01':\n"
                    "            g['status'] = 'revoked'\n"
                    "            g['revoked_at'] = '2026-12-20T08:00:00Z'\n"
                    "    target = resolve_safe_write_target(cfg.workspace_root, cfg.projection.student_grants_file)\n"
                    "    atomic_write_json(target, ledger)\n"
                )
                proc_hold = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_script, str(ws)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc_hold.stdout is not None
                    ready_line = proc_hold.stdout.readline().strip()
                    self.assertEqual(ready_line, "LOCKED")
                    t0 = time.monotonic()
                    c_web_grant, _, raw_wg = _http_request(
                        server.bound_port,
                        "POST",
                        "/api/projection/grant",
                        headers=same_origin,
                        body=json.dumps({"course_id": "PHYS1", "lesson_id": "PHYS1-L01", "rel_path": phys_rel}).encode("utf-8"),
                    )
                    elapsed = time.monotonic() - t0
                    out_h, err_h = proc_hold.communicate(timeout=10)
                    self.assertEqual(proc_hold.returncode, 0, err_h)
                finally:
                    if proc_hold.poll() is None:
                        proc_hold.kill()
                        proc_hold.wait(timeout=5)

                self.assertEqual(c_web_grant, 200, raw_wg)
                self.assertGreaterEqual(elapsed, 0.20, f"Web grant did not block on cross-process lock ({elapsed:.3f}s)")

                # Both cross-process updates MUST survive: CALC1 stays revoked AND PHYS1 is active.
                c_calc_ho, _, raw_calc_ho = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01",
                )
                self.assertEqual(c_calc_ho, 403, raw_calc_ho)
                self.assertEqual(json.loads(raw_calc_ho)["reason_code"], "GRANT_INACTIVE")
                c_phys_ho, _, raw_phys_ho = _http_request(
                    server.bound_port,
                    "GET",
                    "/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01",
                )
                self.assertEqual(c_phys_ho, 200)
                self.assertTrue(raw_phys_ho.startswith(b"%PDF-"))

                # Part B: Real parallel CLI subprocess vs Web HTTP across alternating rounds.
                for round_idx in range(6):
                    if round_idx % 2 == 0:
                        # PHYS1 currently active, CALC1 currently revoked -> CLI revokes PHYS1 while Web grants CALC1.
                        cli_proc = subprocess.Popen(
                            [
                                sys.executable, "-B", "-m", "teachinghub",
                                "projection", "revoke",
                                "--workspace", str(ws),
                                "--course", "PHYS1",
                                "--lesson", "PHYS1-L01",
                            ],
                            env=env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                        web_res: dict[str, object] = {}

                        def _do_web_grant() -> None:
                            code, _, raw = _http_request(
                                server.bound_port,
                                "POST",
                                "/api/projection/grant",
                                headers=same_origin,
                                body=json.dumps({
                                    "course_id": "CALC1",
                                    "lesson_id": "CALC1-L01",
                                    "rel_path": calc_rel,
                                }).encode("utf-8"),
                            )
                            web_res["code"] = code
                            web_res["raw"] = raw

                        wt = threading.Thread(target=_do_web_grant)
                        wt.start()
                        cli_out, cli_err = cli_proc.communicate(timeout=15)
                        wt.join(timeout=15)
                        self.assertEqual(cli_proc.returncode, 0, f"round {round_idx} CLI revoke failed: {cli_err}")
                        self.assertEqual(web_res.get("code"), 200, f"round {round_idx} Web grant failed: {web_res}")

                        c_p, _, raw_p = _http_request(
                            server.bound_port, "GET", "/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01"
                        )
                        c_c, _, raw_c = _http_request(
                            server.bound_port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
                        )
                        self.assertEqual(c_p, 403, f"round {round_idx}: CLI revoke overwritten! {raw_p!r}")
                        self.assertEqual(json.loads(raw_p)["reason_code"], "GRANT_INACTIVE")
                        self.assertEqual(c_c, 200, f"round {round_idx}: Web grant lost!")
                        self.assertTrue(raw_c.startswith(b"%PDF-"))
                    else:
                        # CALC1 currently active, PHYS1 currently revoked -> Web revokes CALC1 while CLI grants PHYS1.
                        cli_proc = subprocess.Popen(
                            [
                                sys.executable, "-B", "-m", "teachinghub",
                                "projection", "grant",
                                "--workspace", str(ws),
                                "--course", "PHYS1",
                                "--lesson", "PHYS1-L01",
                                "--file", phys_rel,
                            ],
                            env=env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                        web_res = {}

                        def _do_web_revoke() -> None:
                            code, _, raw = _http_request(
                                server.bound_port,
                                "POST",
                                "/api/projection/revoke",
                                headers=same_origin,
                                body=json.dumps({"course_id": "CALC1", "lesson_id": "CALC1-L01"}).encode("utf-8"),
                            )
                            web_res["code"] = code
                            web_res["raw"] = raw

                        wt = threading.Thread(target=_do_web_revoke)
                        wt.start()
                        cli_out, cli_err = cli_proc.communicate(timeout=15)
                        wt.join(timeout=15)
                        self.assertEqual(cli_proc.returncode, 0, f"round {round_idx} CLI grant failed: {cli_err}")
                        self.assertEqual(web_res.get("code"), 200, f"round {round_idx} Web revoke failed: {web_res}")

                        c_c, _, raw_c = _http_request(
                            server.bound_port, "GET", "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01"
                        )
                        c_p, _, raw_p = _http_request(
                            server.bound_port, "GET", "/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01"
                        )
                        self.assertEqual(c_c, 403, f"round {round_idx}: Web revoke overwritten! {raw_c!r}")
                        self.assertEqual(json.loads(raw_c)["reason_code"], "GRANT_INACTIVE")
                        self.assertEqual(c_p, 200, f"round {round_idx}: CLI grant lost!")
                        self.assertTrue(raw_p.startswith(b"%PDF-"))

                # Ledger remains strictly valid JSON with both records preserved.
                final_ledger = load_grants_ledger(load_config(ws))
                by_key = {(g["course_id"], g["lesson_id"]): g["status"] for g in final_ledger["grants"]}
                self.assertEqual(by_key, {("CALC1", "CALC1-L01"): "revoked", ("PHYS1", "PHYS1-L01"): "active"})
            finally:
                server.shutdown()
                server.server_close()

            # Part C: Symlink lock-file negative control (fail closed).
            cfg = load_config(ws)
            lock_path = ws / _grants_lock_rel_path(cfg)
            if lock_path.exists():
                lock_path.unlink()
            outside = Path(tmp) / "outside_lock"
            outside.write_text("x", encoding="utf-8")
            try:
                os.symlink(outside, lock_path)
            except OSError:
                return
            with self.assertRaises(PathSecurityError):
                revoke_student_handout(cfg, course_id="PHYS1", lesson_id="PHYS1-L01")
            with self.assertRaises(PathSecurityError):
                grant_student_handout(cfg, course_id="CALC1", lesson_id="CALC1-L01", rel_path=calc_rel)

    def test_bilingual_readme_first_grant_workflow_succeeds_from_empty_dir(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        extracted: dict[str, tuple[str, str, str]] = {}
        for doc_name in ("README.md", "README.zh-CN.md"):
            text = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
            self.assertNotIn("courses/Course_1/", text, f"{doc_name} still contains stale Course_1 path")
            m = re.search(
                r"projection grant\s*\\\s*\n"
                r"\s*--workspace\s+\./my-workspace\s*\\\s*\n"
                r"\s*--course\s+(\S+)\s*\\\s*\n"
                r"\s*--lesson\s+(\S+)\s*\\\s*\n"
                r"\s*--file\s+(\S+)",
                text,
            )
            self.assertIsNotNone(m, f"{doc_name} missing expected projection grant CLI example")
            assert m is not None
            extracted[doc_name] = (m.group(1), m.group(2), m.group(3))
            # Verify the documented pre-build handout placement matches the grant target path.
            self.assertIn(f"./my-workspace/{m.group(3)}", text, f"{doc_name} must document placing {m.group(3)} before build")
        self.assertEqual(extracted["README.md"], extracted["README.zh-CN.md"])
        course_id, lesson_id, file_rel = extracted["README.md"]

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "my-workspace"
            p_init = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "init", "--workspace", str(ws), "--name", "My Courses", "--locale", "en"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_init.returncode, 0, p_init.stderr)
            # Parent directory referenced by README MUST already exist immediately after `init`.
            target_pdf = ws / file_rel
            self.assertTrue(target_pdf.parent.is_dir(), f"init did not create {target_pdf.parent}")
            _write_minimal_pdf(target_pdf, "First Student Handout Practice")

            p_build = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "build", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_build.returncode, 0, p_build.stderr)

            p_grant = subprocess.run(
                [
                    sys.executable, "-B", "-m", "teachinghub", "projection", "grant",
                    "--workspace", str(ws),
                    "--course", course_id,
                    "--lesson", lesson_id,
                    "--file", file_rel,
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_grant.returncode, 0, p_grant.stderr)

            p_check = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "projection", "check", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_check.returncode, 0, p_check.stderr)
            payload = json.loads(p_check.stdout)
            matched = next(r for r in payload["results"] if r["course_id"] == course_id and r["lesson_id"] == lesson_id)
            self.assertTrue(matched["allowed"])
            self.assertEqual(matched["file_rel"], file_rel)

    def test_projection_catalog_deduplicates_student_candidates_per_course_100x100(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_bulk_catalog"
            (ws / "schedules").mkdir(parents=True)
            ws_dir = ws / "courses" / "Bulk1" / "worksheets"
            ws_dir.mkdir(parents=True)

            csv_lines = ["lesson_id,date,period,start_time,end_time,title,kind,topics,notes"]
            for idx in range(1, 101):
                day_offset = idx - 1
                month = 9 + (day_offset // 28)
                day = (day_offset % 28) + 1
                lid = f"BULK1-L{idx:03d}"
                csv_lines.append(f"{lid},2026-{month:02d}-{day:02d},P1,08:30,09:20,Lesson {idx},lesson,1.1,Note {idx}")
                _write_minimal_pdf(ws_dir / f"U1_L{idx:03d}_Student.pdf", f"Synthetic student worksheet {idx}")
            (ws / "schedules" / "bulk1.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            (ws / "teachinghub.json").write_text(
                json.dumps(
                    {
                        "schema_version": "teachinghub-config-1",
                        "workspace_name": "Bulk Catalog Perf Workspace",
                        "locale": "en",
                        "server": {"host": "127.0.0.1", "port": 8787},
                        "courses": [
                            {
                                "id": "BULK1",
                                "name": "Bulk Course",
                                "short": "Bulk",
                                "color": "#2C5D82",
                                "root": "courses/Bulk1",
                                "schedule": {"format": "csv", "path": "schedules/bulk1.csv"},
                                "topics": {"1.1": "Topic 1"},
                            }
                        ],
                        "projection": {"enabled": True, "static_only": True},
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            cfg = load_config(ws)
            grant_student_handout(
                cfg,
                course_id="BULK1",
                lesson_id="BULK1-L001",
                rel_path="courses/Bulk1/worksheets/U1_L001_Student.pdf",
            )
            grant_student_handout(
                cfg,
                course_id="BULK1",
                lesson_id="BULK1-L002",
                rel_path="courses/Bulk1/worksheets/U1_L002_Student.pdf",
            )
            revoke_student_handout(cfg, course_id="BULK1", lesson_id="BULK1-L002")

            server = create_server(ws, port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                code, _, raw = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(code, 200)
                self.assertLess(len(raw), 180_000, f"catalog payload unexpectedly large: {len(raw)} bytes")
                cat = json.loads(raw)
                self.assertEqual(len(cat["lessons"]), 100)
                cands_by_course = cat.get("student_candidates_by_course") or {}
                self.assertEqual(len(cands_by_course.get("BULK1") or []), 100)
                self.assertEqual(len({c["rel"] for c in cands_by_course["BULK1"]}), 100)
                for lesson in cat["lessons"]:
                    self.assertNotIn("student_candidates", lesson)

                by_lid = {l["lesson_id"]: l["handout_grant"] for l in cat["lessons"]}
                self.assertTrue(by_lid["BULK1-L001"]["allowed"])
                self.assertEqual(by_lid["BULK1-L001"]["file_rel"], "courses/Bulk1/worksheets/U1_L001_Student.pdf")
                self.assertFalse(by_lid["BULK1-L002"]["allowed"])
                self.assertEqual(by_lid["BULK1-L002"]["reason_code"], "GRANT_INACTIVE")
                for idx in range(3, 101):
                    g = by_lid[f"BULK1-L{idx:03d}"]
                    self.assertFalse(g["allowed"])
                    self.assertEqual(g["reason_code"], "GRANT_MISSING")

                # Real handout delivery endpoint still obeys per-lesson grants strictly.
                c1, _, pdf1 = _http_request(server.bound_port, "GET", "/api/projection/handout?course_id=BULK1&lesson_id=BULK1-L001")
                c2, _, _ = _http_request(server.bound_port, "GET", "/api/projection/handout?course_id=BULK1&lesson_id=BULK1-L002")
                self.assertEqual(c1, 200)
                self.assertTrue(pdf1.startswith(b"%PDF-"))
                self.assertEqual(c2, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_projection_startup_toggle_requires_restart_and_never_misleads_as_no_decks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = prepare_demo_runtime(repo_root=REPO_ROOT, runtime_parent=Path(tmp))
            cfg_path = ws / "teachinghub.json"
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_obj["projection"]["enabled"] = False
            cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")

            # 1. Start with projection.enabled=false -> stage_server is NOT created; all projection routes return 403.
            server1 = create_server(ws, host="127.0.0.1", port=0, stage_port=0, auto_build=True)
            t1 = threading.Thread(target=server1.serve_forever, daemon=True)
            t1.start()
            try:
                self.assertIsNone(server1.stage_server)
                p1 = server1.bound_port
                same_origin = {
                    "Host": f"127.0.0.1:{p1}",
                    "Origin": f"http://127.0.0.1:{p1}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                for method, ep in (
                    ("GET", "/projection"),
                    ("GET", "/api/projection/catalog"),
                    ("POST", "/api/projection/session/select"),
                    ("POST", "/api/projection/session/status"),
                ):
                    code, _, _ = _http_request(
                        p1,
                        method,
                        ep,
                        headers=same_origin if method == "POST" else None,
                        body=b"{}" if method == "POST" else None,
                    )
                    self.assertEqual(code, 403, f"expected 403 for {method} {ep} while disabled")

                c_st0, _, r_st0 = _http_request(p1, "GET", "/api/stale")
                self.assertEqual(c_st0, 200)
                st0 = json.loads(r_st0)
                self.assertFalse(st0["stale"])
                self.assertFalse(st0["restart_required"])
                self.assertEqual(st0["restart_reasons"], [])

                # 2. Flip projection.enabled=true on disk -> stale + restart_required immediately reported.
                cfg_obj["projection"]["enabled"] = True
                cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
                c_st1, _, r_st1 = _http_request(p1, "GET", "/api/stale")
                self.assertEqual(c_st1, 200)
                st1 = json.loads(r_st1)
                self.assertTrue(st1["stale"])
                self.assertTrue(st1["config_stale"])
                self.assertTrue(st1["restart_required"])
                self.assertIn("projection_stage_not_started", st1["restart_reasons"])

                # 3. Rebuild succeeds (200) and clears index staleness, while explicitly flagging restart_required=True.
                c_rb, _, r_rb = _http_request(p1, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_rb, 200)
                rb = json.loads(r_rb)
                self.assertTrue(rb["restart_required"])
                self.assertIn("projection_stage_not_started", rb["restart_reasons"])

                c_st2, _, r_st2 = _http_request(p1, "GET", "/api/stale")
                st2 = json.loads(r_st2)
                self.assertFalse(st2["stale"])
                self.assertTrue(st2["restart_required"])
                self.assertIn("projection_stage_not_started", st2["restart_reasons"])

                # /api/projection/catalog reports stage_available=False & restart_required=True; session endpoints return 409.
                c_cat, _, r_cat = _http_request(p1, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                cat = json.loads(r_cat)
                self.assertFalse(cat["stage_available"])
                self.assertTrue(cat["restart_required"])
                self.assertIn("projection_stage_not_started", cat["restart_reasons"])
                self.assertIsNone(cat["stage_origin"])

                c_sel, _, r_sel = _http_request(
                    p1, "POST", "/api/projection/session/select", headers=same_origin, body=b"{}"
                )
                self.assertEqual(c_sel, 409)
                sel_err = json.loads(r_sel)
                self.assertEqual(sel_err["reason_code"], "PROJECTION_STAGE_RESTART_REQUIRED")
                self.assertTrue(sel_err["restart_required"])

                # 4. Change server.port on disk -> server_port_changed also surfaced in restart_reasons.
                orig_port = cfg_obj["server"]["port"]
                cfg_obj["server"]["port"] = orig_port + 1
                cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
                _, _, r_st_port = _http_request(p1, "GET", "/api/stale")
                st_port = json.loads(r_st_port)
                self.assertIn("server_port_changed", st_port["restart_reasons"])
                cfg_obj["server"]["port"] = orig_port

                # 5. Flip projection.enabled back to false -> immediately returns 403 and clears restart_required after rebuild.
                cfg_obj["projection"]["enabled"] = False
                cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
                for method, ep in (
                    ("GET", "/projection"),
                    ("GET", "/api/projection/catalog"),
                    ("POST", "/api/projection/session/select"),
                ):
                    code, _, _ = _http_request(
                        p1,
                        method,
                        ep,
                        headers=same_origin if method == "POST" else None,
                        body=b"{}" if method == "POST" else None,
                    )
                    self.assertEqual(code, 403, f"expected 403 after disabling {method} {ep}")
                c_rb2, _, r_rb2 = _http_request(p1, "POST", "/api/rebuild", headers=same_origin, body=b"{}")
                self.assertEqual(c_rb2, 200)
                self.assertFalse(json.loads(r_rb2)["restart_required"])
            finally:
                server1.shutdown()
                server1.server_close()

            # 6. Enable projection and restart TeachingHub without modifying any decks -> decks appear and select returns 200!
            cfg_obj["projection"]["enabled"] = True
            cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
            server2 = create_server(ws, host="127.0.0.1", port=0, stage_port=0, auto_build=True)
            t2 = threading.Thread(target=server2.serve_forever, daemon=True)
            t2.start()
            try:
                self.assertIsNotNone(server2.stage_server)
                p2 = server2.bound_port
                same_origin2 = {
                    "Host": f"127.0.0.1:{p2}",
                    "Origin": f"http://127.0.0.1:{p2}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_cat2, _, r_cat2 = _http_request(p2, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat2, 200)
                cat2 = json.loads(r_cat2)
                self.assertTrue(cat2["stage_available"])
                self.assertFalse(cat2["restart_required"])
                decks = [d for l in cat2["lessons"] for d in l.get("decks", [])]
                self.assertGreaterEqual(len(decks), 2)

                c_sel2, _, r_sel2 = _http_request(
                    p2,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin2,
                    body=json.dumps({"deck_id": decks[0]["deck_id"], "seq": 1}).encode("utf-8"),
                )
                self.assertEqual(c_sel2, 200)
                sel2 = json.loads(r_sel2)
                self.assertTrue(sel2["stage_url"].startswith(f"http://127.0.0.1:{server2.stage_port}/s/"))

                parsed_stage = urllib.parse.urlparse(sel2["stage_url"])
                c_deck_ok, _, _ = _http_request(server2.stage_port, "GET", parsed_stage.path)
                self.assertEqual(c_deck_ok, 200)

                # 7. Flipping projection.enabled from true -> false while running immediately blocks BOTH hub and stage with 403!
                cfg_obj["projection"]["enabled"] = False
                cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
                c_proj_off, _, _ = _http_request(p2, "GET", "/projection")
                c_cat_off, _, _ = _http_request(p2, "GET", "/api/projection/catalog")
                c_sel_off, _, _ = _http_request(
                    p2, "POST", "/api/projection/session/select", headers=same_origin2, body=b"{}"
                )
                c_stage_off, _, _ = _http_request(server2.stage_port, "GET", parsed_stage.path)
                self.assertEqual(c_proj_off, 403)
                self.assertEqual(c_cat_off, 403)
                self.assertEqual(c_sel_off, 403)
                self.assertEqual(c_stage_off, 403)

                _, _, r_st_off = _http_request(p2, "GET", "/api/stale")
                st_off = json.loads(r_st_off)
                self.assertTrue(st_off["restart_required"])
                self.assertIn("projection_stage_stop_requires_restart", st_off["restart_reasons"])
            finally:
                server2.shutdown()
                server2.server_close()

    def test_pointer_lesson_time_aware_p2_p10_afternoon_untimed_and_overlap(self) -> None:
        today = "2026-12-19"
        p2_p10 = [
            {
                "course_id": "C1",
                "lesson_id": "L-P10",
                "date": today,
                "period": "P10",
                "start_time": "14:00",
                "end_time": "15:00",
            },
            {
                "course_id": "C1",
                "lesson_id": "L-P2",
                "date": today,
                "period": "P2",
                "start_time": "08:30",
                "end_time": "09:20",
            },
            {
                "course_id": "C1",
                "lesson_id": "L-NEXT",
                "date": "2026-12-20",
                "period": "P1",
                "start_time": "08:30",
                "end_time": "09:20",
            },
        ]
        # Before morning class -> P2 (never P10).
        self.assertEqual(
            _select_pointer_lesson(p2_p10, today_iso=today, now_time="08:00"),
            {"course_id": "C1", "lesson_id": "L-P2"},
        )
        # During morning class -> P2.
        self.assertEqual(
            _select_pointer_lesson(p2_p10, today_iso=today, now_time="08:50"),
            {"course_id": "C1", "lesson_id": "L-P2"},
        )
        # Afternoon reopen after P2 ended -> P10 (never stale morning P2).
        self.assertEqual(
            _select_pointer_lesson(p2_p10, today_iso=today, now_time="13:30"),
            {"course_id": "C1", "lesson_id": "L-P10"},
        )
        # During afternoon P10 -> P10.
        self.assertEqual(
            _select_pointer_lesson(p2_p10, today_iso=today, now_time="14:20"),
            {"course_id": "C1", "lesson_id": "L-P10"},
        )
        # After all today's classes finished -> advances to next future day's first class.
        self.assertEqual(
            _select_pointer_lesson(p2_p10, today_iso=today, now_time="15:30"),
            {"course_id": "C1", "lesson_id": "L-NEXT"},
        )
        # After all today's classes finished with NO future day -> None.
        self.assertIsNone(
            _select_pointer_lesson(p2_p10[:2], today_iso=today, now_time="16:00")
        )

        # Untimed lessons: natural period ordering picks P2 ahead of P10; tied/missing periods return None.
        self.assertEqual(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "U-P10", "date": today, "period": "P10"},
                    {"course_id": "C1", "lesson_id": "U-P2", "date": today, "period": "P2"},
                ],
                today_iso=today,
                now_time="10:00",
            ),
            {"course_id": "C1", "lesson_id": "U-P2"},
        )
        self.assertIsNone(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "U-A", "date": today, "period": ""},
                    {"course_id": "C2", "lesson_id": "U-B", "date": today, "period": ""},
                ],
                today_iso=today,
                now_time="10:00",
            )
        )
        self.assertIsNone(
            _select_pointer_lesson(
                [
                    {"course_id": "C1", "lesson_id": "U-A", "date": today, "period": "P2"},
                    {"course_id": "C2", "lesson_id": "U-B", "date": today, "period": "P2"},
                ],
                today_iso=today,
                now_time="10:00",
            )
        )

        # Overlapping schedules: during overlap OR equal start time -> None (stay on cover, never guess).
        overlapping = [
            {
                "course_id": "C1",
                "lesson_id": "OV-1",
                "date": today,
                "period": "P2",
                "start_time": "09:00",
                "end_time": "10:00",
            },
            {
                "course_id": "C2",
                "lesson_id": "OV-2",
                "date": today,
                "period": "P2",
                "start_time": "09:30",
                "end_time": "10:30",
            },
        ]
        self.assertIsNone(_select_pointer_lesson(overlapping, today_iso=today, now_time="09:45"))
        same_start = [
            {
                "course_id": "C1",
                "lesson_id": "SS-1",
                "date": today,
                "period": "P1",
                "start_time": "09:00",
                "end_time": "09:50",
            },
            {
                "course_id": "C2",
                "lesson_id": "SS-2",
                "date": today,
                "period": "P1",
                "start_time": "09:00",
                "end_time": "10:00",
            },
        ]
        self.assertIsNone(_select_pointer_lesson(same_start, today_iso=today, now_time="08:00"))
        self.assertIsNone(_select_pointer_lesson(same_start, today_iso=today, now_time="09:15"))

        # Live HTTP /api/projection/catalog lists P2 (08:30-09:20) strictly before P10 (14:00-15:00) on future date.
        with tempfile.TemporaryDirectory() as tmp:
            ws = prepare_demo_runtime(repo_root=REPO_ROOT, runtime_parent=Path(tmp))
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                "CALC1-P10,2099-09-07,P10,14:00,15:00,Afternoon Limits,lesson,1.1,\n"
                "CALC1-P2,2099-09-07,P2,08:30,09:20,Morning Limits,lesson,1.1,\n",
                encoding="utf-8",
            )
            server = create_server(ws, host="127.0.0.1", port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                c_cat, _, r_cat = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                cat = json.loads(r_cat)
                calc_ids = [l["lesson_id"] for l in cat["lessons"] if l["course_id"] == "CALC1"]
                self.assertEqual(calc_ids, ["CALC1-P2", "CALC1-P10"])
                self.assertEqual(cat["pointer_lesson"], {"course_id": "CALC1", "lesson_id": "CALC1-P2"})
            finally:
                server.shutdown()
                server.server_close()

    def test_stage_live_config_single_read_never_poisons_cache_on_edit_and_revert(self) -> None:
        from unittest.mock import patch

        from teachinghub.paths import sha256_bytes

        with tempfile.TemporaryDirectory() as tmp:
            ws = prepare_demo_runtime(repo_root=REPO_ROOT, runtime_parent=Path(tmp))
            cfg_path = (ws / "teachinghub.json").resolve()
            cfg_enabled = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_enabled["projection"]["enabled"] = True
            bytes_enabled = (json.dumps(cfg_enabled, indent=2) + "\n").encode("utf-8")
            sha_enabled = sha256_bytes(bytes_enabled)

            cfg_disabled = json.loads(bytes_enabled.decode("utf-8"))
            cfg_disabled["projection"]["enabled"] = False
            bytes_disabled = (json.dumps(cfg_disabled, indent=2) + "\n").encode("utf-8")
            sha_disabled = sha256_bytes(bytes_disabled)

            bytes_corrupt = b"{not-valid-json"

            cfg_path.write_bytes(bytes_enabled)
            server = create_server(ws, host="127.0.0.1", port=0, stage_port=0, auto_build=True)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                assert server.stage_server is not None
                assert server.stage_port is not None
                same_origin = {
                    "Host": f"127.0.0.1:{server.bound_port}",
                    "Origin": f"http://127.0.0.1:{server.bound_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_cat, _, r_cat = _http_request(server.bound_port, "GET", "/api/projection/catalog")
                self.assertEqual(c_cat, 200)
                decks = [d for l in json.loads(r_cat)["lessons"] for d in l.get("decks", [])]
                self.assertGreaterEqual(len(decks), 1)
                c_sel, _, r_sel = _http_request(
                    server.bound_port,
                    "POST",
                    "/api/projection/session/select",
                    headers=same_origin,
                    body=json.dumps({"deck_id": decks[0]["deck_id"], "seq": 1}).encode("utf-8"),
                )
                self.assertEqual(c_sel, 200)
                stage_path = urllib.parse.urlparse(json.loads(r_sel)["stage_url"]).path

                orig_read_bytes = Path.read_bytes

                # 1. Security-critical direction: disabled -> mutated to enabled right after 1st read -> reverted to disabled.
                # Under a buggy two-read cache, (bytes_disabled -> enabled_cfg) would be cached and serve 200 after revert!
                cfg_path.write_bytes(bytes_disabled)
                read_count_1 = 0

                def _mutate_to_enabled_after_first_read(path_obj: Path) -> bytes:
                    nonlocal read_count_1
                    data = orig_read_bytes(path_obj)
                    if path_obj.resolve() == cfg_path:
                        read_count_1 += 1
                        if read_count_1 == 1:
                            cfg_path.write_bytes(bytes_enabled)
                    return data

                with patch.object(Path, "read_bytes", _mutate_to_enabled_after_first_read):
                    res1 = server.stage_server.live_config()
                self.assertEqual(read_count_1, 1, "stage live_config must perform exactly one read")
                self.assertIsNotNone(res1)
                assert res1 is not None
                self.assertEqual(res1.config_sha256, sha_disabled)
                self.assertFalse(res1.projection.enabled)

                # Revert disk to disabled -> stage MUST observe disabled (exact sha_disabled) and return 403!
                cfg_path.write_bytes(bytes_disabled)
                res1_reverted = server.stage_server.live_config()
                self.assertIsNotNone(res1_reverted)
                assert res1_reverted is not None
                self.assertEqual(res1_reverted.config_sha256, sha_disabled)
                self.assertFalse(res1_reverted.projection.enabled)
                c_off, _, b_off = _http_request(server.stage_port, "GET", stage_path)
                self.assertEqual(c_off, 403)
                self.assertIn(b"projection disabled", b_off)

                # 2. Reverse direction: enabled -> mutated to disabled right after 1st read -> reverted to enabled.
                cfg_path.write_bytes(bytes_enabled)
                read_count_2 = 0

                def _mutate_to_disabled_after_first_read(path_obj: Path) -> bytes:
                    nonlocal read_count_2
                    data = orig_read_bytes(path_obj)
                    if path_obj.resolve() == cfg_path:
                        read_count_2 += 1
                        if read_count_2 == 1:
                            cfg_path.write_bytes(bytes_disabled)
                    return data

                with patch.object(Path, "read_bytes", _mutate_to_disabled_after_first_read):
                    res2 = server.stage_server.live_config()
                self.assertEqual(read_count_2, 1, "stage live_config must perform exactly one read")
                self.assertIsNotNone(res2)
                assert res2 is not None
                self.assertEqual(res2.config_sha256, sha_enabled)
                self.assertTrue(res2.projection.enabled)

                # Revert disk to enabled -> stage MUST observe enabled (exact sha_enabled) and return 200!
                cfg_path.write_bytes(bytes_enabled)
                res2_reverted = server.stage_server.live_config()
                self.assertIsNotNone(res2_reverted)
                assert res2_reverted is not None
                self.assertEqual(res2_reverted.config_sha256, sha_enabled)
                self.assertTrue(res2_reverted.projection.enabled)
                c_on, _, _ = _http_request(server.stage_port, "GET", stage_path)
                self.assertEqual(c_on, 200)

                # 3. Corrupt config OR read failure -> explicit config-unavailable (503), never wrong/cached config.
                cfg_path.write_bytes(bytes_corrupt)
                self.assertIsNone(server.stage_server.live_config())
                c_bad, _, b_bad = _http_request(server.stage_port, "GET", stage_path)
                self.assertEqual(c_bad, 503)
                self.assertIn(b"workspace config unavailable", b_bad)

                cfg_path.write_bytes(bytes_enabled)

                def _fail_cfg_read(path_obj: Path) -> bytes:
                    if path_obj.resolve() == cfg_path:
                        raise OSError("simulated transient read failure")
                    return orig_read_bytes(path_obj)

                with patch.object(Path, "read_bytes", _fail_cfg_read):
                    self.assertIsNone(server.stage_server.live_config())
                    c_io, _, b_io = _http_request(server.stage_port, "GET", stage_path)
                    self.assertEqual(c_io, 503)
                    self.assertIn(b"workspace config unavailable", b_io)

                # Restoring normal read immediately returns current valid enabled config (exact sha_enabled) & 200.
                res_final = server.stage_server.live_config()
                self.assertIsNotNone(res_final)
                assert res_final is not None
                self.assertEqual(res_final.config_sha256, sha_enabled)
                c_ok, _, _ = _http_request(server.stage_port, "GET", stage_path)
                self.assertEqual(c_ok, 200)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
