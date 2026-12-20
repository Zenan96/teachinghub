"""Core engine unit tests: config, adapters (CSV/JSON/XLSX), scanner, search catalog, recent, operations."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from teachinghub.adapters import ScheduleAdapterError, load_all_schedules, load_holidays
from teachinghub.config import ConfigError, inspect_schema_version, load_config
from teachinghub.operations import OperationsCorruptError, OperationsError, OperationsStore
from teachinghub.recent import build_recent_view
from teachinghub.scanner import build_index_payload, classify_audience
from teachinghub.search_catalog import build_search_catalog


def _write_minimal_xlsx(
    path: Path,
    rows: list[list[object]],
    sheet_name: str = "Schedule",
    *,
    date_1904: bool = False,
    raw_date1904_attr: str | None = None,
) -> None:
    """Create a valid minimal OOXML .xlsx file using pure stdlib zipfile."""
    shared: list[str] = []
    shared_idx: dict[str, int] = {}

    def intern(text: str) -> int:
        if text not in shared_idx:
            shared_idx[text] = len(shared)
            shared.append(text)
        return shared_idx[text]

    def col_letters(idx: int) -> str:
        out = ""
        n = idx + 1
        while n:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    row_xml_parts: list[str] = []
    for r_i, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_i, val in enumerate(row):
            if val is None:
                continue
            ref = f"{col_letters(c_i)}{r_i}"
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                # Use style index 1 for Excel date serial numbers > 40000 in this fixture.
                style_attr = ' s="1"' if val > 40000 else ""
                cells_xml.append(f'<c r="{ref}"{style_attr}><v>{val}</v></c>')
            else:
                idx = intern(str(val))
                cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
        row_xml_parts.append(f'<row r="{r_i}">{"".join(cells_xml)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData></worksheet>'
    )
    ss_items = "".join(f"<si><t>{s}</t></si>" for s in shared)
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cellXfs count="2">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        '<xf numFmtId="14" fontId="0" fillId="0" borderId="0"/>'
        "</cellXfs></styleSheet>"
    )
    if raw_date1904_attr is not None:
        wb_pr = f'<workbookPr date1904="{raw_date1904_attr}"/>'
    elif date_1904:
        wb_pr = '<workbookPr date1904="1"/>'
    else:
        wb_pr = ""
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'{wb_pr}<sheets><sheet name="{sheet_name}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/styles.xml", styles_xml)


def _write_minimal_docx(path: Path, text: str) -> None:
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", doc_xml)


def _write_minimal_pdf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 44 >> stream\nBT (" + text.encode("ascii") + b") Tj ET\nendstream endobj\n"
        b"%%EOF\n"
    )
    path.write_bytes(raw)


def build_synthetic_workspace(root: Path, *, extra_config: dict | None = None) -> Path:
    (root / "schedules").mkdir(parents=True, exist_ok=True)
    (root / "courses" / "Calc1" / "worksheets").mkdir(parents=True, exist_ok=True)
    (root / "courses" / "Calc1" / "projection" / "L01").mkdir(parents=True, exist_ok=True)
    (root / "courses" / "Phys1" / "notes").mkdir(parents=True, exist_ok=True)
    (root / "courses" / "Chem1" / "booklets").mkdir(parents=True, exist_ok=True)

    # CSV schedule with both explicit and slot_derived IDs.
    (root / "schedules" / "calc1.csv").write_text(
        "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
        "CALC1-L01,2026-09-07,P1,08:30,09:20,Introduction to Limits,lesson,1.1;1.2,Bring graphing paper\n"
        ",2026-09-09,P1,08:30,09:20,Quiz 1 Limits,quiz,1.1;1.2,20-minute quiz\n",
        encoding="utf-8",
    )
    # JSON schedule.
    (root / "schedules" / "phys1.json").write_text(
        json.dumps(
            {
                "lessons": [
                    {
                        "lesson_id": "PHYS1-L01",
                        "date": "2026-09-08",
                        "period": "P2",
                        "title": "Kinematics and Energy",
                        "kind": "lesson",
                        "topics": ["1.1"],
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    # XLSX schedule (46275 == 2026-09-10 in Excel 1900 date serials).
    _write_minimal_xlsx(
        root / "schedules" / "chem1.xlsx",
        [
            ["date", "period", "title", "kind", "topics"],
            [46275, "P3", "Stoichiometry Lab Review", "review", "2.1"],
        ],
    )
    # Holidays file.
    (root / "schedules" / "holidays.json").write_text(
        json.dumps([{"date": "2026-10-01", "name": "Autumn Break"}], indent=2),
        encoding="utf-8",
    )

    # Materials with varied formats, versions, audiences, booklets, and an unverified projection BUILD.json.
    _write_minimal_pdf(
        root / "courses" / "Calc1" / "worksheets" / "U1_1.1_Limits_Worksheet_Student_v1.pdf",
        "Synthetic Limits Student Worksheet Practice",
    )
    _write_minimal_pdf(
        root / "courses" / "Calc1" / "worksheets" / "U1_1.1_Limits_Worksheet_Student_v2.pdf",
        "Synthetic Limits Student Worksheet Revised v2",
    )
    _write_minimal_pdf(
        root / "courses" / "Calc1" / "worksheets" / "U1_1.1_Limits_Student_Answer_Key.pdf",
        "Teacher Answer Key Solutions",
    )
    (root / "courses" / "Calc1" / "worksheets" / "U1_Practice_Unlabeled.md").write_text(
        "# Limits and Continuity\nEvaluate lim x->0 sin(x)/x.\n", encoding="utf-8"
    )
    (root / "courses" / "Calc1" / "projection" / "L01" / "BUILD.json").write_text(
        json.dumps({"title": "Limits Slide Deck", "entry_html": "deck.html", "ws_pdf": "ws.pdf"}),
        encoding="utf-8",
    )
    _write_minimal_docx(
        root / "courses" / "Phys1" / "notes" / "U1_Kinematics_Notes_Student.docx",
        "Kinematics displacement velocity acceleration vectors",
    )
    (root / "courses" / "Chem1" / "booklets" / "U2_Homework_Booklet_Student_v1.md").write_text(
        "Chemistry homework booklet version 1", encoding="utf-8"
    )
    (root / "courses" / "Chem1" / "booklets" / "U2_Homework_Booklet_Student_v2.md").write_text(
        "Chemistry homework booklet version 2", encoding="utf-8"
    )

    cfg = {
        "schema_version": "teachinghub-config-1",
        "workspace_name": "Synthetic Demo School",
        "locale": "zh-CN",
        "server": {"host": "127.0.0.1", "port": 8787},
        "courses": [
            {
                "id": "CALC1",
                "name": "Calculus I",
                "short": "Calc I",
                "color": "#2C5D82",
                "root": "courses/Calc1",
                "schedule": {"format": "csv", "path": "schedules/calc1.csv"},
                "topics": {"1.1": "Limits", "1.2": "Continuity"},
            },
            {
                "id": "PHYS1",
                "name": "Physics I",
                "short": "Phys I",
                "color": "#2E6F56",
                "root": "courses/Phys1",
                "schedule": {"format": "json", "path": "schedules/phys1.json"},
                "topics": {"1.1": "Kinematics"},
            },
            {
                "id": "CHEM1",
                "name": "Chemistry I",
                "short": "Chem I",
                "color": "#6B4C87",
                "root": "courses/Chem1",
                "schedule": {"format": "xlsx", "path": "schedules/chem1.xlsx", "sheet": "Schedule"},
                "topics": {"2.1": "Stoichiometry"},
            },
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
    if extra_config:
        cfg.update(extra_config)
    (root / "teachinghub.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return root


class TestCoreEngine(unittest.TestCase):
    def test_config_schema_version_and_validation(self) -> None:
        self.assertEqual(inspect_schema_version({"schema_version": "teachinghub-config-1"})["status"], "compatible")
        self.assertEqual(
            inspect_schema_version({"schema_version": "teachinghub-config-2"})["status"],
            "unsupported_major",
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp), extra_config={"schema_version": "teachinghub-config-2"})
            with self.assertRaises(ConfigError):
                load_config(ws)

    def test_adapters_csv_json_xlsx_and_slot_drift_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            cfg = load_config(ws)
            slots = load_all_schedules(cfg)
            self.assertEqual(len(slots), 4)
            by_course = {s["course_id"]: [] for s in slots}
            for s in slots:
                by_course[s["course_id"]].append(s)

            # Verify CSV explicit & slot_derived, JSON, and XLSX date serial conversion.
            calc_explicit = [s for s in by_course["CALC1"] if s["lesson_id"] == "CALC1-L01"][0]
            self.assertEqual(calc_explicit["lesson_id_source"], "explicit")
            calc_derived = [s for s in by_course["CALC1"] if s["lesson_id_source"] == "slot_derived"][0]
            self.assertEqual(calc_derived["lesson_id"], "CALC1@2026-09-09@P1")
            self.assertEqual(by_course["CHEM1"][0]["date"], "2026-09-10")
            self.assertEqual(len(load_holidays(cfg)), 1)

            # Swapping two slot_derived lessons changes lesson_content_sha256 at the same slot ID.
            orig_fp = calc_derived["lesson_content_sha256"]
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                ",2026-09-09,P1,08:30,09:20,Derivatives Introduction,lesson,2.1,\n",
                encoding="utf-8",
            )
            swapped = load_all_schedules(cfg)
            swapped_slot = [s for s in swapped if s["lesson_id"] == "CALC1@2026-09-09@P1"][0]
            self.assertNotEqual(swapped_slot["lesson_content_sha256"], orig_fp)

    def test_conflicting_slot_derived_ids_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            (ws / "schedules" / "calc1.csv").write_text(
                "date,period,title,kind\n"
                "2026-09-09,P1,Lesson A,lesson\n"
                "2026-09-09,P1,Lesson B,lesson\n",
                encoding="utf-8",
            )
            cfg = load_config(ws)
            with self.assertRaises(ScheduleAdapterError):
                load_all_schedules(cfg)

    def test_conservative_audience_and_unverified_projection_candidate(self) -> None:
        # Teacher signal MUST override student signal.
        self.assertEqual(classify_audience("courses/Calc1/ws.pdf", "Student_Worksheet_Answer_Key.pdf"), "teacher")
        self.assertEqual(classify_audience("courses/Calc1/ws.pdf", "Unit1_Student.pdf"), "student")
        self.assertEqual(classify_audience("courses/Calc1/ws.pdf", "Unit1_Practice.pdf"), "unknown")

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            cfg = load_config(ws)
            index = build_index_payload(cfg)
            by_name = {m["name"]: m for m in index["materials"]}
            self.assertEqual(by_name["U1_1.1_Limits_Student_Answer_Key.pdf"]["audience"], "teacher")
            self.assertEqual(by_name["U1_1.1_Limits_Worksheet_Student_v2.pdf"]["audience"], "student")
            self.assertEqual(by_name["U1_Practice_Unlabeled.md"]["audience"], "unknown")

            # Projection BUILD.json is strictly recorded as unverified candidate.
            self.assertEqual(len(index["projection_candidates"]), 1)
            cand = index["projection_candidates"][0]
            self.assertFalse(cand["verified"])
            self.assertTrue(cand["grant_required"])
            self.assertEqual(cand["status"], "unverified_candidate")

    def test_search_catalog_extraction_and_recent_version_collapsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            cfg = load_config(ws)
            index = build_index_payload(cfg)
            cat = build_search_catalog(ws, index, index_sha256="a" * 64, pdf_backend="stdlib")
            self.assertEqual(cat["document_count"], len(index["materials"]))
            self.assertEqual(cat["extraction_failures"], [])
            docs_by_name = {d["name"]: d for d in cat["documents"]}
            self.assertIn("Synthetic Limits Student Worksheet", docs_by_name["U1_1.1_Limits_Worksheet_Student_v1.pdf"]["content_terms"])
            self.assertIn("Kinematics displacement velocity", docs_by_name["U1_Kinematics_Notes_Student.docx"]["content_terms"])

            # Recent view collapses v1/v2 worksheet & v1/v2 booklet revisions.
            recent = build_recent_view(index, days=30)
            ws_items = [i for i in recent["items"] if i["name"].startswith("U1_1.1_Limits_Worksheet_Student")]
            self.assertEqual(len(ws_items), 1)
            self.assertEqual(ws_items[0]["version"], "2")
            self.assertEqual(ws_items[0]["history_count"], 1)
            self.assertEqual(len(recent["booklets"]), 1)
            self.assertEqual(recent["booklets"][0]["history_count"], 1)

    def test_operations_store_feedback_print_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            store = OperationsStore(ws)
            created = store.upsert_feedback(
                course_id="CALC1",
                scope="lesson",
                lesson_id="CALC1-L01",
                status="open",
                misconception="Confused left/right limits",
                material_action="Add piecewise graph example",
                note="Revisit next class",
            )
            self.assertEqual(created["status"], "open")
            updated = store.upsert_feedback(
                entry_id=created["id"],
                course_id="CALC1",
                scope="lesson",
                lesson_id="CALC1-L01",
                status="addressed",
            )
            self.assertEqual(updated["status"], "addressed")

            with self.assertRaises(OperationsError):
                store.upsert_feedback(course_id="CALC1", scope="course", status="invalid_status", note="x")

            pstate = store.set_print_state(item_key="lesson:CALC1-L01", printed=True, ready=True, copies=32)
            self.assertTrue(pstate["printed"])
            self.assertEqual(pstate["copies"], 32)
            self.assertTrue(store.audit_log_path.is_file())
            self.assertGreaterEqual(len(store.audit_log_path.read_text(encoding="utf-8").splitlines()), 3)

    def test_operations_corrupt_or_invalid_ledgers_refuse_write_and_preserve_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            state_dir = ws / ".teachinghub"
            state_dir.mkdir()
            store = OperationsStore(ws)

            # 1. Corrupt JSON in feedback.json: read & write fail closed, original bytes preserved.
            corrupt_fb = b'{"schema_version": "teachinghub-feedback-1", "entries": [BROKEN'
            fb_path = state_dir / "feedback.json"
            fb_path.write_bytes(corrupt_fb)
            with self.assertRaises(OperationsCorruptError):
                store.list_feedback()
            with self.assertRaises(OperationsCorruptError):
                store.upsert_feedback(course_id="CALC1", scope="course", note="Must not overwrite")
            self.assertEqual(fb_path.read_bytes(), corrupt_fb)

            # 2. Invalid schema in feedback.json: fail closed, original bytes preserved.
            bad_schema_fb = b'{"schema_version": "teachinghub-feedback-999", "entries": "bad"}\n'
            fb_path.write_bytes(bad_schema_fb)
            with self.assertRaises(OperationsCorruptError):
                store.upsert_feedback(course_id="CALC1", scope="course", note="Still refused")
            self.assertEqual(fb_path.read_bytes(), bad_schema_fb)

            # 3. Corrupt JSON & invalid schema in print_state.json: fail closed, original bytes preserved.
            corrupt_ps = b'{"schema_version": "teachinghub-print-state-1", "items": ['
            ps_path = state_dir / "print_state.json"
            ps_path.write_bytes(corrupt_ps)
            with self.assertRaises(OperationsCorruptError):
                store.get_print_state()
            with self.assertRaises(OperationsCorruptError):
                store.set_print_state(item_key="lesson:CALC1:L01", printed=True)
            self.assertEqual(ps_path.read_bytes(), corrupt_ps)

            bad_schema_ps = b'{"schema_version": "teachinghub-print-state-1", "items": []}\n'
            ps_path.write_bytes(bad_schema_ps)
            with self.assertRaises(OperationsCorruptError):
                store.set_print_state(item_key="lesson:CALC1:L01", ready=True)
            self.assertEqual(ps_path.read_bytes(), bad_schema_ps)

            # 4. Invalid field types inside print_state items (e.g. string "false" for printed,
            # bool/negative/string copies, non-string note) fail closed on both summary & write.
            fb_path.unlink()
            bad_field_cases = [
                {"lesson:CALC1:L01": {"printed": "false"}},
                {"lesson:CALC1:L01": {"ready": 1}},
                {"lesson:CALC1:L01": {"copies": True}},
                {"lesson:CALC1:L01": {"copies": -3}},
                {"lesson:CALC1:L01": {"copies": "20"}},
                {"lesson:CALC1:L01": {"note": 42}},
                {"lesson:CALC1:L01": {"unexpected_field": True}},
            ]
            for bad_items in bad_field_cases:
                raw_bad = (
                    json.dumps(
                        {"schema_version": "teachinghub-print-state-1", "items": bad_items},
                        indent=2,
                    )
                    + "\n"
                ).encode("utf-8")
                ps_path.write_bytes(raw_bad)
                with self.assertRaises(OperationsCorruptError):
                    store.summary()
                with self.assertRaises(OperationsCorruptError):
                    store.set_print_state(item_key="lesson:PHYS1:L02", printed=True)
                self.assertEqual(ps_path.read_bytes(), raw_bad)

    def test_bilingual_i18n_bundles_have_identical_keys(self) -> None:
        i18n_dir = Path(__file__).resolve().parent.parent / "teachinghub" / "web" / "i18n"
        zh = json.loads((i18n_dir / "zh-CN.json").read_text(encoding="utf-8"))
        en = json.loads((i18n_dir / "en.json").read_text(encoding="utf-8"))

        def flatten_keys(obj: dict, prefix: str = "") -> set[str]:
            keys: set[str] = set()
            for k, v in obj.items():
                full = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    keys |= flatten_keys(v, full)
                else:
                    keys.add(full)
            return keys

        self.assertEqual(flatten_keys(zh), flatten_keys(en))

    def test_xlsx_1900_and_1904_date_systems_match_exactly(self) -> None:
        from datetime import datetime
        from teachinghub.adapters.xlsx_adapter import load_xlsx_schedule, read_xlsx_rows

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            p_1900 = base / "sched_1900.xlsx"
            p_1904_num = base / "sched_1904_num.xlsx"
            p_1904_true = base / "sched_1904_true.xlsx"
            p_bad_attr = base / "sched_bad_attr.xlsx"
            p_fake_leap = base / "sched_fake_leap.xlsx"

            # 2026-09-07 is 46272 (1900) == 44810 (1904); 2026-12-21 is 46377 (1900) == 44915 (1904).
            _write_minimal_xlsx(
                p_1900,
                [
                    ["date", "period", "title", "kind"],
                    [46272, "P1", "Limits", "lesson"],
                    [46377, "P2", "Final Review", "review"],
                ],
                date_1904=False,
            )
            _write_minimal_xlsx(
                p_1904_num,
                [
                    ["date", "period", "title", "kind"],
                    [44810.5, "P1", "Limits", "lesson"],
                    [44915, "P2", "Final Review", "review"],
                ],
                date_1904=True,
            )
            _write_minimal_xlsx(
                p_1904_true,
                [
                    ["date", "period", "title", "kind"],
                    [44810, "P1", "Limits", "lesson"],
                    [44915, "P2", "Final Review", "review"],
                ],
                raw_date1904_attr="true",
            )
            _write_minimal_xlsx(
                p_bad_attr,
                [["date", "period", "title", "kind"], [44810, "P1", "Limits", "lesson"]],
                raw_date1904_attr="maybe",
            )
            _write_minimal_xlsx(
                p_fake_leap,
                [["date", "period", "title", "kind"], [46272, "P1", "Limits", "lesson"]],
            )
            # Rewrite serial cell to Excel's non-existent 1900-02-29 (serial 60).
            with zipfile.ZipFile(p_fake_leap, "r") as zin:
                items = {n: zin.read(n) for n in zin.namelist()}
            items["xl/worksheets/sheet1.xml"] = items["xl/worksheets/sheet1.xml"].replace(
                b'<v>46272</v>', b'<v>60</v>'
            )
            with zipfile.ZipFile(p_fake_leap, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for n, data in items.items():
                    zout.writestr(n, data)

            rows_1900 = read_xlsx_rows(p_1900)
            rows_1904_num = read_xlsx_rows(p_1904_num)
            self.assertEqual(rows_1900[1][0], datetime(2026, 9, 7, 0, 0))
            self.assertEqual(rows_1904_num[1][0], datetime(2026, 9, 7, 12, 0))

            sched_1900 = load_xlsx_schedule("CALC1", p_1900)
            sched_1904_num = load_xlsx_schedule("CALC1", p_1904_num)
            sched_1904_true = load_xlsx_schedule("CALC1", p_1904_true)
            self.assertEqual(
                [(s["date"], s["period"], s["title"]) for s in sched_1900],
                [("2026-09-07", "P1", "Limits"), ("2026-12-21", "P2", "Final Review")],
            )
            self.assertEqual(
                [(s["date"], s["period"], s["title"]) for s in sched_1904_num],
                [(s["date"], s["period"], s["title"]) for s in sched_1900],
            )
            self.assertEqual(
                [(s["date"], s["period"], s["title"]) for s in sched_1904_true],
                [(s["date"], s["period"], s["title"]) for s in sched_1900],
            )

            with self.assertRaises(ScheduleAdapterError):
                read_xlsx_rows(p_bad_attr)
            with self.assertRaises(ScheduleAdapterError):
                read_xlsx_rows(p_fake_leap)

    def test_explicit_lesson_id_boundary_matching_independent_of_schedule_order(self) -> None:
        from teachinghub.scanner import _match_lesson_id

        base_slots = [
            {"lesson_id": "L1", "lesson_id_source": "explicit", "date": "2026-09-01", "topics": []},
            {"lesson_id": "L10", "lesson_id_source": "explicit", "date": "2026-09-02", "topics": []},
            {"lesson_id": "L11", "lesson_id_source": "explicit", "date": "2026-09-03", "topics": []},
            {"lesson_id": "L100", "lesson_id_source": "explicit", "date": "2026-09-04", "topics": []},
        ]
        cases = [
            ("courses/Calc1/L1_notes.pdf", "L1_notes.pdf", "L1"),
            ("courses/Calc1/unit_L10_ws.pdf", "unit_L10_ws.pdf", "L10"),
            ("courses/Calc1/L11-guide.pdf", "L11-guide.pdf", "L11"),
            ("courses/Calc1/L100_Student.md", "L100_Student.md", "L100"),
            ("courses/Calc1/XL1_extra.pdf", "XL1_extra.pdf", None),
        ]
        for ordered in (base_slots, list(reversed(base_slots))):
            for rel_path, name, expected in cases:
                self.assertEqual(
                    _match_lesson_id(rel_path, name, [], ordered),
                    expected,
                    f"failed for {name} with order={[s['lesson_id'] for s in ordered]}",
                )

    def test_recent_does_not_fold_distinct_units_or_dirs_while_folding_same_series(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            calc = ws / "courses" / "Calc1"
            (calc / "U1").mkdir()
            (calc / "U2").mkdir()
            (calc / "U1" / "Worksheet.md").write_text("unit 1 worksheet", encoding="utf-8")
            (calc / "U2" / "Worksheet.md").write_text("unit 2 worksheet", encoding="utf-8")
            (calc / "U1" / "Guide_v1.md").write_text("guide v1", encoding="utf-8")
            (calc / "U1" / "Guide_v2.md").write_text("guide v2", encoding="utf-8")
            (calc / "FolderA").mkdir()
            (calc / "FolderB").mkdir()
            (calc / "FolderA" / "Overview.md").write_text("folder a", encoding="utf-8")
            (calc / "FolderB" / "Overview.md").write_text("folder b", encoding="utf-8")

            cfg = load_config(ws)
            index = build_index_payload(cfg)

            ws_recent = build_recent_view(index, days=30, course="CALC1", query="Worksheet.md")
            ws_rels = sorted(i["rel"] for i in ws_recent["items"])
            self.assertEqual(
                ws_rels,
                ["courses/Calc1/U1/Worksheet.md", "courses/Calc1/U2/Worksheet.md"],
            )
            self.assertTrue(all(i["history_count"] == 0 for i in ws_recent["items"]))

            guide_recent = build_recent_view(index, days=30, course="CALC1", query="Guide")
            self.assertEqual(len(guide_recent["items"]), 1)
            self.assertEqual(guide_recent["items"][0]["name"], "Guide_v2.md")
            self.assertEqual(guide_recent["items"][0]["history_count"], 1)
            self.assertEqual(guide_recent["items"][0]["history"][0]["name"], "Guide_v1.md")

            dir_recent = build_recent_view(index, days=30, course="CALC1", query="Overview.md")
            self.assertEqual(
                sorted(i["rel"] for i in dir_recent["items"]),
                ["courses/Calc1/FolderA/Overview.md", "courses/Calc1/FolderB/Overview.md"],
            )
            self.assertTrue(all(i["history_count"] == 0 for i in dir_recent["items"]))

    def test_schedule_orders_by_valid_time_then_natural_period_p2_before_p10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_sched_order")
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                "CALC1-P10,2026-09-07,P10,14:00,15:00,Afternoon Class,lesson,1.1,\n"
                "CALC1-P2,2026-09-07,P2,08:30,09:20,Morning Class,lesson,1.1,\n"
                "CALC1-U10,2026-09-08,P10,,,Untimed P10,lesson,1.2,\n"
                "CALC1-U2,2026-09-08,P2,,,Untimed P2,lesson,1.2,\n",
                encoding="utf-8",
            )
            cfg = load_config(ws)
            slots = [s for s in load_all_schedules(cfg) if s["course_id"] == "CALC1"]
            day1 = [s["lesson_id"] for s in slots if s["date"] == "2026-09-07"]
            day2 = [s["lesson_id"] for s in slots if s["date"] == "2026-09-08"]
            self.assertEqual(day1, ["CALC1-P2", "CALC1-P10"])
            self.assertEqual(day2, ["CALC1-U2", "CALC1-U10"])

    def test_lesson_matching_prefers_explicit_id_then_single_date_then_unique_topic(self) -> None:
        from teachinghub.scanner import _match_lesson_id

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp) / "ws_match_priority")
            (ws / "schedules" / "calc1.csv").write_text(
                "lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n"
                "CALC1-L01,2026-09-07,P1,08:30,09:20,Limits Intro,lesson,1.1,\n"
                "CALC1-L02,2026-09-09,P1,08:30,09:20,Limits Practice,lesson,1.1,\n"
                "CALC1-L03,2026-09-11,P2,08:30,09:20,Derivatives AM,lesson,2.1,\n"
                "CALC1-L04,2026-09-11,P10,14:00,15:00,Derivatives PM,lesson,2.1,\n"
                "CALC1-L05,2026-09-14,P1,08:30,09:20,Unique Topic Lesson,lesson,2.2,\n",
                encoding="utf-8",
            )
            calc_ws = ws / "courses" / "Calc1" / "worksheets"
            (calc_ws / "2026-09-09_Topic_1.1_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (calc_ws / "Topic_1.1_Shared_Notes_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (calc_ws / "2026-09-11_P10_Topic_2.1_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (calc_ws / "2026-09-11_Topic_2.1_NoPeriod_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (calc_ws / "Topic_2.2_Unique_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (calc_ws / "2026-09-25_Topic_2.2_UnscheduledDate_Student.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

            cfg = load_config(ws)
            idx = build_index_payload(cfg)
            by_name = {m["name"]: m["lesson_id"] for m in idx["materials"] if m["course"] == "CALC1"}

            # Explicit single date beats shared topic 1.1 -> matches 9/9 (CALC1-L02), NOT 9/7!
            self.assertEqual(by_name["2026-09-09_Topic_1.1_Student.pdf"], "CALC1-L02")
            # Shared topic across 9/7 and 9/9 with no explicit date or ID -> course-level (None), no guess.
            self.assertIsNone(by_name["Topic_1.1_Shared_Notes_Student.pdf"])
            # Same-day multi-slot disambiguated by unique period P10 -> CALC1-L04.
            self.assertEqual(by_name["2026-09-11_P10_Topic_2.1_Student.pdf"], "CALC1-L04")
            # Same-day multi-slot without period -> course-level (None).
            self.assertIsNone(by_name["2026-09-11_Topic_2.1_NoPeriod_Student.pdf"])
            # Unique topic with no conflicting date -> matches CALC1-L05.
            self.assertEqual(by_name["Topic_2.2_Unique_Student.pdf"], "CALC1-L05")
            # Explicit date not on schedule -> stays course-level (None) instead of falling through to topic.
            self.assertIsNone(by_name["2026-09-25_Topic_2.2_UnscheduledDate_Student.pdf"])

        # Ambiguous multi-explicit-ID and substring-ID edge cases.
        slots = [
            {"lesson_id": "CALC1-L01", "lesson_id_source": "explicit", "date": "2026-09-07", "period": "P1", "topics": ["1.1"]},
            {"lesson_id": "L01", "lesson_id_source": "explicit", "date": "2026-09-08", "period": "P1", "topics": []},
            {"lesson_id": "L02", "lesson_id_source": "explicit", "date": "2026-09-09", "period": "P1", "topics": []},
        ]
        self.assertEqual(_match_lesson_id("courses/C/CALC1-L01_ws.pdf", "CALC1-L01_ws.pdf", [], slots), "CALC1-L01")
        self.assertIsNone(_match_lesson_id("courses/C/L01_and_L02_review.pdf", "L01_and_L02_review.pdf", [], slots))
        self.assertIsNone(
            _match_lesson_id("courses/C/2026-09-07_to_2026-09-09_packet.pdf", "2026-09-07_to_2026-09-09_packet.pdf", ["1.1"], slots)
        )

    def test_recent_collapse_shared_fixture_matches_python_backend(self) -> None:
        from teachinghub.recent import _collapse_key

        fixture_path = Path(__file__).resolve().parent / "fixtures" / "recent_collapse_cases.json"
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixture["cases"]), 5)
        for case in fixture["cases"]:
            docs = case["docs"]
            for doc in docs:
                self.assertEqual(
                    _collapse_key(doc),
                    case["expected_keys"][doc["id"]],
                    f"collapse key mismatch in case {case['id']} doc {doc['id']}",
                )
            view = build_recent_view(
                {"materials": docs},
                days=30,
                now_ts=1797772800.0,
            )
            self.assertEqual(view["total"], case["expected_group_count"], case["id"])
            actual_groups = [
                {
                    "latest_rel": item["rel"],
                    "history_rels": [h["rel"] for h in item["history"]],
                }
                for item in view["items"]
            ]
            self.assertEqual(actual_groups, case["expected_groups"], case["id"])


if __name__ == "__main__":
    unittest.main()
