"""Zero-dependency stdlib XLSX schedule adapter (zipfile + ElementTree)."""
from __future__ import annotations

import math
import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from teachinghub.adapters.base import ScheduleAdapterError, normalize_schedule_rows

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CELL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")
BUILTIN_DATE_NUMFMTS = frozenset(
    {
        14, 15, 16, 17, 18, 19, 20, 21, 22,
        27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
        45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58,
    }
)


def _q(tag: str) -> str:
    return f"{{{MAIN_NS}}}{tag}"


def _col_index(cell_ref: str) -> int:
    match = CELL_REF_RE.fullmatch(cell_ref or "")
    if not match:
        raise ScheduleAdapterError(f"invalid XLSX cell reference: {cell_ref!r}")
    idx = 0
    for ch in match.group(1):
        idx = idx * 26 + (ord(ch) - 64)
    return idx - 1


def _read_xml(zf: zipfile.ZipFile, member: str) -> ET.Element:
    try:
        raw = zf.read(member)
    except KeyError as exc:
        raise ScheduleAdapterError(f"XLSX member missing: {member}") from exc
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ScheduleAdapterError(f"malformed XML in XLSX member {member}") from exc


def _uses_date_1904(workbook: ET.Element) -> bool:
    wb_pr = workbook.find(_q("workbookPr"))
    if wb_pr is None:
        return False
    raw = wb_pr.attrib.get("date1904")
    if raw is None:
        return False
    norm = raw.strip().lower()
    if norm in {"", "0", "false"}:
        return False
    if norm in {"1", "true"}:
        return True
    raise ScheduleAdapterError(f"unsupported XLSX workbookPr date1904 value: {raw!r}")


def _resolve_workbook_sheet(zf: zipfile.ZipFile, sheet_name: str | None) -> tuple[str, bool]:
    workbook = _read_xml(zf, "xl/workbook.xml")
    date_1904 = _uses_date_1904(workbook)
    sheets_el = workbook.find(_q("sheets"))
    sheets = list(sheets_el) if sheets_el is not None else []
    if not sheets:
        raise ScheduleAdapterError("XLSX workbook contains no sheets")

    rel_id = None
    rid_attr = f"{{{REL_NS}}}id"
    if sheet_name is None:
        rel_id = sheets[0].attrib.get(rid_attr)
    else:
        for el in sheets:
            if el.attrib.get("name") == sheet_name:
                rel_id = el.attrib.get(rid_attr)
                break
    if not rel_id:
        raise ScheduleAdapterError(f"XLSX sheet not found: {sheet_name!r}")

    rels = _read_xml(zf, "xl/_rels/workbook.xml.rels")
    target = None
    for rel in rels.findall(f"{{{PKG_REL_NS}}}Relationship"):
        if rel.attrib.get("Id") == rel_id:
            target = rel.attrib.get("Target")
            break
    if not target:
        raise ScheduleAdapterError(f"XLSX sheet relationship missing for id {rel_id}")

    if target.startswith("/"):
        member = target.lstrip("/")
    else:
        member = posixpath.normpath(posixpath.join("xl", target))
    if member.startswith("../") or member == ".." or "/../" in member:
        raise ScheduleAdapterError(f"unsafe XLSX sheet target rejected: {target!r}")
    return member, date_1904


def _resolve_sheet_member(zf: zipfile.ZipFile, sheet_name: str | None) -> str:
    return _resolve_workbook_sheet(zf, sheet_name)[0]


def _load_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = _read_xml(zf, "xl/sharedStrings.xml")
    out: list[str] = []
    for si in root.findall(_q("si")):
        out.append("".join(t.text or "" for t in si.iter(_q("t"))))
    return out


def _is_date_format(code: str) -> bool:
    cleaned = re.sub(r'"[^"]*"', "", code or "")
    cleaned = re.sub(r"\\.", "", cleaned)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned).lower()
    return bool(re.search(r"(^|[^a-z])[ymdhis]+([^a-z]|$)", cleaned))


def _load_date_styles(zf: zipfile.ZipFile) -> set[int]:
    if "xl/styles.xml" not in zf.namelist():
        return set()
    root = _read_xml(zf, "xl/styles.xml")
    custom: dict[int, str] = {}
    num_fmts = root.find(_q("numFmts"))
    for item in (list(num_fmts) if num_fmts is not None else []):
        try:
            custom[int(item.attrib.get("numFmtId", ""))] = item.attrib.get("formatCode", "")
        except ValueError:
            continue
    date_styles: set[int] = set()
    cell_xfs = root.find(_q("cellXfs"))
    for idx, xf in enumerate(list(cell_xfs) if cell_xfs is not None else []):
        try:
            num_fmt = int(xf.attrib.get("numFmtId", "0"))
        except ValueError:
            num_fmt = 0
        if num_fmt in BUILTIN_DATE_NUMFMTS or _is_date_format(custom.get(num_fmt, "")):
            date_styles.add(idx)
    return date_styles


def _excel_serial_to_datetime(serial_raw: str, *, date_1904: bool) -> datetime | str:
    try:
        serial = float(serial_raw)
    except ValueError:
        return serial_raw
    if not math.isfinite(serial) or serial < 0:
        raise ScheduleAdapterError(f"invalid XLSX date serial: {serial_raw!r}")
    if date_1904:
        return datetime(1904, 1, 1) + timedelta(days=serial)
    if 60.0 <= serial < 61.0:
        raise ScheduleAdapterError("invalid Excel 1900 leap-day serial (1900-02-29)")
    epoch = datetime(1899, 12, 31) if serial < 60.0 else datetime(1899, 12, 30)
    return epoch + timedelta(days=serial)


def _cell_value(
    cell: ET.Element,
    shared: list[str],
    date_styles: set[int],
    *,
    date_1904: bool = False,
) -> Any:
    cell_type = cell.attrib.get("t", "")
    if cell_type == "inlineStr":
        inline = cell.find(_q("is"))
        return "".join(t.text or "" for t in inline.iter(_q("t"))) if inline is not None else ""
    v_node = cell.find(_q("v"))
    raw = v_node.text if v_node is not None else None
    if raw is None:
        return None
    if cell_type == "s":
        try:
            return shared[int(raw)]
        except (ValueError, IndexError) as exc:
            raise ScheduleAdapterError(f"invalid XLSX shared-string index: {raw!r}") from exc
    if cell_type == "b":
        return raw == "1"
    if cell_type in {"str", "e", "d"}:
        return raw
    try:
        style_idx = int(cell.attrib.get("s", "0"))
    except ValueError:
        style_idx = 0
    if style_idx in date_styles:
        return _excel_serial_to_datetime(raw, date_1904=date_1904)
    try:
        num = float(raw)
        return int(num) if num.is_integer() else num
    except ValueError:
        return raw


def read_xlsx_rows(path: Path, *, sheet_name: str | None = None) -> list[list[Any]]:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            member, date_1904 = _resolve_workbook_sheet(zf, sheet_name)
            shared = _load_shared_strings(zf)
            date_styles = _load_date_styles(zf)
            root = _read_xml(zf, member)
            sheet_data = root.find(_q("sheetData"))
            rows_out: list[list[Any]] = []
            for row_el in (list(sheet_data) if sheet_data is not None else []):
                cells: dict[int, Any] = {}
                next_col = 0
                for cell in row_el.findall(_q("c")):
                    ref = cell.attrib.get("r")
                    col = _col_index(ref) if ref else next_col
                    cells[col] = _cell_value(cell, shared, date_styles, date_1904=date_1904)
                    next_col = col + 1
                if cells:
                    width = max(cells) + 1
                    rows_out.append([cells.get(i) for i in range(width)])
            return rows_out
    except ScheduleAdapterError:
        raise
    except Exception as exc:
        raise ScheduleAdapterError(f"failed reading XLSX schedule {path.name}: {exc}") from exc


def load_xlsx_schedule(
    course_id: str,
    path: Path,
    *,
    sheet_name: str | None = None,
) -> list[dict[str, Any]]:
    table = read_xlsx_rows(path, sheet_name=sheet_name)
    if not table:
        return []
    headers = [str(col).strip() if col is not None else "" for col in table[0]]
    if not any(headers):
        raise ScheduleAdapterError(f"XLSX schedule {path.name} missing header row")
    dict_rows: list[dict[str, Any]] = []
    for raw_row in table[1:]:
        entry = {
            headers[i]: (raw_row[i] if i < len(raw_row) else None)
            for i in range(len(headers))
            if headers[i]
        }
        dict_rows.append(entry)
    return normalize_schedule_rows(course_id, dict_rows)
