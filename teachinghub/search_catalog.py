"""Full-text & metadata search catalog builder with pluggable MIT/BSD PDF extraction."""
from __future__ import annotations

import html
import importlib
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.adapters.xlsx_adapter import read_xlsx_rows
from teachinghub.paths import PathSecurityError, resolve_workspace_path

SEARCH_INDEX_SCHEMA_VERSION = "teachinghub-search-index-1"
MAX_TEXT_CHARS = 120_000

PLAIN_TEXT_EXTS = frozenset({"md", "markdown", "txt", "tex", "csv", "json", "yaml", "yml", "rst"})
HTML_EXTS = frozenset({"html", "htm"})
VERIFIABLE_METADATA_EXTS = frozenset({"pdf", "docx", "xlsx", "md", "markdown", "txt", "tex"})
ROLE_METADATA_KEYS = frozenset(
    {"audience", "role", "target_audience", "user_role", "edition", "version_role"}
)
COMMENT_HEADER_RE = re.compile(
    r"(?mi)^(%|#|<!--)\s*(audience|role|target_audience|user_role|edition|version_role|title|subject)\s*:\s*([^\r\n]*)"
)
SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
PDF_LITERAL_STR_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
PDF_OBJ_RE_CACHE: dict[tuple[int, int], re.Pattern[bytes]] = {}


class MetadataUnverifiableError(ValueError):
    """Raised fail-closed when document metadata cannot be reliably inspected."""


def _clean_text(text: str) -> str:
    return WS_RE.sub(" ", text or "").strip()[:MAX_TEXT_CHARS]


def detect_pdf_backend(preferred: str = "auto") -> str:
    """Detect best available PDF extraction backend (prefers MIT/BSD pure-Python libs)."""
    if preferred not in {"auto", "pypdf", "pdfminer", "stdlib", "pymupdf"}:
        raise ValueError(f"unsupported pdf_backend: {preferred!r}")

    if preferred == "stdlib":
        return "stdlib"

    if preferred == "pymupdf":
        try:
            importlib.import_module("fitz")
            return "pymupdf"
        except Exception as exc:
            raise RuntimeError("pymupdf backend requested but PyMuPDF (fitz) is not installed") from exc

    candidates = ("pypdf", "pdfminer") if preferred == "auto" else (preferred,)
    for name in candidates:
        module_name = "pdfminer.high_level" if name == "pdfminer" else name
        try:
            importlib.import_module(module_name)
            return name
        except Exception:
            continue
    return "stdlib"


def _decode_pdf_bytes_string(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _unescape_pdf_literal(token: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(token)
    while i < n:
        ch = token[i]
        if ch != 92:  # backslash
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        nxt = token[i]
        if nxt == ord("n"):
            out.append(10)
            i += 1
        elif nxt == ord("r"):
            out.append(13)
            i += 1
        elif nxt == ord("t"):
            out.append(9)
            i += 1
        elif nxt == ord("b"):
            out.append(8)
            i += 1
        elif nxt == ord("f"):
            out.append(12)
            i += 1
        elif nxt in (ord("("), ord(")"), ord("\\")):
            out.append(nxt)
            i += 1
        elif nxt in (10, 13):
            # Line continuation
            i += 1
            if nxt == 13 and i < n and token[i] == 10:
                i += 1
        elif 48 <= nxt <= 55:
            # Octal escape (1..3 digits)
            oct_digits = bytes([nxt])
            i += 1
            for _ in range(2):
                if i < n and 48 <= token[i] <= 55:
                    oct_digits += bytes([token[i]])
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8) & 0xFF)
        else:
            out.append(nxt)
            i += 1
    return bytes(out)


def _find_pdf_indirect_object(raw: bytes, obj_num: int, gen_num: int) -> bytes | None:
    key = (obj_num, gen_num)
    pat = PDF_OBJ_RE_CACHE.get(key)
    if pat is None:
        pat = re.compile(
            rf"(?:^|[\r\n])\s*{obj_num}\s+{gen_num}\s+obj\b(.*?)\bendobj\b".encode("ascii"),
            re.DOTALL,
        )
        if len(PDF_OBJ_RE_CACHE) < 128:
            PDF_OBJ_RE_CACHE[key] = pat
    matches = list(pat.finditer(raw))
    if not matches:
        return None
    # Incremental PDF updates append newer revisions later in the file; use latest revision.
    return matches[-1].group(1)


def _extract_balanced_pdf_dict(buf: bytes, start_idx: int) -> tuple[bytes, int]:
    if buf[start_idx : start_idx + 2] != b"<<":
        raise MetadataUnverifiableError("expected PDF dictionary '<<'")
    depth = 0
    i = start_idx
    n = len(buf)
    while i < n:
        if buf[i : i + 2] == b"<<":
            depth += 1
            i += 2
        elif buf[i : i + 2] == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                return buf[start_idx + 2 : i - 2], i
        elif buf[i] == ord("("):
            # Skip literal string respecting escapes and balanced parens.
            pdepth = 1
            i += 1
            while i < n and pdepth > 0:
                if buf[i] == 92:
                    i += 2
                    continue
                if buf[i] == ord("("):
                    pdepth += 1
                elif buf[i] == ord(")"):
                    pdepth -= 1
                i += 1
        else:
            i += 1
    raise MetadataUnverifiableError("unterminated PDF dictionary")


def _parse_pdf_dict_entries(dict_body: bytes, full_pdf: bytes) -> dict[str, str]:
    """Parse top-level `/Key Value` entries from a PDF dictionary body (fail-closed)."""
    out: dict[str, str] = {}
    seen_keys_lower: set[str] = set()
    i = 0
    n = len(dict_body)

    def store_entry(key_name: str, value: str) -> None:
        key_l = key_name.lower()
        if key_l in seen_keys_lower:
            if key_l in ROLE_METADATA_KEYS:
                raise MetadataUnverifiableError(
                    f"duplicate PDF metadata role key /{key_name} cannot be safely verified"
                )
            out[f"{key_name}_dup_{len(out)}"] = value
            return
        seen_keys_lower.add(key_l)
        out[key_name] = value

    def skip_ws(pos: int) -> int:
        while pos < n and dict_body[pos] in b" \t\r\n\f\x00":
            pos += 1
        return pos

    while i < n:
        i = skip_ws(i)
        if i >= n:
            break
        if dict_body[i] != ord("/"):
            raise MetadataUnverifiableError("malformed PDF dictionary key")
        i += 1
        k_start = i
        while i < n and dict_body[i] not in b" \t\r\n\f/()<>[ ]{}%":
            i += 1
        key = dict_body[k_start:i].decode("latin-1", errors="replace").strip()
        if not key:
            raise MetadataUnverifiableError("empty PDF dictionary key")
        i = skip_ws(i)
        if i >= n:
            raise MetadataUnverifiableError(f"missing value for PDF metadata key /{key}")

        ch = dict_body[i]
        if ch == ord("("):
            # Literal string
            pdepth = 1
            i += 1
            s_start = i
            while i < n and pdepth > 0:
                if dict_body[i] == 92:
                    i += 2
                    continue
                if dict_body[i] == ord("("):
                    pdepth += 1
                elif dict_body[i] == ord(")"):
                    pdepth -= 1
                i += 1
            if pdepth != 0:
                raise MetadataUnverifiableError(f"unterminated PDF literal string for /{key}")
            val_raw = _unescape_pdf_literal(dict_body[s_start : i - 1])
            store_entry(key, _decode_pdf_bytes_string(val_raw).strip())
        elif dict_body[i : i + 2] == b"<<":
            _, i = _extract_balanced_pdf_dict(dict_body, i)
            store_entry(key, "")
        elif ch == ord("<"):
            end_hex = dict_body.find(b">", i + 1)
            if end_hex == -1:
                raise MetadataUnverifiableError(f"unterminated PDF hex string for /{key}")
            hex_clean = re.sub(rb"\s+", b"", dict_body[i + 1 : end_hex])
            if len(hex_clean) % 2 == 1:
                hex_clean += b"0"
            try:
                val_raw = bytes.fromhex(hex_clean.decode("ascii"))
            except ValueError as exc:
                raise MetadataUnverifiableError(f"invalid PDF hex string for /{key}") from exc
            store_entry(key, _decode_pdf_bytes_string(val_raw).strip())
            i = end_hex + 1
        elif ch == ord("/"):
            i += 1
            v_start = i
            while i < n and dict_body[i] not in b" \t\r\n\f/()<>[ ]{}%":
                i += 1
            store_entry(key, dict_body[v_start:i].decode("latin-1", errors="replace").strip())
        elif ch == ord("["):
            end_arr = dict_body.find(b"]", i + 1)
            if end_arr == -1:
                raise MetadataUnverifiableError(f"unterminated PDF array for /{key}")
            store_entry(key, dict_body[i + 1 : end_arr].decode("latin-1", errors="replace").strip())
            i = end_arr + 1
        else:
            # Indirect reference `N G R` or primitive token (number/bool/null).
            ref_match = re.match(rb"(\d+)\s+(\d+)\s+R\b", dict_body[i:])
            if ref_match:
                ref_body = _find_pdf_indirect_object(
                    full_pdf, int(ref_match.group(1)), int(ref_match.group(2))
                )
                if ref_body is None:
                    raise MetadataUnverifiableError(f"unresolvable PDF indirect value for /{key}")
                stripped = ref_body.strip()
                if stripped.startswith(b"(") and stripped.endswith(b")"):
                    store_entry(key, _decode_pdf_bytes_string(_unescape_pdf_literal(stripped[1:-1])).strip())
                elif stripped.startswith(b"<") and stripped.endswith(b">") and not stripped.startswith(b"<<"):
                    hex_clean = re.sub(rb"\s+", b"", stripped[1:-1])
                    if len(hex_clean) % 2 == 1:
                        hex_clean += b"0"
                    store_entry(key, _decode_pdf_bytes_string(bytes.fromhex(hex_clean.decode("ascii"))).strip())
                else:
                    store_entry(key, _decode_pdf_bytes_string(stripped).strip())
                i += ref_match.end()
            else:
                v_start = i
                while i < n and dict_body[i] not in b" \t\r\n\f/()<>[ ]{}%":
                    i += 1
                store_entry(key, dict_body[v_start:i].decode("latin-1", errors="replace").strip())
    return out


def _parse_xmp_xml(xml_bytes: bytes) -> dict[str, str]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise MetadataUnverifiableError(f"malformed XMP metadata XML: {exc}") from exc
    out: dict[str, str] = {}
    seen_role_keys: set[str] = set()
    idx = 0
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        tag_l = tag.lower()
        if tag_l in ROLE_METADATA_KEYS and not list(elem):
            if tag_l in seen_role_keys:
                raise MetadataUnverifiableError(
                    f"duplicate XMP role metadata '{tag}' cannot be safely verified"
                )
            seen_role_keys.add(tag_l)
            out[tag] = (elem.text or "").strip()
            idx += 1
        elif elem.text and elem.text.strip():
            key = tag if tag not in out else f"{tag}_{idx}"
            out[key] = elem.text.strip()
            idx += 1
        for ak, av in elem.attrib.items():
            aname = ak.rsplit("}", 1)[-1]
            aname_l = aname.lower()
            if aname_l in ROLE_METADATA_KEYS:
                if aname_l in seen_role_keys:
                    raise MetadataUnverifiableError(
                        f"duplicate XMP role metadata attribute '{aname}' cannot be safely verified"
                    )
                seen_role_keys.add(aname_l)
                out[f"xmp:{aname}"] = (av or "").strip()
                idx += 1
            elif av and av.strip() and aname not in {"about", "parseType"}:
                key = f"xmp:{aname}" if f"xmp:{aname}" not in out else f"xmp:{aname}_{idx}"
                out[key] = av.strip()
                idx += 1
    return out


def _extract_pdf_stream_bytes(obj_body: bytes) -> bytes:
    m_start = re.search(rb"\bstream\r?\n", obj_body)
    m_end = re.search(rb"\r?\n?endstream\b", obj_body)
    if not m_start or not m_end or m_end.start() < m_start.end():
        raise MetadataUnverifiableError("malformed PDF metadata stream")
    header = obj_body[: m_start.start()]
    stream_data = obj_body[m_start.end() : m_end.start()]
    if re.search(rb"/Filter\b", header):
        if re.search(rb"/FlateDecode\b", header) and not re.search(
            rb"/(?:ASCIIHexDecode|ASCII85Decode|LZWDecode|RunLengthDecode|CCITTFaxDecode|JBIG2Decode|DCTDecode|JPXDecode|Crypt)\b",
            header,
        ):
            try:
                return zlib.decompress(stream_data)
            except zlib.error as exc:
                raise MetadataUnverifiableError(f"failed decompressing PDF FlateDecode metadata stream: {exc}") from exc
        raise MetadataUnverifiableError("unsupported PDF filter on metadata stream")
    return stream_data


def _extract_pdf_metadata_stdlib(path: Path) -> dict[str, str]:
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-") or b"%%EOF" not in raw:
        raise MetadataUnverifiableError("file is not a valid PDF document")
    if re.search(rb"/Encrypt\b", raw):
        raise MetadataUnverifiableError("encrypted PDF metadata cannot be verified")
    if re.search(rb"/Type\s*/ObjStm\b", raw):
        raise MetadataUnverifiableError(
            "compressed PDF object streams (/ObjStm) require pypdf for metadata verification"
        )

    metadata: dict[str, str] = {}

    # 1. Resolve all /Info references (latest wins for incremental updates).
    info_refs = list(re.finditer(rb"/Info\s+(\d+)\s+(\d+)\s+R\b", raw))
    if info_refs:
        ref = info_refs[-1]
        obj_body = _find_pdf_indirect_object(raw, int(ref.group(1)), int(ref.group(2)))
        if obj_body is None:
            raise MetadataUnverifiableError("PDF /Info object referenced in trailer cannot be resolved")
        dict_pos = obj_body.find(b"<<")
        if dict_pos == -1:
            raise MetadataUnverifiableError("PDF /Info object is not a valid dictionary")
        dict_body, _ = _extract_balanced_pdf_dict(obj_body, dict_pos)
        metadata.update(_parse_pdf_dict_entries(dict_body, raw))
    else:
        inline_info = list(re.finditer(rb"/Info\s*<<", raw))
        if inline_info:
            dict_start = inline_info[-1].end() - 2
            dict_body, _ = _extract_balanced_pdf_dict(raw, dict_start)
            metadata.update(_parse_pdf_dict_entries(dict_body, raw))

    # 2. Resolve any XMP /Metadata indirect streams referenced in the PDF.
    seen_meta_objs: set[tuple[int, int]] = set()
    for m in re.finditer(rb"/Metadata\s+(\d+)\s+(\d+)\s+R\b", raw):
        key = (int(m.group(1)), int(m.group(2)))
        if key in seen_meta_objs:
            continue
        seen_meta_objs.add(key)
        obj_body = _find_pdf_indirect_object(raw, key[0], key[1])
        if obj_body is None:
            raise MetadataUnverifiableError("PDF XMP /Metadata object cannot be resolved")
        xmp_bytes = _extract_pdf_stream_bytes(obj_body).strip()
        if not xmp_bytes:
            raise MetadataUnverifiableError("PDF XMP /Metadata stream is empty")
        for xk, xv in _parse_xmp_xml(xmp_bytes).items():
            metadata[f"xmp:{xk}" if not xk.startswith("xmp:") else xk] = xv

    return metadata


def _extract_pdf_metadata(path: Path) -> dict[str, str]:
    try:
        pypdf = importlib.import_module("pypdf")
    except Exception:
        return _extract_pdf_metadata_stdlib(path)

    try:
        reader = pypdf.PdfReader(str(path))
    except Exception as exc:
        raise MetadataUnverifiableError(f"pypdf failed to read PDF metadata: {exc}") from exc
    if reader.is_encrypted:
        raise MetadataUnverifiableError("encrypted PDF metadata cannot be verified")

    metadata: dict[str, str] = {}
    info = reader.metadata or {}
    for k, v in info.items():
        clean_k = str(k).lstrip("/")
        if not clean_k:
            continue
        if v is not None:
            metadata[clean_k] = str(v).strip()
        elif clean_k.lower() in ROLE_METADATA_KEYS:
            metadata[clean_k] = ""

    # Also check catalog XMP metadata stream if declared.
    root_obj = reader.trailer.get("/Root")
    if root_obj is not None:
        resolved_root = root_obj.get_object() if hasattr(root_obj, "get_object") else root_obj
        if isinstance(resolved_root, dict) and "/Metadata" in resolved_root:
            try:
                meta_obj = resolved_root["/Metadata"].get_object()
                xmp_bytes = meta_obj.get_data()
                for xk, xv in _parse_xmp_xml(xmp_bytes).items():
                    metadata[f"xmp:{xk}" if not xk.startswith("xmp:") else xk] = xv
            except Exception as exc:
                raise MetadataUnverifiableError(f"PDF XMP metadata unreadable: {exc}") from exc
    return metadata


def _extract_ooxml_metadata(path: Path, *, required_member: str) -> dict[str, str]:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            if required_member not in names:
                raise MetadataUnverifiableError(f"missing required OOXML member {required_member}")
            metadata: dict[str, str] = {}
            seen_role_props: set[str] = set()
            for prop_member in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
                if prop_member not in names:
                    continue
                try:
                    root = ET.fromstring(zf.read(prop_member))
                except ET.ParseError as exc:
                    raise MetadataUnverifiableError(f"malformed OOXML metadata {prop_member}: {exc}") from exc
                for elem in root.iter():
                    tag = elem.tag.rsplit("}", 1)[-1]
                    if tag == "property" and "name" in elem.attrib:
                        prop_name = elem.attrib["name"].strip()
                        val = "".join(t.strip() for t in elem.itertext() if t and t.strip())
                        prop_l = prop_name.lower()
                        if prop_l in ROLE_METADATA_KEYS:
                            if prop_l in seen_role_props:
                                raise MetadataUnverifiableError(
                                    f"duplicate OOXML role metadata '{prop_name}' cannot be safely verified"
                                )
                            seen_role_props.add(prop_l)
                            metadata[prop_name] = val
                        elif prop_name and val:
                            metadata[prop_name] = val
                    elif elem.text and elem.text.strip():
                        metadata[tag] = elem.text.strip()
            return metadata
    except MetadataUnverifiableError:
        raise
    except Exception as exc:
        raise MetadataUnverifiableError(f"failed inspecting OOXML metadata: {exc}") from exc


def _normalize_text_metadata_value(
    raw_val: str,
    *,
    key: str,
    source: str,
    strict_yaml: bool,
) -> str:
    val = raw_val.strip()
    if not val:
        raise MetadataUnverifiableError(
            f"empty metadata value for {key!r} ({source}) cannot be safely verified"
        )
    if val[0] in {'"', "'"}:
        quote = val[0]
        if len(val) < 2 or val[-1] != quote:
            raise MetadataUnverifiableError(
                f"unterminated quoted metadata value for {key!r} ({source})"
            )
        inner = val[1:-1]
        if quote == '"' and '"' in re.sub(r"\\.", "", inner):
            raise MetadataUnverifiableError(
                f"malformed quoted metadata value for {key!r} ({source})"
            )
        if quote == "'" and "'" in inner.replace("''", ""):
            raise MetadataUnverifiableError(
                f"malformed quoted metadata value for {key!r} ({source})"
            )
        val = inner.strip()
    elif strict_yaml:
        if (
            val in {"|", ">", "|-", ">-", "|+", ">+"}
            or val.startswith(("[", "{", "&", "*", "!"))
            or val.lower() in {"null", "~"}
        ):
            raise MetadataUnverifiableError(
                f"complex or null frontmatter value for {key!r} ({source}) cannot be safely verified"
            )
    if not val:
        raise MetadataUnverifiableError(
            f"empty normalized metadata value for {key!r} ({source}) cannot be safely verified"
        )
    return val


def _extract_text_metadata(path: Path, ext: str) -> dict[str, str]:
    try:
        text = path.read_bytes().decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise MetadataUnverifiableError(f"text document not valid UTF-8: {exc}") from exc

    metadata: dict[str, str] = {}
    role_declarations: list[tuple[str, str]] = []
    cleaned_text = text.removeprefix("\ufeff")
    lines = cleaned_text.splitlines()
    body_start_line = 0
    # YAML frontmatter (`--- ... ---`): if a frontmatter opener appears at the start,
    # it MUST close cleanly and parse completely; otherwise fail closed!
    if lines and lines[0].strip() == "---":
        end_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in {"---", "..."}:
                end_idx = idx
                break
        if end_idx is None:
            raise MetadataUnverifiableError(
                "unterminated YAML frontmatter header cannot be verified"
            )
        seen_fm_keys: set[str] = set()
        for line_no, raw_line in enumerate(lines[1:end_idx], start=2):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if raw_line[0] in {" ", "\t"} or ":" not in raw_line:
                raise MetadataUnverifiableError(
                    f"unsupported or malformed frontmatter syntax at line {line_no}"
                )
            k_raw, _, v_raw = raw_line.partition(":")
            key = k_raw.strip()
            if not key or not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
                raise MetadataUnverifiableError(
                    f"invalid frontmatter key at line {line_no}"
                )
            key_l = key.lower()
            if key_l in seen_fm_keys:
                raise MetadataUnverifiableError(
                    f"duplicate frontmatter key {key!r} at line {line_no} cannot be safely verified"
                )
            seen_fm_keys.add(key_l)
            val = _normalize_text_metadata_value(
                v_raw,
                key=key,
                source=f"frontmatter line {line_no}",
                strict_yaml=True,
            )
            if key_l in ROLE_METADATA_KEYS:
                role_declarations.append((key, val))
                if len(role_declarations) > 1:
                    raise MetadataUnverifiableError(
                        f"duplicate or conflicting role metadata declaration {key!r} at line {line_no}"
                    )
            metadata[key_l] = val
        body_start_line = end_idx + 1

    if ext == "tex":
        for cmd in ("title", "author", "subject", "keywords"):
            for idx_m, m in enumerate(re.finditer(rf"\\{cmd}\s*\{{([^}}]+)\}}", cleaned_text)):
                val = m.group(1).strip()
                if val:
                    target_k = cmd if cmd not in metadata else f"tex:{cmd}_{idx_m}"
                    metadata[target_k] = val

    body_text = "\n".join(lines[body_start_line:]) if body_start_line else cleaned_text
    for idx_c, m in enumerate(COMMENT_HEADER_RE.finditer(body_text[:4096])):
        prefix = m.group(1)
        key_l = m.group(2).strip().lower()
        raw_v = m.group(3).strip()
        if prefix == "<!--":
            if raw_v.endswith("-->"):
                raw_v = raw_v[:-3].strip()
            elif key_l in ROLE_METADATA_KEYS:
                raise MetadataUnverifiableError(
                    f"unterminated HTML comment role metadata for {key_l!r}"
                )
        if key_l in ROLE_METADATA_KEYS:
            val = _normalize_text_metadata_value(
                raw_v,
                key=key_l,
                source="comment header",
                strict_yaml=False,
            )
            role_declarations.append((key_l, val))
            if len(role_declarations) > 1:
                raise MetadataUnverifiableError(
                    f"duplicate or conflicting role metadata declaration {key_l!r} in comment header"
                )
            metadata[key_l] = val
        elif raw_v:
            val = raw_v
            if len(val) >= 2 and val[0] in {'"', "'"} and val[-1] == val[0]:
                val = val[1:-1].strip()
            if val:
                target_k = key_l if key_l not in metadata else f"comment:{key_l}_{idx_c}"
                metadata[target_k] = val
    return metadata


def inspect_document_metadata(path: Path, ext: str) -> dict[str, str]:
    """Extract real document metadata fail-closed; raises MetadataUnverifiableError if unverifiable."""
    ext_l = (ext or "").lower().lstrip(".")
    if ext_l not in VERIFIABLE_METADATA_EXTS:
        raise MetadataUnverifiableError(
            f"unsupported document format '.{ext_l}' cannot have role metadata verified"
        )
    if ext_l == "pdf":
        return _extract_pdf_metadata(path)
    if ext_l == "docx":
        return _extract_ooxml_metadata(path, required_member="word/document.xml")
    if ext_l == "xlsx":
        return _extract_ooxml_metadata(path, required_member="xl/workbook.xml")
    return _extract_text_metadata(path, ext_l)


def _extract_pdf_stdlib(path: Path) -> str:
    """Minimal zero-dependency fallback extracting literal text strings from uncompressed/Flate PDFs."""
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError("not a valid PDF header")
    if re.search(rb"/Encrypt\b", raw):
        raise ValueError("encrypted PDF cannot be extracted by stdlib backend")

    chunks_to_scan: list[bytes] = [raw]
    for m in re.finditer(rb"(\bstream\r?\n)(.*?)(\r?\n?endstream\b)", raw, re.DOTALL):
        body = m.group(2)
        try:
            chunks_to_scan.append(zlib.decompress(body))
        except zlib.error:
            pass

    pieces: list[str] = []
    for chunk in chunks_to_scan:
        for match in PDF_LITERAL_STR_RE.finditer(chunk):
            unescaped = _unescape_pdf_literal(match.group(1))
            decoded = _decode_pdf_bytes_string(unescaped).strip()
            if decoded and any(ch.isalnum() or "\u3400" <= ch <= "\u9fff" for ch in decoded):
                pieces.append(decoded)
            if sum(len(p) for p in pieces) >= MAX_TEXT_CHARS:
                break
    return _clean_text(" ".join(pieces))


def extract_pdf_text(path: Path, *, backend: str = "auto") -> tuple[str, str]:
    """Extract text from PDF using MIT/BSD-first pluggable backends."""
    chosen = detect_pdf_backend(backend)
    if chosen == "pypdf":
        pypdf = importlib.import_module("pypdf")
        reader = pypdf.PdfReader(str(path))
        chunks = [(page.extract_text() or "") for page in reader.pages]
        return _clean_text("\n".join(chunks)), "pypdf"
    if chosen == "pdfminer":
        high_level = importlib.import_module("pdfminer.high_level")
        return _clean_text(high_level.extract_text(str(path)) or ""), "pdfminer"
    if chosen == "pymupdf":
        fitz = importlib.import_module("fitz")
        with fitz.open(str(path)) as doc:
            return _clean_text("\n".join(page.get_text("text") for page in doc)), "pymupdf"
    return _extract_pdf_stdlib(path), "stdlib"


def _extract_docx_text(path: Path) -> str:
    with zipfile.ZipFile(path, "r") as zf:
        if "word/document.xml" not in zf.namelist():
            return ""
        root = ET.fromstring(zf.read("word/document.xml"))
    parts = [el.text for el in root.iter() if el.tag.endswith("}t") and el.text]
    return _clean_text(" ".join(parts))


def _extract_xlsx_text(path: Path) -> str:
    rows = read_xlsx_rows(path)
    cells = [str(cell) for row in rows for cell in row if cell is not None]
    return _clean_text(" ".join(cells))


def _extract_html_text(path: Path) -> str:
    raw = path.read_text(encoding="utf-8", errors="replace")
    stripped = SCRIPT_STYLE_RE.sub(" ", raw)
    stripped = TAG_RE.sub(" ", stripped)
    return _clean_text(html.unescape(stripped))


def extract_document_text(path: Path, ext: str, *, pdf_backend: str = "auto") -> tuple[str, str]:
    ext_l = (ext or "").lower().lstrip(".")
    if ext_l in PLAIN_TEXT_EXTS:
        return _clean_text(path.read_text(encoding="utf-8", errors="replace")), "text"
    if ext_l in HTML_EXTS:
        return _extract_html_text(path), "html"
    if ext_l == "docx":
        return _extract_docx_text(path), "docx"
    if ext_l == "xlsx":
        return _extract_xlsx_text(path), "xlsx"
    if ext_l == "pdf":
        return extract_pdf_text(path, backend=pdf_backend)
    return "", "metadata_only"


def build_search_catalog(
    workspace_root: Path,
    index_payload: dict[str, Any],
    *,
    index_sha256: str,
    previous_catalog: dict[str, Any] | None = None,
    pdf_backend: str = "auto",
) -> dict[str, Any]:
    """Build full-text search catalog pinned to `index_sha256`."""
    resolved_backend = detect_pdf_backend(pdf_backend)
    cache_map: dict[tuple[str, str], dict[str, Any]] = {}
    if isinstance(previous_catalog, dict) and isinstance(previous_catalog.get("documents"), list):
        for prev in previous_catalog["documents"]:
            if isinstance(prev, dict) and prev.get("rel") and prev.get("content_sha256"):
                cache_map[(prev["rel"], prev["content_sha256"])] = prev

    documents: list[dict[str, Any]] = []
    extraction_failures: list[dict[str, str]] = []

    for mat in index_payload.get("materials", []):
        rel = mat["rel"]
        sha = mat.get("content_sha256", "")
        cached = cache_map.get((rel, sha))
        if cached is not None and cached.get("extractor_backend") != "failed":
            content_terms = str(cached.get("content_terms") or "")
            used_backend = str(cached.get("extractor_backend") or "cached")
        else:
            content_terms = ""
            used_backend = "metadata_only"
            try:
                fpath = resolve_workspace_path(workspace_root, rel, allow_missing=False)
                content_terms, used_backend = extract_document_text(
                    fpath, mat.get("ext", ""), pdf_backend=pdf_backend
                )
            except (PathSecurityError, Exception) as exc:
                used_backend = "failed"
                extraction_failures.append({"rel": rel, "error": str(exc)})

        doc = dict(mat)
        doc["content_terms"] = content_terms
        doc["extractor_backend"] = used_backend
        documents.append(doc)

    return {
        "schema_version": SEARCH_INDEX_SCHEMA_VERSION,
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "index_sha256": index_sha256,
        "pdf_backend": resolved_backend,
        "document_count": len(documents),
        "documents": documents,
        "extraction_failures": extraction_failures,
    }
