"""Full-text & metadata search catalog builder with pluggable MIT/BSD PDF extraction."""
from __future__ import annotations

import html
import importlib
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from teachinghub.adapters.xlsx_adapter import read_xlsx_rows
from teachinghub.paths import PathSecurityError, resolve_workspace_path

SEARCH_INDEX_SCHEMA_VERSION = "teachinghub-search-index-1"
MAX_TEXT_CHARS = 120_000

PLAIN_TEXT_EXTS = frozenset({"md", "markdown", "txt", "tex", "csv", "json", "yaml", "yml", "rst"})
HTML_EXTS = frozenset({"html", "htm"})
SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
PDF_LITERAL_STR_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")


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


def _extract_pdf_stdlib(path: Path) -> str:
    """Minimal zero-dependency fallback extracting literal text strings from uncompressed PDFs."""
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError("not a valid PDF header")
    pieces: list[str] = []
    for match in PDF_LITERAL_STR_RE.finditer(raw):
        token = match.group(1)
        unescaped = (
            token.replace(b"\\(", b"(")
            .replace(b"\\)", b")")
            .replace(b"\\\\", b"\\")
            .replace(b"\\n", b" ")
            .replace(b"\\r", b" ")
            .replace(b"\\t", b" ")
        )
        decoded = unescaped.decode("utf-8", errors="ignore").strip()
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
