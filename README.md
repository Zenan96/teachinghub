# TeachingHub

**Local-First, Offline-Ready Teaching Workspace & Classroom Projection Hub**

[English](README.md) | [简体中文](README.zh-CN.md)

TeachingHub is a lightweight, zero-cloud desktop web workspace for teachers, lecturers, and independent educators. Organize multi-course schedules, search local PDF/DOCX/XLSX/Markdown/TeX materials instantaneously, track print readiness and lesson feedback in plain JSON files, and project classroom slide decks in a sandboxed browser stage with fail-closed student handout protection.

> **Software-only clean-room repository**: TeachingHub ships the general-purpose software and a minimal synthetic demonstration workspace (`examples/demo-workspace/`) with zero real teaching materials, student records, or cloud dependencies.

![TeachingHub English Teacher Console (Synthetic Demo)](docs/assets/demo-console-en.png)

## 5-Second Quickstart

Requires **Python 3.9+** with **zero mandatory third-party dependencies**.

```bash
git clone https://github.com/Zenan96/teachinghub.git
cd teachinghub
python3 -m teachinghub serve --demo
```

Open `http://127.0.0.1:8787/` in your browser (or visit `/projection` for the isolated classroom projection shell). The `--demo` flag copies `examples/demo-workspace/` into a temporary runtime directory and never modifies tracked repository files.

To install the `teachinghub` console script in editable or standard mode:

```bash
pip install .
# Optional: MIT/BSD pure-Python PDF text extraction backend (recommended)
pip install ".[pdf]"
```

## Core Capabilities

- **Warm-Paper Multi-Course Calendar**: Arbitrary N-course week and day views driven by `teachinghub.json`, CSV/JSON/XLSX schedule adapters, holiday banners, high-contrast quiz/exam cards, sticky single-line prep/QA status bar, and per-lesson / course-level feedback ledgers (`open`, `addressed`, `declined`).
- **Instant Bilingual Search**: Client-side full-text and metadata search across local PDF, DOCX, XLSX, Markdown, and TeX files with unit-aware matching, material-kind tags, and conservative three-state audience filtering (`student`, `teacher`, `unknown`).
- **Recent Publications & Booklet Collapse**: 14/30/90-day activity windows with version collapsing so superseded drafts stay neatly grouped behind the latest release.
- **Plain-File Local Operations & Atomic Snapshots**: Feedback, print readiness, and append-only audit logs live as local JSON/JSONL files with strict corruption preservation; index + search index rebuilds commit atomically under a single `SNAPSHOT_HEAD.json` generation so metadata and search never drift across generations.
- **Isolated Classroom Projection & Explicit Student Handout Grants**:
  - Slide decks default to `projection.static_only: true` (server-side HTML sanitization with zero script execution).
  - Optional sandboxed active decks run on a dedicated read-only, no-API stage origin with per-session opaque lease URLs (`/s/<lease_token>/...`), strict `frame-src` + offline CSP, and `<iframe sandbox="allow-scripts">` (no `allow-same-origin`).
  - Student handout display requires an explicit teacher grant recorded in `.teachinghub/student_projection_grants.json` with live SHA-256 verification, fail-closed document metadata inspection (PDF `/Info` + XMP, OOXML `docProps`, Markdown/TeX frontmatter & comment headers), and anti-drift invalidation (`STALE_SLOT_CONTENT_DRIFT`) when slot-derived lessons move or swap dates.

![TeachingHub Classroom Projection Shell (Synthetic Demo)](docs/assets/demo-projection-stage.png)

## CLI Workflow

```bash
# 1. Initialize a clean workspace
python3 -m teachinghub init --workspace ./my-workspace --name "My Courses" --locale en

# 2. Build an atomic index + search snapshot
python3 -m teachinghub build --workspace ./my-workspace

# 3. Start strict loopback web console + isolated projection stage
python3 -m teachinghub serve --workspace ./my-workspace

# 4. Run built-in offline consistency QA (never auto-executes workspace hooks)
python3 -m teachinghub qa --workspace ./my-workspace

# 5. Explicitly grant, verify, or revoke a student handout for projection
python3 -m teachinghub projection grant \
  --workspace ./my-workspace \
  --course COURSE1 \
  --lesson COURSE1-L01 \
  --file courses/Course_1/worksheets/L01_Student.pdf
python3 -m teachinghub projection check --workspace ./my-workspace
python3 -m teachinghub projection revoke \
  --workspace ./my-workspace --course COURSE1 --lesson COURSE1-L01

# 6. Inspect environment, PDF backend, and snapshot health
python3 -m teachinghub doctor --workspace ./my-workspace
```

## Optional PDF Extraction Backends & License Layering

TeachingHub core code and zero-dependency standard-library runtime are licensed under the **MIT License** ([LICENSE](LICENSE)).

PDF text extraction is pluggable (`--pdf-backend auto|pypdf|pdfminer|stdlib|pymupdf`):

| Backend | Install Extra | Upstream License | Notes |
|---|---|---|---|
| `pypdf` | `pip install ".[pdf]"` | BSD-3-Clause | Recommended default when installed (`auto` prefers `pypdf`) |
| `pdfminer.six` | `pip install ".[pdf-alt]"` | MIT | Pure-Python MIT alternative |
| `stdlib` | Built-in | Python PSF / MIT | Zero-dependency fallback for uncompressed and FlateDecode PDFs |
| `pymupdf` | Self-installed (`fitz`) | AGPL-3.0 / Commercial | **Not bundled** in TeachingHub; strictly user-supplied opt-in backend |

## Scope & Roadmap

- **v0.1.0 (Current)**: Cross-platform local Web console (`en` / `zh-CN`), isolated two-origin Web projection stage, explicit student handout grant ledger, CSV/JSON/XLSX adapters, atomic snapshot engine, offline QA, and fail-closed repository leak/provenance audit gate.
- **v0.2 (Planned)**: Optional native macOS dual-display projection wrapper sharing the exact same `projection_grants.py` fail-closed contract.
- **Explicit Non-Goals**: No cloud hosting, multi-user SaaS sync, real teaching content bundling, or automatic execution of workspace-declared scripts.

## Documentation

- [Workspace Configuration & Schedule Adapters](docs/CONFIGURATION.md)
- [Classroom Projection & Student Handout Grants](docs/PROJECTION.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Contributing & Asset Provenance Rules](CONTRIBUTING.md)
- [License (MIT)](LICENSE)
