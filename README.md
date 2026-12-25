# TeachingHub

**Local-First, Offline-Ready Teaching Workspace & Classroom Projection Hub**

[English](README.md) | [简体中文](README.zh-CN.md)

TeachingHub is a lightweight, zero-cloud desktop web workspace for teachers, lecturers, and independent educators. Organize multi-course schedules, search local PDF/DOCX/XLSX/Markdown/TeX materials instantaneously, track print readiness and lesson feedback in plain JSON files, and project classroom slide decks in a sandboxed browser stage with trusted-shell blackout and fail-closed student handout protection.

> **Clean-room software repository & curated author-original demo**: TeachingHub ships the general-purpose local-first software together with a small, curated demonstration workspace (`examples/demo-workspace/`) containing author-original, copyright-clear sample materials explicitly authorized for MIT distribution (plus synthetic schedules/seed state). Every non-source file is pinned in [assets/ASSET_PROVENANCE_MANIFEST.json](assets/ASSET_PROVENANCE_MANIFEST.json) with zero student records, zero real school schedules or personal identities, zero third-party copyrighted textbooks/exam banks, and zero cloud dependencies.

![TeachingHub English Teacher Console (Demo)](docs/assets/demo-console-en.png)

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

- **Warm-Paper Multi-Course Calendar & Prep Console (`/`)**: Arbitrary N-course week and day views driven by `teachinghub.json`, CSV/JSON/XLSX schedule adapters, holiday banners, high-contrast quiz/exam cards, sticky 14-day prep & QA bar, and fingerprint-bound lesson/course feedback ledgers (`open`, `addressed`, `declined`) that preserve rescheduled slot history strictly read-only.
- **Instant Bilingual Search, Recent Publications, Booklets & Library**: Client-side full-text and metadata search across local PDF, DOCX, XLSX, Markdown, and TeX files with unit-aware matching, conservative three-state audience filtering (`student`, `teacher`, `unknown`), date-first 14/30/90-day or custom-range Recent filtering with per-unit/directory version collapse, and safe `#file-inspector` inline preview (PDF + `text/plain` Markdown/TeX) with local `/api/open` and `/api/reveal` disabled by default.
- **Plain-File Local Operations & Atomic Snapshots**: Feedback, print readiness, and append-only audit logs live as local JSON/JSONL files with strict corruption preservation (`409 Conflict`); index + search index rebuilds commit atomically under a single `SNAPSHOT_HEAD.json` generation so metadata and search never drift.
- **Isolated Classroom Projection Cover, Trusted Blackout & Student Handout Grants (`/projection`)**:
  - Two-column Warm Paper Cover Home with course tabs, lesson readiness badges, roadmap pills, verified stage delivery checks (`POST /api/projection/session/status`), and trusted-shell full-viewport Blackout (`B` / `Esc` / HUD toggle) without relaxing iframe isolation.
  - Web-shell keyboard shortcuts: `F` Full screen · `↵` Start/Resume · `↑ ↓` Switch lessons · `H` Home · `B` Blackout · `Esc` Exit.
  - Slide decks default to `projection.static_only: true` (server-side HTML sanitization with zero script execution). Optional sandboxed active decks run on a dedicated read-only, no-API stage origin with per-session opaque lease URLs (`/s/<lease_token>/...`), strict `frame-src` + offline CSP, and `<iframe sandbox="allow-scripts">` (no `allow-same-origin`).
  - Student handout display requires an explicit teacher grant recorded in `.teachinghub/student_projection_grants.json` with live SHA-256 verification, fail-closed document metadata inspection (PDF `/Info` + XMP, OOXML `docProps`, Markdown/TeX frontmatter & comment headers), and anti-drift invalidation (`STALE_SLOT_CONTENT_DRIFT`) when slot-derived lessons move or swap dates.

![TeachingHub Classroom Projection Cover Home (Demo)](docs/assets/demo-projection-cover.png)

![TeachingHub Isolated Classroom Projection Stage (Demo)](docs/assets/demo-projection-stage.png)

### Web Projection vs. Planned Native macOS Wrapper (`v0.2`)

The cross-platform `v0.1.x` browser shell intentionally degrades OS-only AppKit capabilities instead of pretending browser equivalence:

| Capability | `v0.1.x` Cross-Platform Web Shell | Planned `v0.2` Native macOS Wrapper |
|---|---|---|
| External display selection | Browser window drag + `[F]` fullscreen hint | `NSScreen` display picker |
| Fullscreen presentation | Standard Web Fullscreen API (`F`) | Dedicated macOS Space fullscreen |
| Side-by-side student handout | Verified `/api/projection/handout` opened in browser PDF tab | Native side `PDFKit` window |
| Reveal files in OS file manager | Default-off read-only `#folder-popover` (opt-in `server.allow_local_file_actions: true`) | Native Finder reveal |
| Slide execution isolation | Separate read-only stage origin + opaque leases + `<iframe sandbox>` + offline CSP + trusted-shell Blackout (`B`) | `WKContentWorld` isolation sharing the exact `projection_grants.py` contract |

## CLI Workflow

```bash
# 1. Initialize a clean workspace (creates courses/COURSE1/worksheets/ and schedules/course1.csv)
python3 -m teachinghub init --workspace ./my-workspace --name "My Courses" --locale en

# 2. Place your first student handout PDF into the initialized course folder, then build an atomic snapshot
cp ./L01_Student.pdf ./my-workspace/courses/COURSE1/worksheets/L01_Student.pdf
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
  --file courses/COURSE1/worksheets/L01_Student.pdf
python3 -m teachinghub projection check --workspace ./my-workspace
python3 -m teachinghub projection revoke \
  --workspace ./my-workspace --course COURSE1 --lesson COURSE1-L01

# 6. Inspect environment, PDF backend, and snapshot health
python3 -m teachinghub doctor --workspace ./my-workspace
```

## Optional PDF Extraction Backends & License Layering

TeachingHub core code and zero-dependency standard-library runtime are licensed under the **MIT License** ([LICENSE](LICENSE)). Packaged distributions (`teachinghub-*.whl` and `.tar.gz` sdist) declare `MIT AND OFL-1.1` and bundle [LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and [LICENSES/OFL-1.1.txt](LICENSES/OFL-1.1.txt) offline to cover the KaTeX CSS (MIT) and embedded KaTeX WOFF2 font faces (SIL OFL-1.1) used in the offline demo decks.

PDF text extraction is pluggable (`--pdf-backend auto|pypdf|pdfminer|stdlib|pymupdf`):

| Backend | Install Extra | Upstream License | Notes |
|---|---|---|---|
| `pypdf` | `pip install ".[pdf]"` | BSD-3-Clause | Recommended default when installed (`auto` prefers `pypdf`) |
| `pdfminer.six` | `pip install ".[pdf-alt]"` | MIT | Pure-Python MIT alternative |
| `stdlib` | Built-in | Python PSF / MIT | Zero-dependency fallback for uncompressed and FlateDecode PDFs |
| `pymupdf` | Self-installed (`fitz`) | AGPL-3.0 / Commercial | **Not bundled** in TeachingHub; strictly user-supplied opt-in backend |

## Scope & Roadmap

- **v0.1.1 (Current)**: Hardens cross-process ledger and audit locking, live config validation on stage requests, startup restart banners for projection toggles, time-aware projection pointers, recent-collapse scoping, snapshot prune retries, modal focus trapping, and Ubuntu/cross-platform Chrome CDP E2E startup readiness diagnostics.
- **v0.1.0**: Initial public release with cross-platform local Web console (`en` / `zh-CN`), two-column Projection Cover & isolated two-origin Web projection stage with trusted-shell Blackout (`B`), explicit student handout grant ledger, CSV/JSON/XLSX adapters, atomic snapshot engine, offline QA, and fail-closed repository leak/provenance audit gate.
- **v0.2 (Planned)**: Optional native macOS dual-display projection wrapper sharing the exact same `projection_grants.py` fail-closed contract.
- **Explicit Non-Goals**: No cloud hosting, multi-user SaaS sync, bundling of private school schedules/student records or third-party copyrighted curricula, or automatic execution of workspace-declared scripts.

## Documentation

- [Workspace Configuration & Schedule Adapters](docs/CONFIGURATION.md)
- [Classroom Projection & Student Handout Grants](docs/PROJECTION.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Contributing & Asset Provenance Rules](CONTRIBUTING.md)
- [Third-Party Notices (KaTeX MIT / OFL-1.1)](THIRD_PARTY_NOTICES.md)
- [SIL Open Font License 1.1 (KaTeX Fonts)](LICENSES/OFL-1.1.txt)
- [License (MIT)](LICENSE)
