# Classroom Projection & Student Handout Grants

Classroom projection has two distinct safety problems:

1. **Untrusted Active Content**: HTML slide decks inside a workspace may contain arbitrary JavaScript and must never share origin privileges with the teacher console or exfiltrate workspace data.
2. **Preventing Accidental Teacher-Key Exposure**: Filename heuristics and deck `BUILD.json` files must never auto-approve a worksheet or answer key for student display.

TeachingHub solves both fail-closed.

## 1. Two-Origin Isolated Projection Architecture

When `projection.enabled` is `true`, `teachinghub serve` runs two separate loopback servers:

1. **Teacher Hub & Projection Shell (`http://127.0.0.1:<hub_port>`)**
   - Serves the teacher console (`/`) and the trusted projection shell (`/projection`).
   - Sends strict parent-page CSP on `/projection`:
     `frame-src http://127.0.0.1:<stage_port>; child-src http://127.0.0.1:<stage_port>; connect-src 'self'; object-src 'none'; base-uri 'none'`
   - The browser kernel blocks any child iframe navigation or redirect to any host/port other than `http://127.0.0.1:<stage_port>`.

2. **Dedicated Read-Only Stage Server (`http://127.0.0.1:<stage_port>`)**
   - Mounts **zero `/api/*` endpoints**, rejects non-`GET`/`HEAD` methods (`405`), returns **zero `3xx` redirects**, and emits **zero CORS headers**.
   - Rejects blanket deck URLs; files are served **only** through per-session opaque lease paths:
     `/s/<lease_token>/<relative_path_within_deck>`
   - Each projection window establishes a single `session_id` via CSRF-protected `POST /api/projection/session/select` (`Origin` + `Sec-Fetch-Site: same-origin` + `Content-Type: application/json`) and submits deck switches in strict monotonic `seq` order:
     - Switching Deck A → Deck B immediately revokes Deck A's lease (`403`).
     - Unselected decks are never accessible.
     - Stale out-of-order `seq` responses are ignored and cannot revoke a newer lease or overwrite the active session.
     - Multiple projection windows hold independent sessions and never interfere with each other.

### Safe Static Default vs. Opt-In Sandboxed Active Decks

| Setting | Default | Effective Mode | Behavior |
|---|---|---|---|
| `static_only: true`, `allow_sandboxed_active_decks: false` | **Yes** | `static_only` | HTML decks are sanitized server-side (stripping `<script>`, `on*` handlers, `<meta http-equiv="refresh">`, `<iframe>`/`<object>`/`<embed>`, `<base>`, external `http(s):` / `javascript:` URLs), served with `script-src 'none'`, and mounted in `<iframe sandbox="" referrerpolicy="no-referrer">`. |
| `static_only: false`, `allow_sandboxed_active_decks: true` | No | `sandboxed_active` | Mounted in `<iframe sandbox="allow-scripts" referrerpolicy="no-referrer">` (**no `allow-same-origin`**, no `allow-top-navigation`, no `allow-popups`, no `allow-forms`, no `allow-modals`) with stage offline CSP (`default-src 'none'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'self'; connect-src 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors http://127.0.0.1:<hub_port>`). |

If `static_only` is `true` **or** `allow_sandboxed_active_decks` is `false`, TeachingHub stays fail-closed in `static_only` mode.

### Minimal `postMessage` Contract

Sandboxed active decks have an opaque `null` origin and cannot access `window.parent`, cookies, `localStorage`, or teacher APIs. The parent shell accepts only strictly validated scalar state updates from `event.source === stageFrame.contentWindow`:

```json
{
  "type": "stage:ready | stage:state",
  "slideIndex": 0,
  "totalSlides": 12,
  "paused": false
}
```

No file paths, workspace payloads, or API tokens are ever sent into the stage iframe.

### Verified Delivery, Trusted-Shell Blackout & Web Shortcuts

- **Verified Delivery Before Entry**: Switching lessons immediately unmounts the previous deck iframe and blocks **Start** / `Enter` until `POST /api/projection/session/status` and `PerformanceResourceTiming` (with canonical URL percent-encoding for spaces and non-ASCII filenames) confirm HTTP `200` delivery matching the expected byte length. Delivery failures (`503`, truncated responses, inactive leases) stay in a retryable error state on the selected lesson and never fall back to a previous course's deck.
- **Trusted-Shell Blackout (`B`)**: While presenting, pressing `B` (or clicking **Blackout** in the floating stage HUD) raises a full-viewport opaque parent-shell curtain (`#stage-blackout`) above the stage iframe without relaxing `<iframe sandbox="">` isolation. Pressing `B`, `Esc`, or clicking the curtain restores the stage; pressing `H` or returning to Cover clears blackout automatically.
- **Implemented Web-Shell Shortcuts**: `F` (Full screen), `↵` (Start/Resume), `↑ ↓` (Switch lessons on Cover), `H` (Return to Cover Home), `B` (Blackout while presenting), `Esc` (Dismiss blackout or exit non-fullscreen stage).
- **Web Fallback Boundaries vs. Planned `v0.2` Native macOS App**: Browser projection uses drag-to-screen + Fullscreen API, browser PDF tabs for verified handouts, default-off read-only folder inspection (`server.allow_local_file_actions: false`), and two-origin iframe sandboxing rather than AppKit `NSScreen` / `PDFKit` / Finder / `WKContentWorld`.

## 2. Independent Student Handout Grants

Scanner discovery (`scanner.py`) and deck `BUILD.json` metadata (`ws_pdf`, `ws_pdf_sha256`) are treated strictly as **unverified candidates**. They never enable student handout projection by themselves.

### Grant Lifecycle

```bash
# Grant one verified student handout to a specific (course_id, lesson_id)
python3 -m teachinghub projection grant \
  --workspace ./my-workspace \
  --course CALC1 \
  --lesson CALC1-L01 \
  --file courses/Calculus_I/worksheets/CALC1-L01_Limits_Student.pdf

# Evaluate live status across all lessons (or one course/lesson)
python3 -m teachinghub projection check --workspace ./my-workspace

# Revoke an existing grant
python3 -m teachinghub projection revoke \
  --workspace ./my-workspace \
  --course CALC1 \
  --lesson CALC1-L01
```

Grants are persisted atomically to `.teachinghub/student_projection_grants.json` (with pre-write audit target validation and append-only audit logging):

```json
{
  "course_id": "CALC1",
  "lesson_id": "CALC1-L01",
  "lesson_id_source": "explicit",
  "lesson_content_sha256": "<64-hex>",
  "audience": "student",
  "rel_path": "courses/Calculus_I/worksheets/CALC1-L01_Limits_Student.pdf",
  "bytes": 894,
  "sha256": "<64-hex>",
  "status": "active",
  "granted_at": "2026-09-07T08:00:00Z"
}
```

### Fail-Closed Verification Gates (Enforced at Both Grant & Display Time)

A handout is **refused** if any of the following fail:

1. **Missing, Inactive, Conflicting, or Corrupt Ledger**: Returns `GRANT_MISSING`, `GRANT_INACTIVE`, `GRANT_CONFLICT`, or `GRANT_LEDGER_INVALID`.
2. **Containment & Active File Rejection**: File must be a regular non-symlink file inside the course root and must not be an active web file (`.html`, `.htm`, `.xhtml`, `.svg`, `.js`, `.mjs` → `ACTIVE_CONTENT_FORBIDDEN`).
3. **Conservative Path/Filename Audience**: Must classify explicitly as `student` (`teacher` → `TEACHER_SIGNAL_DETECTED`; `unknown` → `AUDIENCE_NOT_STUDENT`).
4. **Fail-Closed Document Role Metadata Inspection**:
   - Inspects real metadata across PDF (`/Info` + XMP streams), OOXML (`docProps/core.xml`, `app.xml`, `custom.xml`), and text/Markdown/TeX (YAML frontmatter + comment headers).
   - Rejects corrupt/truncated/encrypted/unresolvable PDFs, unsupported binary formats, unclosed or nested/malformed YAML frontmatter, blank role values after quote stripping (e.g. `role: ""`, `role: "   "`), and any duplicate or conflicting role declarations (`role` repeated, `role` + `audience`, frontmatter + comment header, `/Info` + XMP) as `METADATA_UNVERIFIABLE`.
   - Rejects teacher signals in metadata or extracted document body as `TEACHER_SIGNAL_DETECTED`.
5. **Anti-Drift Protection for Schedule Changes**:
   - When `lesson_id_source == "slot_derived"`, if the lesson content changes or two lessons swap dates/periods, `lesson_content_sha256` diverges and display fails closed with `STALE_SLOT_CONTENT_DRIFT`.
   - When `projection.require_explicit_lesson_id_for_grants: true`, slot-derived lessons are denied (`EXPLICIT_LESSON_ID_REQUIRED`).
6. **Live File Integrity**: On-disk byte count and SHA-256 must match the grant record (`FILE_SIZE_MISMATCH` / `FILE_HASH_MISMATCH`).

### Graceful Degradation

When a lesson lacks a valid student handout grant, TeachingHub disables only that lesson's **Student Handout** button and displays the exact reason code (for example `GRANT_MISSING` or `STALE_SLOT_CONTENT_DRIFT`). Calendar, search, operations, and slide projection continue working normally.
