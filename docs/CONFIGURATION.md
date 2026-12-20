# Workspace Configuration & Schedule Adapters

TeachingHub workspaces are configured declaratively through a single `teachinghub.json` file at the workspace root. No hardcoded course names, school directories, or private automation pointers exist in the core engine.

## Minimal `teachinghub.json`

```json
{
  "schema_version": "teachinghub-config-1",
  "workspace_name": "My Teaching Workspace",
  "locale": "en",
  "server": {
    "host": "127.0.0.1",
    "port": 8787
  },
  "courses": [
    {
      "id": "CALC1",
      "name": "Calculus I",
      "short": "Calc I",
      "color": "#1E5B70",
      "root": "courses/Calculus_I",
      "schedule": {
        "format": "csv",
        "path": "schedules/calc1.csv"
      },
      "topics": {
        "1.1": "Limits and Continuity",
        "2.1": "Derivatives as Rates"
      }
    }
  ],
  "taxonomy": {
    "kinds": ["slides", "ws", "hw", "quiz", "exam", "notes", "other"],
    "audiences": ["student", "teacher", "unknown"],
    "unknown_audience_policy": "teacher_only_never_project",
    "ignore_dirs": [".git", "__pycache__", "node_modules", "_archive", "tmp", ".teachinghub"]
  },
  "calendar": {
    "holidays_file": "schedules/holidays.json",
    "hide_ordinary_weekends": true
  },
  "projection": {
    "enabled": true,
    "static_only": true,
    "allow_sandboxed_active_decks": false,
    "require_explicit_lesson_id_for_grants": false,
    "decks_glob": "courses/**/projection/**/BUILD.json",
    "student_grants_file": ".teachinghub/student_projection_grants.json"
  }
}
```

You can generate a clean starter workspace with:

```bash
python3 -m teachinghub init --workspace ./my-workspace --name "My Courses" --locale en
```

`teachinghub init` preflights every planned directory and file target before creating anything; if any target already exists, it fails closed with zero writes.

## Field Reference

### Top-Level Fields

- `schema_version` (**required**): Must be `"teachinghub-config-1"`. Unrecognized major or newer minor schema versions fail closed on load rather than silently misinterpreting fields.
- `workspace_name`: Display title shown in the Web console top bar.
- `locale`: Default UI language (`"zh-CN"` or `"en"`). Users can toggle live in the Web console.

### `server`

- `host`: **Loopback-only**. Allowed values are `"127.0.0.1"`, `"::1"`, and `"localhost"`. Any non-loopback host (`0.0.0.0`, `::`, LAN IP, external hostname) is rejected fail-closed at both config load and server startup.
- `port`: Integer `0..65535` (default `8787`; `0` binds an ephemeral local port).
- `allow_local_file_actions` (default `false`): Controls optional desktop convenience endpoints `POST /api/open` and `POST /api/reveal`. When `false`, the console uses safe read-only `#file-inspector` browser previews (`/api/file?rel=...`) and read-only folder inspection; enabling `true` still enforces strict CSRF, loopback-only host checks, workspace containment, non-symlink checks, and safe extension allowlists.

### `courses`

Non-empty list of course objects:

- `id` (**required**): Immutable identifier matching `^[A-Za-z0-9_-]{1,32}$`, unique across the workspace.
- `name` (**required**): Full display name.
- `short`: Compact badge label (defaults to `id`).
- `color`: Six-digit hex color (e.g. `"#1E5B70"`).
- `root` (**required**): Workspace-relative directory containing the course's materials (must stay inside the workspace with zero symlinks).
- `schedule`: Optional schedule adapter object:
  - `format`: `"csv"`, `"json"`, or `"xlsx"`.
  - `path`: Workspace-relative schedule file path.
  - `sheet`: Optional worksheet name for `"xlsx"` files.
- `topics`: Optional mapping of unit/topic codes to display titles used by search indexing and lesson tags.

### `taxonomy`

- `kinds`: Non-empty list of lowercase material-kind tokens (`slides`, `ws`, `hw`, `quiz`, `exam`, `notes`, `other`).
- `audiences`: Must include `"student"`, `"teacher"`, and `"unknown"`.
- `unknown_audience_policy`: Must remain `"teacher_only_never_project"`. Files that cannot be conservatively identified as student-facing are labeled `unknown`, remain visible only in the teacher console, and are never eligible for student projection.
- `ignore_dirs`: Directory names excluded from scanning (`.git` and `.teachinghub` are always merged in).

### `calendar`

- `holidays_file`: Optional workspace-relative JSON file listing holiday dates (`[{"date": "YYYY-MM-DD", "name": "..."}]`).
- `hide_ordinary_weekends`: Boolean controlling whether ordinary Sat/Sun columns without lessons are hidden in week view.

### `projection`

- `enabled`: Enable/disable `/projection` and the companion read-only stage server.
- `static_only` (default `true`): Sanitize HTML decks and enforce `script-src 'none'`.
- `allow_sandboxed_active_decks` (default `false`): Active JS slide decks are allowed **only** when both `static_only: false` and `allow_sandboxed_active_decks: true` are explicitly configured.
- `require_explicit_lesson_id_for_grants` (default `false`): When `true`, only schedule rows with an explicit `lesson_id` may receive student handout grants (slot-derived IDs are forbidden).
- `decks_glob`: Workspace-relative glob discovering `BUILD.json` slide deck candidates (treated as untrusted hints, never auto-granted as student handouts).
- `student_grants_file`: Workspace-relative path for the explicit student handout grant ledger (default `".teachinghub/student_projection_grants.json"`).

## Schedule Adapters (`csv`, `json`, `xlsx`)

All three adapters parse into the same canonical slot schema using only the Python standard library (including zero-dependency OOXML XML parsing for `.xlsx`):

| Field | Format | Notes |
|---|---|---|
| `lesson_id` | string | Optional in source; if omitted, derived deterministically as `<course_id>@<date>@<period>` |
| `lesson_id_source` | `"explicit"` \| `"slot_derived"` | Tracks whether the teacher provided a stable ID or the slot fell back to date/period derivation |
| `lesson_content_sha256` | 64-hex SHA-256 | Fingerprint of normalized `{course_id, title, kind, topics}` used to detect slot-swap content drift; for `slot_derived` slots, print state and lesson-scoped feedback bind to this fingerprint so rescheduling and rebuilding never carry old records onto the replacement lesson (prior records remain read-only in the lesson modal) |
| `date` | `YYYY-MM-DD` | Required ISO date |
| `period` | string | Period/section label (e.g. `P1`, `Block A`) |
| `start_time`, `end_time` | string | Optional `HH:MM` labels |
| `title` | string | Required lesson title |
| `kind` | `lesson` \| `quiz` \| `exam` \| `review` \| `holiday` | Controls calendar card styling and filtering |
| `topics` | string list | Semicolon/comma-separated in CSV/XLSX or array in JSON |
| `notes` | string | Optional teacher notes |

Duplicate `(course_id, lesson_id)` entries — including conflicting slot-derived collisions on the same `(course_id, date, period)` — fail closed with a schedule error rather than silently merging lessons.

## Atomic Same-Generation Snapshots

Running `python3 -m teachinghub build --workspace ./my-workspace` (or clicking **Rebuild Index** in the console):

1. Scans all configured course roots (skipping symlinks with explicit warnings) and extracts searchable text.
2. Writes `index.json`, `search_index.json` (recording `index_sha256`), and a generation verification marker `.teachinghub-generation.json` inside `.teachinghub/runtime/generations/<generation_id>/`.
3. Atomically switches `.teachinghub/runtime/SNAPSHOT_HEAD.json` via temp file + `fsync` + `os.replace`.
4. Prunes only older generations carrying a verified `.teachinghub-generation.json` marker and exact tool-owned files, leaving unrelated directories untouched.

The server reads `index.json` and `search_index.json` as a matched pair under lock so the calendar and search catalog never serve mismatched generations.

## PDF Extraction Backends

Use `--pdf-backend` on `teachinghub build` (default `auto`):

- `auto`: Uses `pypdf` if installed, else `pdfminer.six`, else the built-in zero-dependency `stdlib` extractor.
- `pypdf`: Recommended BSD-3-Clause pure-Python backend (`pip install ".[pdf]"`).
- `pdfminer`: MIT pure-Python backend (`pip install ".[pdf-alt]"`).
- `stdlib`: Built-in fallback with zero external dependencies.
- `pymupdf`: Opt-in only if the user independently installs `PyMuPDF` (`fitz`, AGPL-3.0/commercial); never bundled by TeachingHub.

Check active backend detection at any time with:

```bash
python3 -m teachinghub doctor --workspace ./my-workspace
```
