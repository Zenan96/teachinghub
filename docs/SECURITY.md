# Security Architecture & Threat Model

TeachingHub is a local-first web application designed to run exclusively on a single teacher's loopback interface. Because a teacher's local browser also visits arbitrary external websites and a workspace may contain untrusted HTML slide decks or externally shared schedules, TeachingHub enforces defense-in-depth at every boundary.

## Threat Matrix & Enforced Controls

| Threat | Control | Implementation |
|---|---|---|
| LAN/network exposure of local teaching files | Loopback-only binding (`127.0.0.1`, `::1`, `localhost`) fail-closed | `teachinghub/config.py`, `teachinghub/server.py` |
| DNS rebinding / cross-site local reads | Single exact loopback `Host` header + `Origin` / `Sec-Fetch-Site` checks on `GET` | `teachinghub/server.py` (`_local_request_ok`) |
| Cross-site state mutation (CSRF) | Mandatory dual same-origin credentials on `POST`: exact `Origin` + `Sec-Fetch-Site: same-origin` + `Content-Type: application/json` | `teachinghub/server.py` (`_post_csrf_ok`) |
| Path traversal or symlink escape out of workspace | Normalized workspace containment + non-symlink validation across every path component + `O_NOFOLLOW` writes | `teachinghub/paths.py`, `teachinghub/operations.py`, `teachinghub/snapshot.py` |
| Corrupt operational ledger overwritten silently | Strict schema/type validation on feedback, print-state, and grants ledgers; corrupt files return `409 Conflict` preserving original bytes | `teachinghub/operations.py`, `teachinghub/projection_grants.py` |
| Business write succeeding while audit log fails | `validate_audit_target()` opens/verifies the appendable non-symlink audit log **before** mutating feedback, print state, grants, or switching `SNAPSHOT_HEAD.json` | `teachinghub/operations.py`, `teachinghub/server.py` |
| Cross-generation index/search mismatch | Atomic `SNAPSHOT_HEAD.json` binding `generation_id`, `index_sha256`, and `search_index_sha256`, read as a matched pair under lock; old-generation cleanup restricted to verified marker-bearing directories | `teachinghub/snapshot.py` |
| Malicious HTML slide deck attacking teacher hub or exfiltrating over network | `static_only: true` default sanitizer + separate read-only no-API stage origin + per-session opaque leases + parent `frame-src` + stage offline CSP + `<iframe sandbox="allow-scripts">` (no `allow-same-origin`) | `teachinghub/stage_server.py`, `teachinghub/web/projection_shell.html` |
| Teacher answer key or unknown worksheet shown to students | Explicit grant ledger + live SHA-256 + fail-closed PDF/OOXML/Markdown role metadata verification + `STALE_SLOT_CONTENT_DRIFT` check | `teachinghub/projection_grants.py`, `teachinghub/search_catalog.py` |
| Arbitrary code execution on opening a shared workspace | Workspace-declared `qa.hooks` never execute automatically; opt-in local CLI hooks require absolute path, regular non-symlink non-world-writable file, and exact 64-hex SHA-256 pin | `teachinghub/qa.py`, `teachinghub/__main__.py` |
| Unintended personal data or private course materials entering open-source Git history | Positive asset provenance manifest + fail-closed full Git object graph & worktree scanner (`commit`, `tree`, `blob`, `tag`, shallow-clone rejection, compressed PNG metadata inspection) | `scripts/oss_leak_audit.py`, `assets/ASSET_PROVENANCE_MANIFEST.json` |

## File Serving Neutralization & Default-Off Local Actions

When `/api/file?rel=...` serves files from a configured course directory:

- Hidden dotfiles, `.teachinghub/*`, `teachinghub.json`, symlinks, and traversal paths are rejected (`403`).
- Active web formats (`.html`, `.htm`, `.xhtml`, `.svg`, `.svgz`, `.xml`, `.js`, `.mjs`) are neutralized on download with `Content-Type: text/plain; charset=utf-8`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: sandbox; default-src 'none'`.
- Plain-text and documentation notes (`.md`, `.markdown`, `.txt`, `.tex`, `.csv`, `.json`) are served inline as `Content-Type: text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff` so browsers preview them safely without script execution or MIME-triggered downloads.
- Desktop OS file actions (`POST /api/open`, `POST /api/reveal`) are disabled by default (`server.allow_local_file_actions: false`) and require explicit workspace configuration plus dual same-origin CSRF headers and indexed-path containment checks.

## Repository Leak & Provenance Audit Gate

`scripts/oss_leak_audit.py` enforces clean-room hygiene locally and in CI (`.github/workflows/ci.yml` with `fetch-depth: 0`):

- **Non-Shallow History Requirement**: Immediately fails closed (`PUB-SHALLOW-REPO`) if run on a shallow clone (`git rev-parse --is-shallow-repository != false`).
- **Full Object Graph Traversal**: Enumerates every `commit`, `tree`, `blob`, and annotated `tag` across `--all` (or explicit `--ref` arguments), catching deleted historical files, commit messages, author/committer/tagger identities, and compressed PNG `tEXt`/`zTXt`/`iTXt` metadata chunks.
- **Positive Asset Provenance Allowlist**: Any non-core-source file in the worktree or historical trees must be registered in `assets/ASSET_PROVENANCE_MANIFEST.json` with exact byte count, SHA-256, origin type, license, and valid image magic for `asset_class: "screenshot"`.
- **Two-Layer Rule Separation**: Public generic rules live in `scripts/oss_leak_audit.py` (user home paths, private keys, API/GitHub/AWS/Slack tokens, forbidden runtime/OS paths). Optional private rules live strictly outside the repository (`--private-rules-file`) and emit only redacted findings (`rule_id`, `object_type`, `short_hash`) without echoing patterns, snippets, or local paths.

## Automated Negative Controls

Security invariants are verified continuously by:

- `tests/test_security_and_server.py`: Path traversal/symlink escapes, non-loopback host rejection, GET/POST Host/Origin/Sec-Fetch-Site CSRF, corrupt ledger preservation, pre-write audit target validation, atomic snapshot switching, and QA hook RCE boundary.
- `tests/test_projection_and_demo.py`: Student handout grant negative controls (teacher key, unknown audience, post-grant tampering, `BUILD.json` self-claim, `STALE_SLOT_CONTENT_DRIFT`), fail-closed PDF/XMP/DOCX/Markdown metadata verification (including blank-after-unquote and duplicate/conflicting roles), per-session stage lease isolation, and zero-write `init` conflict preflight.
- `tests/test_search.js`: Bilingual search engine and single-session sequential deck-switch controller concurrency tests.
- `tests/e2e_chrome_isolation.js`: Real headless Chrome/Chromium CDP E2E tests including two independent projection tabs, rapid `A -> B` switching, and synthetic malicious HTML decks attempting external navigation (`window.location`, `<meta refresh>`, `<a href>` click), `fetch`/`XHR`, nested iframes, and external resources — verified against a real local external test receiver recording strictly `0` HTTP requests.
- `tests/test_oss_leak_audit.py`: Unregistered clean HTML deck, 1-byte tampered asset, deleted historical file, commit-message/author-identity violation, shallow clone, annotated tag, runtime path, PNG `zTXt` hidden metadata, fake screenshot magic, and OS junk detection.
