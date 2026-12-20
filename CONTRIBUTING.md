# Contributing to TeachingHub

Thank you for your interest in contributing to TeachingHub. Because TeachingHub handles real educators' local materials in deployment, this repository enforces strict clean-room, provenance, and security standards.

## Core Contribution Rules

1. **Zero Private School Data or Third-Party Copyrighted Curricula**: Never commit real school schedules, third-party copyrighted textbooks, exam banks, student records, local machine home paths, or personal email addresses. Demo fixtures must be either 100% original synthetic assets or author-owned original samples explicitly authorized for MIT release and sanitized of all private metadata.
2. **Positive Asset Provenance Allowlist**: Every non-core-source file added to the repository — including demo documents, HTML decks, schedules, seed JSON files, screenshots, fonts, icons, and media — **must** be registered in `assets/ASSET_PROVENANCE_MANIFEST.json` with:
   - `path` (POSIX relative path)
   - `asset_class`
   - `origin_type` (`original_synthetic`, `author_original_sample`, or `oss_third_party`)
   - `license`
   - `generation_or_source`
   - `bytes` (exact file byte length)
   - `sha256` (exact 64-hex SHA-256 digest)
   Unregistered assets or byte/hash mismatches fail CI automatically.
3. **Zero Mandatory Core Dependencies**: Keep core runtime functionality working on Python 3.9+ using only the Python standard library. Optional integrations (such as `pypdf` or `pdfminer.six`) must remain strictly optional and license-compatible with the MIT core. Never bundle AGPL/copyleft binaries or libraries.
4. **Fail-Closed Security Regressions**: Any change to path resolution, HTTP routing, projection isolation, handout grants, metadata verification, or QA hooks must include negative-control tests proving unsafe inputs are rejected.

## Local Verification Commands

Run all relevant test suites before opening a pull request:

```bash
# 1. Python unit, security, grant, and audit negative-control suite
PYTHONPATH=. python3 -B -m unittest discover -s tests -p 'test_*.py' -v

# 2. Frontend search & projection session-controller unit tests (Node.js >= 22)
node --test tests/test_search.js

# 3. Real Chrome/Chromium CDP E2E & active-deck isolation tests (Node.js >= 22 + Chrome/Chromium)
node --test tests/e2e_chrome_isolation.js

# 4. Full Git history + asset provenance + leak audit (requires non-shallow repo)
python3 -B scripts/oss_leak_audit.py --repo . --require-commits
```

## Pull Request Checklist

- [ ] Changes are scoped cleanly and follow existing code conventions.
- [ ] All unit, security, and frontend tests pass locally.
- [ ] Any new or modified non-source assets (including screenshots) are registered with exact `bytes` and `sha256` in `assets/ASSET_PROVENANCE_MANIFEST.json`.
- [ ] `python3 -B scripts/oss_leak_audit.py --repo . --require-commits` exits `0` with `finding_count: 0`.
- [ ] Documentation (`README.md`, `README.zh-CN.md`, `docs/*.md`) is updated if configuration, CLI flags, or security contracts changed.
