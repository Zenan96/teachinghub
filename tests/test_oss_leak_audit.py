"""Negative-control and positive-control tests for scripts/oss_leak_audit.py.

Uses isolated temporary Git repositories and synthetic test tokens so no sensitive
literals ever exist inside the open-source repository.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = REPO_ROOT / "scripts" / "oss_leak_audit.py"

ALLOWED_NAME = "OSS Maintainer"
ALLOWED_EMAIL = "123456+oss-maintainer@users.noreply.github.com"


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc


def _init_clean_repo(base: Path) -> Path:
    repo = base / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "--local", "user.name", ALLOWED_NAME)
    _git(repo, "config", "--local", "user.email", ALLOWED_EMAIL)
    (repo / "assets").mkdir()
    (repo / "assets" / "ASSET_PROVENANCE_MANIFEST.json").write_text(
        json.dumps(
            {"schema_version": "teachinghub-asset-provenance-1", "assets": []},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial clean commit")
    return repo


def _write_private_rules(base: Path, *, forbidden_word: str = "SYNTHETIC_SECRET_TOKEN_XYZ") -> Path:
    rules_path = base / "private_rules.local.json"
    rules_path.write_text(
        json.dumps(
            {
                "schema_version": "oss-private-rules-1",
                "allowed_git_identities": [{"name": ALLOWED_NAME, "email": ALLOWED_EMAIL}],
                "rules": [
                    {
                        "id": "PRIV-TEST-001",
                        "type": "literal_ci",
                        "pattern": forbidden_word,
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return rules_path


def _run_audit(repo: Path, *extra_args: str) -> tuple[int, dict, str, str]:
    proc = subprocess.run(
        [sys.executable, "-B", str(AUDIT_SCRIPT), "--repo", str(repo), *extra_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, payload, proc.stdout, proc.stderr


class TestOssLeakAuditNegativeControls(unittest.TestCase):
    def test_positive_clean_repo_with_registered_asset_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_clean_repo(base)
            rules = _write_private_rules(base)

            deck_path = repo / "examples" / "demo-workspace" / "courses" / "slide1.html"
            deck_path.parent.mkdir(parents=True)
            deck_bytes = b"<!doctype html><html><body><h1>Synthetic Lesson 1</h1></body></html>\n"
            deck_path.write_bytes(deck_bytes)

            manifest = {
                "schema_version": "teachinghub-asset-provenance-1",
                "assets": [
                    {
                        "path": "examples/demo-workspace/courses/slide1.html",
                        "asset_class": "example_html_deck",
                        "origin_type": "original_synthetic",
                        "license": "MIT",
                        "generation_or_source": "unit test fixture",
                        "bytes": len(deck_bytes),
                        "sha256": hashlib.sha256(deck_bytes).hexdigest(),
                    }
                ],
            }
            (repo / "assets" / "ASSET_PROVENANCE_MANIFEST.json").write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "Add registered synthetic deck")

            rc, payload, _, _ = _run_audit(repo, "--private-rules-file", str(rules))
            self.assertEqual(rc, 0)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["finding_count"], 0)
            self.assertEqual(payload["stats"]["assets_verified_worktree"], 1)

    def test_neg1_unregistered_clean_html_deck_rejected(self) -> None:
        """Negative control 1: clean HTML slide deck with zero sensitive words is rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_clean_repo(base)
            unregistered = repo / "examples" / "lecture.html"
            unregistered.parent.mkdir(parents=True)
            unregistered.write_text(
                "<!doctype html><html><body><h1>Calculus Limits</h1></body></html>\n",
                encoding="utf-8",
            )
            rc, payload, _, _ = _run_audit(repo)
            self.assertEqual(rc, 1)
            self.assertFalse(payload["passed"])
            rule_ids = {f["rule_id"] for f in payload["findings"]}
            self.assertIn("PUB-ASSET-UNREGISTERED", rule_ids)

    def test_neg2_registered_asset_tampered_by_one_byte_rejected(self) -> None:
        """Negative control 2: modifying 1 byte of a registered asset is rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_clean_repo(base)
            asset = repo / "examples" / "notes.html"
            asset.parent.mkdir(parents=True)
            original = b"<html><body>Topic A</body></html>\n"
            asset.write_bytes(original)
            manifest = {
                "schema_version": "teachinghub-asset-provenance-1",
                "assets": [
                    {
                        "path": "examples/notes.html",
                        "asset_class": "example_html_deck",
                        "origin_type": "original_synthetic",
                        "license": "MIT",
                        "generation_or_source": "unit test fixture",
                        "bytes": len(original),
                        "sha256": hashlib.sha256(original).hexdigest(),
                    }
                ],
            }
            (repo / "assets" / "ASSET_PROVENANCE_MANIFEST.json").write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "Add registered asset")

            # Tamper exactly 1 byte (same length, different hash).
            tampered = original.replace(b"Topic A", b"Topic B")
            self.assertEqual(len(tampered), len(original))
            asset.write_bytes(tampered)

            rc, payload, _, _ = _run_audit(repo)
            self.assertEqual(rc, 1)
            self.assertFalse(payload["passed"])
            rule_ids = {f["rule_id"] for f in payload["findings"]}
            self.assertIn("PUB-ASSET-HASH-MISMATCH", rule_ids)

    def test_neg3_deleted_historical_file_caught(self) -> None:
        """Negative control 3: a sensitive or unregistered file deleted in a later commit is caught."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_clean_repo(base)
            secret_word = "SYNTHETIC_HISTORY_LEAK_991"
            rules = _write_private_rules(base, forbidden_word=secret_word)

            # Commit 2 adds a file containing forbidden content AND an unregistered HTML deck.
            leaked_py = repo / "teachinghub" / "temp_leak.py"
            leaked_py.parent.mkdir(parents=True)
            leaked_py.write_text(f'NOTE = "{secret_word}"\n', encoding="utf-8")
            leaked_html = repo / "examples" / "removed_deck.html"
            leaked_html.parent.mkdir(parents=True)
            leaked_html.write_text("<html><body>Temporary Deck</body></html>\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "Accidental commit")

            # Commit 3 deletes both files so HEAD worktree looks clean.
            leaked_py.unlink()
            leaked_html.unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "Delete files in later commit")

            rc, payload, stdout, stderr = _run_audit(repo, "--private-rules-file", str(rules))
            self.assertEqual(rc, 1)
            self.assertFalse(payload["passed"])
            rule_ids = {f["rule_id"] for f in payload["findings"]}
            self.assertIn("PRIV-TEST-001", rule_ids)
            self.assertIn("PUB-ASSET-UNREGISTERED", rule_ids)
            # Redaction check: private rule plaintext must NEVER appear in stdout/stderr.
            self.assertNotIn(secret_word, stdout)
            self.assertNotIn(secret_word, stderr)

    def test_neg4_commit_message_or_author_identity_violation_caught(self) -> None:
        """Negative control 4: forbidden term in commit message or unauthorized author identity is caught."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_word = "SYNTHETIC_MSG_FORBIDDEN_442"
            rules = _write_private_rules(base, forbidden_word=secret_word)

            # Subcase A: only commit message contains forbidden word.
            repo_msg = _init_clean_repo(base / "case_msg" if False else base)
            (repo_msg / "README.md").write_text("# Clean Update\n", encoding="utf-8")
            _git(repo_msg, "add", "README.md")
            _git(repo_msg, "commit", "-m", f"Clean tree but message has {secret_word}")

            rc_msg, payload_msg, stdout_msg, stderr_msg = _run_audit(
                repo_msg, "--private-rules-file", str(rules)
            )
            self.assertEqual(rc_msg, 1)
            self.assertIn("PRIV-TEST-001", {f["rule_id"] for f in payload_msg["findings"]})
            self.assertNotIn(secret_word, stdout_msg)
            self.assertNotIn(secret_word, stderr_msg)

            # Subcase B: unauthorized commit author identity.
            base_auth = base / "case_author"
            base_auth.mkdir()
            repo_auth = _init_clean_repo(base_auth)
            _git(repo_auth, "config", "--local", "user.name", "Private Real Name")
            _git(repo_auth, "config", "--local", "user.email", "private-real@example.com")
            (repo_auth / "README.md").write_text("# Another Clean Update\n", encoding="utf-8")
            _git(repo_auth, "add", "README.md")
            _git(repo_auth, "commit", "-m", "Clean commit message")

            rc_auth, payload_auth, stdout_auth, _ = _run_audit(
                repo_auth, "--private-rules-file", str(rules)
            )
            self.assertEqual(rc_auth, 1)
            self.assertIn("PUB-IDENTITY-UNAUTHORIZED", {f["rule_id"] for f in payload_auth["findings"]})
            self.assertNotIn("Private Real Name", stdout_auth)
            self.assertNotIn("private-real@example.com", stdout_auth)

    def test_neg5_shallow_clone_rejected(self) -> None:
        """Negative control 5: shallow clone (`--depth 1`) is rejected fail-closed."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            origin = _init_clean_repo(base)
            (origin / "README.md").write_text("# Second Commit\n", encoding="utf-8")
            _git(origin, "add", "README.md")
            _git(origin, "commit", "-m", "Second commit")

            shallow_clone = base / "shallow"
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", origin.resolve().as_uri(), str(shallow_clone)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            rc, payload, _, _ = _run_audit(shallow_clone)
            self.assertEqual(rc, 1)
            self.assertFalse(payload["passed"])
            self.assertTrue(payload["shallow_repository"])
            self.assertIn("PUB-SHALLOW-REPO", {f["rule_id"] for f in payload["findings"]})

    def test_extra_annotated_tag_and_runtime_file_and_inrepo_rules_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_word = "SYNTHETIC_TAG_LEAK_777"
            rules = _write_private_rules(base, forbidden_word=secret_word)
            repo = _init_clean_repo(base)

            # Annotated tag with forbidden word in tag message.
            _git(repo, "tag", "-a", "v0.0.1-test", "-m", f"Release note {secret_word}")
            rc, payload, stdout, _ = _run_audit(repo, "--private-rules-file", str(rules))
            self.assertEqual(rc, 1)
            self.assertIn("PRIV-TEST-001", {f["rule_id"] for f in payload["findings"]})
            self.assertNotIn(secret_word, stdout)

            # Forbidden runtime file `index.json` in worktree rejected.
            (repo / "index.json").write_text("{}\n", encoding="utf-8")
            rc2, payload2, _, _ = _run_audit(repo)
            self.assertEqual(rc2, 1)
            self.assertIn("PUB-RUNTIME-PATH", {f["rule_id"] for f in payload2["findings"]})

            # Passing a private rules file inside the repo fails closed with exit code 2.
            inside_rules = repo / "inside.local.json"
            inside_rules.write_text("{}\n", encoding="utf-8")
            rc3, _, _, stderr3 = _run_audit(repo, "--private-rules-file", str(inside_rules))
            self.assertEqual(rc3, 2)
            self.assertIn("outside", stderr3.lower())

    def test_png_compressed_metadata_invalid_screenshot_and_os_junk_rejected(self) -> None:
        def _png_chunk(ctype: bytes, body: bytes) -> bytes:
            crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
            return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", crc)

        def _make_png(extra_chunks: bytes = b"") -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
            idat = zlib.compress(b"\x00\xff\xff\xff")
            return (
                b"\x89PNG\r\n\x1a\n"
                + _png_chunk(b"IHDR", ihdr)
                + extra_chunks
                + _png_chunk(b"IDAT", idat)
                + _png_chunk(b"IEND", b"")
            )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_word = "SYNTHETIC_PNG_ZTXT_SECRET_881"
            rules = _write_private_rules(base, forbidden_word=secret_word)
            repo = _init_clean_repo(base)

            # 1. Valid PNG containing a compressed zTXt chunk hiding a private rule hit -> caught & redacted.
            ztxt_body = b"Comment\x00\x00" + zlib.compress(f"hidden {secret_word}".encode("utf-8"))
            png_bytes = _make_png(_png_chunk(b"zTXt", ztxt_body))
            shot = repo / "docs" / "assets" / "demo.png"
            shot.parent.mkdir(parents=True)
            shot.write_bytes(png_bytes)

            # 2. Non-image text masquerading as asset_class="screenshot" -> caught.
            fake_shot = repo / "docs" / "assets" / "fake.png"
            fake_bytes = b"<html><body>Not an image</body></html>\n"
            fake_shot.write_bytes(fake_bytes)

            manifest = {
                "schema_version": "teachinghub-asset-provenance-1",
                "assets": [
                    {
                        "path": "docs/assets/demo.png",
                        "asset_class": "screenshot",
                        "origin_type": "original_synthetic",
                        "license": "MIT",
                        "generation_or_source": "unit test fixture",
                        "bytes": len(png_bytes),
                        "sha256": hashlib.sha256(png_bytes).hexdigest(),
                    },
                    {
                        "path": "docs/assets/fake.png",
                        "asset_class": "screenshot",
                        "origin_type": "original_synthetic",
                        "license": "MIT",
                        "generation_or_source": "unit test fixture",
                        "bytes": len(fake_bytes),
                        "sha256": hashlib.sha256(fake_bytes).hexdigest(),
                    },
                ],
            }
            (repo / "assets" / "ASSET_PROVENANCE_MANIFEST.json").write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )

            # 3. OS junk file `.DS_Store` rejected.
            (repo / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")

            rc, payload, stdout, stderr = _run_audit(repo, "--private-rules-file", str(rules))
            self.assertEqual(rc, 1)
            rule_ids = {f["rule_id"] for f in payload["findings"]}
            self.assertIn("PRIV-TEST-001", rule_ids)
            self.assertIn("PUB-ASSET-INVALID-SCREENSHOT", rule_ids)
            self.assertIn("PUB-RUNTIME-PATH", rule_ids)
            self.assertNotIn(secret_word, stdout)
            self.assertNotIn(secret_word, stderr)

    def test_repo_docs_links_registered_screenshots_and_ci_invariants(self) -> None:
        required_docs = [
            "README.md",
            "README.zh-CN.md",
            "LICENSE",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "docs/CONFIGURATION.md",
            "docs/PROJECTION.md",
            "docs/SECURITY.md",
            ".github/workflows/ci.yml",
        ]
        for rel in required_docs:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing required file: {rel}")

        manifest = json.loads(
            (REPO_ROOT / "assets" / "ASSET_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8")
        )
        manifest_by_path = {a["path"]: a for a in manifest["assets"]}

        link_re = re.compile(r"(!?)\[[^\]]+\]\(([^)#]+)\)")
        referenced_images: set[str] = set()
        for rel in [
            "README.md",
            "README.zh-CN.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "docs/CONFIGURATION.md",
            "docs/PROJECTION.md",
            "docs/SECURITY.md",
        ]:
            doc_path = REPO_ROOT / rel
            text = doc_path.read_text(encoding="utf-8")
            for is_img, target in link_re.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc_path.parent / target).resolve()
                self.assertTrue(
                    resolved.exists() and (resolved == REPO_ROOT or REPO_ROOT in resolved.parents),
                    f"broken relative link {target!r} in {rel}",
                )
                if is_img == "!":
                    img_rel = resolved.relative_to(REPO_ROOT).as_posix()
                    referenced_images.add(img_rel)
                    self.assertIn(img_rel, manifest_by_path, f"unregistered doc image: {img_rel}")
                    self.assertEqual(manifest_by_path[img_rel]["asset_class"], "screenshot")

        self.assertGreaterEqual(len(referenced_images), 3)

        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("fetch-depth: 0", ci_text)
        self.assertIn("oss_leak_audit.py", ci_text)
        for runner in ("ubuntu-latest", "macos-latest", "windows-latest"):
            self.assertIn(runner, ci_text)

        forbidden_chrome_flags = (
            "--no-" + "sandbox",
            "--disable-setuid-" + "sandbox",
            "--disable-web-" + "security",
        )
        e2e_text = (REPO_ROOT / "tests" / "e2e_chrome_isolation.js").read_text(encoding="utf-8")
        for flag in forbidden_chrome_flags:
            self.assertNotIn(flag, e2e_text, f"Chrome native sandbox/security must stay enabled: {flag}")
            self.assertNotIn(flag, ci_text, f"CI must not weaken Chrome sandbox/security: {flag}")
        self.assertIn("tests/test_chrome_launch.js", ci_text)

        gitattributes_path = REPO_ROOT / ".gitattributes"
        self.assertTrue(gitattributes_path.is_file(), "missing required file: .gitattributes")
        gitattributes_text = gitattributes_path.read_text(encoding="utf-8")
        self.assertIn("*.pdf binary", gitattributes_text)
        self.assertIn("eol=lf", gitattributes_text)
        self.assertIn("timeout-minutes", ci_text)
        self.assertIn("cancel-in-progress: true", ci_text)
        notices_path = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
        ofl_path = REPO_ROOT / "LICENSES" / "OFL-1.1.txt"
        self.assertTrue(notices_path.is_file())
        self.assertTrue(ofl_path.is_file())
        notices_text = notices_path.read_text(encoding="utf-8")
        ofl_text = ofl_path.read_text(encoding="utf-8")
        for token in (
            "Copyright (c) 2009-2010, Design Science, Inc.",
            "Copyright (c) 2014-2018 Khan Academy",
            "KaTeX_AMS",
            "KaTeX_Main",
            "KaTeX_Math",
            "KaTeX_Size1",
            "KaTeX_Size2",
            "KaTeX_Size3",
            "KaTeX_Size4",
            "SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007",
            "TERMINATION",
            "DISCLAIMER",
            "Permission is hereby granted, free of charge",
        ):
            self.assertIn(token, notices_text, f"THIRD_PARTY_NOTICES.md missing required notice text: {token}")
        self.assertIn("SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007", ofl_text)
        self.assertIn("Design Science, Inc.", ofl_text)
        self.assertIn("KaTeX_AMS", ofl_text)
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("THIRD_PARTY_NOTICES.md", pyproject_text)
        self.assertIn("LICENSES/OFL-1.1.txt", pyproject_text)

        # Version consistency across pyproject.toml, teachinghub.__version__, CLI, and READMEs.
        import teachinghub

        ver_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', pyproject_text)
        self.assertIsNotNone(ver_match, "pyproject.toml missing project version")
        self.assertEqual(ver_match.group(1), teachinghub.__version__)
        ver_proc = subprocess.run(
            [sys.executable, "-B", "-m", "teachinghub", "--version"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(ver_proc.returncode, 0, ver_proc.stderr)
        self.assertEqual(ver_proc.stdout.strip(), f"teachinghub {teachinghub.__version__}")
        for doc_rel in ("README.md", "README.zh-CN.md"):
            doc_body = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
            self.assertIn(f"v{teachinghub.__version__}", doc_body, f"{doc_rel} missing v{teachinghub.__version__}")

    def test_author_original_sample_origin_type_accepted_and_unknown_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_clean_repo(base)
            rules = _write_private_rules(base)
            sample = repo / "examples" / "demo-workspace" / "sample.pdf"
            sample.parent.mkdir(parents=True)
            data = b"%PDF-1.4\n%author original sample\n%%EOF\n"
            sample.write_bytes(data)
            manifest_path = repo / "assets" / "ASSET_PROVENANCE_MANIFEST.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": "teachinghub-asset-provenance-1",
                        "assets": [
                            {
                                "path": "examples/demo-workspace/sample.pdf",
                                "asset_class": "example_document",
                                "origin_type": "author_original_sample",
                                "license": "MIT",
                                "generation_or_source": "Author-authorized original sample",
                                "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                            }
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (repo / "THIRD_PARTY_NOTICES.md").write_text("# Third-Party Notices\n", encoding="utf-8")
            (repo / "LICENSES").mkdir(exist_ok=True)
            (repo / "LICENSES" / "OFL-1.1.txt").write_text("SIL OPEN FONT LICENSE Version 1.1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "Add author original sample and third-party notices")
            rc_ok, res_ok, _, _ = _run_audit(repo, "--require-commits", "--private-rules-file", str(rules))
            self.assertEqual(rc_ok, 0, res_ok)
            self.assertTrue(res_ok["passed"])

            # Unknown origin_type must still fail closed.
            bad_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            bad_manifest["assets"][0]["origin_type"] = "unverified_external"
            manifest_path.write_text(json.dumps(bad_manifest, indent=2) + "\n", encoding="utf-8")
            rc_bad, res_bad, _, _ = _run_audit(repo, "--require-commits", "--private-rules-file", str(rules))
            self.assertNotEqual(rc_bad, 0)
            self.assertFalse(res_bad["passed"])


if __name__ == "__main__":
    unittest.main()
