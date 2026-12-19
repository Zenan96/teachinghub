"""Negative-control and positive-control tests for scripts/oss_leak_audit.py.

Uses isolated temporary Git repositories and synthetic test tokens so no sensitive
literals ever exist inside the open-source repository.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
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
                ["git", "clone", "--depth", "1", f"file://{origin.resolve()}", str(shallow_clone)],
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


if __name__ == "__main__":
    unittest.main()
