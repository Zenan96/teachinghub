#!/usr/bin/env python3
"""Fail-closed privacy, provenance, and full Git history audit gate for TeachingHub.

Designed to run before Commit 0/1, before every push, and in CI with full Git history
(`fetch-depth: 0`). Contains ZERO private/personal literals; private rules are loaded
only from an out-of-repo file passed via `--private-rules-file`, and private hits emit
strictly redacted summaries (`rule_id`, `object_type`, `short_hash`) without patterns,
matched snippets, or local paths.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import struct
import subprocess
import sys
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANIFEST_REL_PATH = "assets/ASSET_PROVENANCE_MANIFEST.json"
MANIFEST_SCHEMA_VERSION = "teachinghub-asset-provenance-1"
PRIVATE_RULES_SCHEMA_VERSION = "oss-private-rules-1"

ALLOWED_ORIGIN_TYPES = frozenset({"original_synthetic", "author_original_sample", "oss_third_party"})
ALLOWED_ASSET_CLASSES = frozenset(
    {
        "example_html_deck",
        "example_document",
        "example_schedule",
        "example_seed",
        "example_config",
        "screenshot",
        "font",
        "icon",
        "media",
        "other_asset",
    }
)
REQUIRED_ASSET_FIELDS = frozenset(
    {
        "path",
        "asset_class",
        "origin_type",
        "license",
        "generation_or_source",
        "bytes",
        "sha256",
    }
)

# Core source allowlist: files outside this allowlist MUST be registered in
# assets/ASSET_PROVENANCE_MANIFEST.json with exact byte size and SHA-256.
CORE_ROOT_FILES = frozenset(
    {
        ".gitignore",
        ".gitattributes",
        "pyproject.toml",
        "README.md",
        "README.zh-CN.md",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        MANIFEST_REL_PATH,
    }
)
CORE_WEB_HTML = frozenset(
    {
        "teachinghub/web/index.html",
        "teachinghub/web/projection_shell.html",
    }
)

# Forbidden runtime/generated paths anywhere in worktree or historical trees.
FORBIDDEN_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)\.teachinghub(?:/|$)")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)index\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)search_index\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)SNAPSHOT_HEAD\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)print_state\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)student_projection_grants\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)transactions(?:/|$)")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)feedback(?:/|$)")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)\.teachinghub-native-rollback-")),
    ("PUB-RUNTIME-PATH", re.compile(r"\.log$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)[^/]+\.app(?:/|$)")),
    ("PUB-RUNTIME-PATH", re.compile(r"\.py[cod]$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)__pycache__(?:/|$)")),
    ("PUB-RUNTIME-PATH", re.compile(r"\.local\.json$")),
    ("PUB-RUNTIME-PATH", re.compile(r"(?:^|/)(?:\.DS_Store|Thumbs\.db|Desktop\.ini)$", re.IGNORECASE)),
)

# Public content rules (generic patterns only; crafted not to match this file itself).
PUBLIC_CONTENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PUB-PATH-UNIX",
        re.compile(r"(?:^|[^A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+/"),
    ),
    (
        "PUB-PATH-WIN",
        re.compile(r"[A-Za-z]:\\(?:Users|Documents and Settings)\\[A-Za-z0-9._-]+\\"),
    ),
    (
        "PUB-SECRET-PRIVATE-KEY",
        re.compile("-----BEGIN [A-Z0-9 ]*PRIVATE " + "KEY-----"),
    ),
    (
        "PUB-SECRET-GH-TOKEN",
        re.compile(r"\b(?:gh" + r"p|gh" + r"o|gh" + r"u|gh" + r"s|gh" + r"r)_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "PUB-SECRET-GH-PAT",
        re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "PUB-SECRET-AWS-KEY",
        re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    ),
    (
        "PUB-SECRET-API-KEY",
        re.compile(r"\bAI" + r"za[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "PUB-SECRET-SLACK-TOKEN",
        re.compile(r"\bxox" + r"[baprs]-[0-9A-Za-z-]{16,}\b"),
    ),
)

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
GIF_MAGICS = (b"GIF87a", b"GIF89a")

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
IDENTITY_LINE_RE = re.compile(r"^(author|committer|tagger) (.*) <([^<>]+)> (\d+) ([+-]\d{4})$")


@dataclass(frozen=True)
class PrivateRule:
    rule_id: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class GitIdentity:
    name: str
    email: str


@dataclass
class AuditFinding:
    rule_id: str
    object_type: str
    short_hash: str
    redacted: bool = False
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "object_type": self.object_type,
            "short_hash": self.short_hash,
            "redacted": self.redacted,
        }
        if not self.redacted and self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass
class AuditContext:
    repo: Path
    private_rules: list[PrivateRule] = field(default_factory=list)
    allowed_identities: list[GitIdentity] = field(default_factory=list)
    findings: list[AuditFinding] = field(default_factory=list)
    stats: dict[str, int] = field(
        default_factory=lambda: {
            "worktree_files_scanned": 0,
            "commits_scanned": 0,
            "trees_scanned": 0,
            "blobs_scanned": 0,
            "tags_scanned": 0,
            "assets_verified_worktree": 0,
            "assets_verified_history": 0,
        }
    )

    def add_public(self, rule_id: str, object_type: str, full_hash: str, detail: str = "") -> None:
        redacted = False
        safe_detail = detail
        if detail and any(rule.pattern.search(detail) for rule in self.private_rules):
            redacted = True
            safe_detail = ""
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                object_type=object_type,
                short_hash=short_hash(full_hash),
                redacted=redacted,
                detail=safe_detail,
            )
        )

    def add_redacted(self, rule_id: str, object_type: str, full_hash: str) -> None:
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                object_type=object_type,
                short_hash=short_hash(full_hash),
                redacted=True,
                detail="",
            )
        )


def short_hash(value: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", value or "").lower()
    return clean[:12] if clean else "000000000000"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_core_source_path(rel_path: str) -> bool:
    """Return True iff rel_path is an explicitly allowlisted core code/config file."""
    norm = posixpath.normpath(rel_path)
    if norm != rel_path or norm.startswith("/") or norm.startswith("../") or norm == "..":
        return False
    if norm in CORE_ROOT_FILES or norm in CORE_WEB_HTML:
        return True
    if re.fullmatch(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml", norm):
        return True
    if re.fullmatch(r"teachinghub/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.py", norm):
        return True
    if re.fullmatch(r"teachinghub/web/[A-Za-z0-9._-]+\.(?:js|css)", norm):
        return True
    if re.fullmatch(r"teachinghub/web/i18n/[A-Za-z0-9._-]+\.json", norm):
        return True
    if re.fullmatch(r"scripts/[A-Za-z0-9._-]+\.py", norm):
        return True
    if re.fullmatch(r"tests/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(?:py|m?js|cjs)", norm):
        return True
    if re.fullmatch(r"docs/[A-Za-z0-9._-]+\.md", norm):
        return True
    if re.fullmatch(r"LICENSES/[A-Za-z0-9._-]+\.txt", norm):
        return True
    return False


def check_forbidden_path(rel_path: str) -> str | None:
    for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
        if pattern.search(rel_path):
            return rule_id
    return None


def parse_identity_spec(spec: str) -> GitIdentity:
    match = re.fullmatch(r"\s*(.+?)\s*<([^<>\s]+)>\s*", spec or "")
    if not match:
        raise ValueError(f"invalid --allowed-identity format (expected 'Name <email>'): {spec!r}")
    return GitIdentity(name=match.group(1), email=match.group(2))


def load_private_rules(path: Path) -> tuple[list[PrivateRule], list[GitIdentity]]:
    if not path.is_file():
        raise RuntimeError("private rules file missing or unreadable")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError("private rules file is not valid JSON") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != PRIVATE_RULES_SCHEMA_VERSION:
        raise RuntimeError("private rules schema_version invalid or unsupported")
    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list):
        raise RuntimeError("private rules 'rules' must be a list")
    rules: list[PrivateRule] = []
    seen_ids: set[str] = set()
    for entry in rules_raw:
        if not isinstance(entry, dict):
            raise RuntimeError("private rule entry must be an object")
        rule_id = entry.get("id")
        rule_type = entry.get("type", "regex")
        pattern_str = entry.get("pattern")
        if not isinstance(rule_id, str) or not rule_id.strip() or rule_id in seen_ids:
            raise RuntimeError("private rule id missing or duplicated")
        if not isinstance(pattern_str, str) or not pattern_str:
            raise RuntimeError(f"private rule {rule_id} missing pattern")
        if rule_type == "literal":
            compiled = re.compile(re.escape(pattern_str))
        elif rule_type == "literal_ci":
            compiled = re.compile(re.escape(pattern_str), re.IGNORECASE)
        elif rule_type == "regex":
            try:
                compiled = re.compile(pattern_str)
            except re.error as exc:
                raise RuntimeError(f"private rule {rule_id} invalid regex") from exc
        else:
            raise RuntimeError(f"private rule {rule_id} unsupported type")
        seen_ids.add(rule_id)
        rules.append(PrivateRule(rule_id=rule_id, pattern=compiled))

    identities: list[GitIdentity] = []
    ids_raw = raw.get("allowed_git_identities", [])
    if not isinstance(ids_raw, list):
        raise RuntimeError("private rules 'allowed_git_identities' must be a list")
    for entry in ids_raw:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("name"), str)
            or not entry["name"].strip()
            or not isinstance(entry.get("email"), str)
            or not entry["email"].strip()
        ):
            raise RuntimeError("private rules allowed_git_identities entry invalid")
        identities.append(GitIdentity(name=entry["name"].strip(), email=entry["email"].strip()))
    return rules, identities


def parse_manifest_bytes(raw_bytes: bytes) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("manifest JSON invalid") from exc
    if not isinstance(data, dict) or data.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise ValueError("manifest schema_version invalid")
    assets = data.get("assets")
    if not isinstance(assets, list):
        raise ValueError("manifest 'assets' must be a list")
    by_path: dict[str, dict[str, Any]] = {}
    for entry in assets:
        if not isinstance(entry, dict):
            raise ValueError("manifest entry must be an object")
        missing = REQUIRED_ASSET_FIELDS - set(entry.keys())
        if missing:
            raise ValueError(f"manifest entry missing fields: {sorted(missing)}")
        rel_path = entry["path"]
        if (
            not isinstance(rel_path, str)
            or not rel_path
            or rel_path.startswith("/")
            or rel_path.startswith("../")
            or "/../" in rel_path
            or posixpath.normpath(rel_path) != rel_path
        ):
            raise ValueError(f"invalid manifest asset path: {rel_path!r}")
        if rel_path in by_path:
            raise ValueError(f"duplicate manifest asset path: {rel_path}")
        if entry["asset_class"] not in ALLOWED_ASSET_CLASSES:
            raise ValueError(f"invalid asset_class for {rel_path}")
        if entry["origin_type"] not in ALLOWED_ORIGIN_TYPES:
            raise ValueError(f"invalid origin_type for {rel_path}")
        if not isinstance(entry["license"], str) or not entry["license"].strip():
            raise ValueError(f"invalid license for {rel_path}")
        if (
            not isinstance(entry["generation_or_source"], str)
            or not entry["generation_or_source"].strip()
        ):
            raise ValueError(f"invalid generation_or_source for {rel_path}")
        size = entry["bytes"]
        if type(size) is not int or size < 0:
            raise ValueError(f"invalid bytes for {rel_path}")
        digest = entry["sha256"]
        if not isinstance(digest, str) or not SHA256_HEX_RE.fullmatch(digest):
            raise ValueError(f"invalid sha256 for {rel_path}")
        by_path[rel_path] = entry
    return by_path


def run_git(repo: Path, args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed (rc={proc.returncode}): {err}")
    return proc.stdout


def scan_text(
    ctx: AuditContext,
    text: str,
    *,
    object_type: str,
    full_hash: str,
    public_detail: str = "",
) -> None:
    for rule_id, pattern in PUBLIC_CONTENT_RULES:
        if pattern.search(text):
            ctx.add_public(rule_id, object_type, full_hash, detail=public_detail)
    for rule in ctx.private_rules:
        if rule.pattern.search(text):
            ctx.add_redacted(rule.rule_id, object_type, full_hash)


def _is_valid_screenshot_magic(header: bytes) -> bool:
    if header.startswith(PNG_MAGIC):
        return True
    if header.startswith(GIF_MAGICS):
        return True
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return True
    return False


def _extract_png_text_chunks(data: bytes) -> list[str]:
    """Decode PNG tEXt / zTXt / iTXt metadata chunks so hidden compressed metadata is scanned."""
    chunks: list[str] = []
    pos = len(PNG_MAGIC)
    total = len(data)
    while pos + 12 <= total:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        body_start = pos + 8
        body_end = body_start + length
        if body_end + 4 > total:
            raise ValueError("truncated PNG chunk")
        body = data[body_start:body_end]
        if ctype == b"tEXt":
            chunks.append(body.decode("latin-1", errors="replace"))
        elif ctype == b"zTXt":
            nul = body.find(b"\x00")
            if nul == -1 or nul + 2 > len(body):
                raise ValueError("malformed PNG zTXt chunk")
            keyword = body[:nul].decode("latin-1", errors="replace")
            try:
                decompressed = zlib.decompress(body[nul + 2 :])
            except zlib.error as exc:
                raise ValueError("corrupt PNG zTXt stream") from exc
            chunks.append(f"{keyword}\x00{decompressed.decode('latin-1', errors='replace')}")
        elif ctype == b"iTXt":
            nul = body.find(b"\x00")
            if nul == -1 or nul + 3 > len(body):
                raise ValueError("malformed PNG iTXt chunk")
            keyword = body[:nul].decode("utf-8", errors="replace")
            comp_flag = body[nul + 1]
            rest = body[nul + 3 :]
            nul2 = rest.find(b"\x00")
            if nul2 == -1:
                raise ValueError("malformed PNG iTXt language tag")
            rest = rest[nul2 + 1 :]
            nul3 = rest.find(b"\x00")
            if nul3 == -1:
                raise ValueError("malformed PNG iTXt translated keyword")
            text_bytes = rest[nul3 + 1 :]
            if comp_flag == 1:
                try:
                    text_bytes = zlib.decompress(text_bytes)
                except zlib.error as exc:
                    raise ValueError("corrupt PNG iTXt stream") from exc
            chunks.append(f"{keyword}\x00{text_bytes.decode('utf-8', errors='replace')}")
        pos = body_end + 4
        if ctype == b"IEND":
            break
    return chunks


def scan_bytes(
    ctx: AuditContext,
    data: bytes,
    *,
    object_type: str,
    full_hash: str,
    public_detail: str = "",
) -> None:
    text = data.decode("utf-8", errors="replace")
    scan_text(ctx, text, object_type=object_type, full_hash=full_hash, public_detail=public_detail)
    if data.startswith(PNG_MAGIC):
        try:
            for meta_text in _extract_png_text_chunks(data):
                scan_text(
                    ctx,
                    meta_text,
                    object_type=object_type,
                    full_hash=full_hash,
                    public_detail=f"{public_detail} (png metadata)" if public_detail else "png metadata",
                )
        except ValueError as exc:
            ctx.add_public("PUB-PNG-METADATA-CORRUPT", object_type, full_hash, detail=f"{public_detail}: {exc}")


def check_identity(
    ctx: AuditContext,
    name: str,
    email: str,
    *,
    object_type: str,
    full_hash: str,
    field_name: str,
) -> None:
    combined = f"{name} <{email}>"
    if ctx.allowed_identities:
        ok = any(ident.name == name and ident.email == email for ident in ctx.allowed_identities)
        if not ok:
            ctx.add_redacted("PUB-IDENTITY-UNAUTHORIZED", object_type, full_hash)
    scan_text(
        ctx,
        combined,
        object_type=object_type,
        full_hash=full_hash,
        public_detail=f"{field_name} identity policy violation",
    )


def verify_asset_table(
    ctx: AuditContext,
    manifest: dict[str, dict[str, Any]],
    files: dict[str, tuple[int, str, str, bytes]],
    *,
    scope_type: str,
    scope_hash: str,
    stat_key: str,
) -> None:
    """Verify every file in `files` (rel -> (size, sha256, object_hash, header_bytes)) against manifest."""
    for rel_path, (size, digest, obj_hash, header) in sorted(files.items()):
        forbidden = check_forbidden_path(rel_path)
        if forbidden:
            ctx.add_public(forbidden, scope_type, obj_hash, detail=rel_path)
        if is_core_source_path(rel_path):
            continue
        entry = manifest.get(rel_path)
        if entry is None:
            ctx.add_public("PUB-ASSET-UNREGISTERED", scope_type, obj_hash, detail=rel_path)
            continue
        if entry["bytes"] != size:
            ctx.add_public("PUB-ASSET-SIZE-MISMATCH", scope_type, obj_hash, detail=rel_path)
        if entry["sha256"] != digest:
            ctx.add_public("PUB-ASSET-HASH-MISMATCH", scope_type, obj_hash, detail=rel_path)
        if entry["asset_class"] == "screenshot" and not _is_valid_screenshot_magic(header):
            ctx.add_public("PUB-ASSET-INVALID-SCREENSHOT", scope_type, obj_hash, detail=rel_path)
        ctx.stats[stat_key] += 1

    for registered_path in sorted(manifest.keys()):
        if registered_path not in files:
            ctx.add_public(
                "PUB-ASSET-MISSING-FROM-TREE",
                scope_type,
                scope_hash,
                detail=registered_path,
            )


def audit_worktree(ctx: AuditContext) -> None:
    # Enumerate tracked + untracked non-ignored files from git so .gitignore is respected,
    # while explicitly scanning tracked files even if later added to .gitignore.
    out = run_git(ctx.repo, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    raw_paths = [p.decode("utf-8", errors="surrogateescape") for p in out.split(b"\x00") if p]
    rel_paths = sorted(set(raw_paths))

    manifest_path = ctx.repo / MANIFEST_REL_PATH
    if not manifest_path.is_file() or manifest_path.is_symlink():
        ctx.add_public(
            "PUB-MANIFEST-MISSING",
            "worktree",
            sha256_bytes(MANIFEST_REL_PATH.encode()),
            detail=MANIFEST_REL_PATH,
        )
        manifest: dict[str, dict[str, Any]] = {}
    else:
        try:
            manifest = parse_manifest_bytes(manifest_path.read_bytes())
        except ValueError as exc:
            ctx.add_public(
                "PUB-MANIFEST-INVALID",
                "worktree",
                sha256_bytes(manifest_path.read_bytes()),
                detail=str(exc),
            )
            manifest = {}

    file_table: dict[str, tuple[int, str, str, bytes]] = {}
    for rel_path in rel_paths:
        full_path = ctx.repo / rel_path
        path_hash = sha256_bytes(rel_path.encode("utf-8", errors="surrogateescape"))
        if full_path.is_symlink():
            ctx.add_public("PUB-SYMLINK-FORBIDDEN", "worktree_file", path_hash, detail=rel_path)
            continue
        if not full_path.exists():
            # Tracked file deleted in worktree but not yet committed.
            continue
        if not full_path.is_file():
            continue
        data = full_path.read_bytes()
        digest = sha256_bytes(data)
        ctx.stats["worktree_files_scanned"] += 1
        file_table[rel_path] = (len(data), digest, digest, data[:16])
        scan_text(ctx, rel_path, object_type="worktree_path", full_hash=path_hash, public_detail=rel_path)
        scan_bytes(ctx, data, object_type="worktree_file", full_hash=digest, public_detail=rel_path)

    worktree_scope_hash = sha256_bytes("\n".join(sorted(file_table.keys())).encode("utf-8"))
    verify_asset_table(
        ctx,
        manifest,
        file_table,
        scope_type="worktree_file",
        scope_hash=worktree_scope_hash,
        stat_key="assets_verified_worktree",
    )


def _read_batch_objects(repo: Path, shas: list[str]) -> dict[str, tuple[str, int, bytes]]:
    if not shas:
        return {}
    stdin_payload = ("\n".join(shas) + "\n").encode("ascii")
    # First run --batch-check to fail-closed on missing/corrupt objects.
    check_out = run_git(repo, ["cat-file", "--batch-check"], input_bytes=stdin_payload)
    for line in check_out.decode("ascii", errors="replace").splitlines():
        if line.endswith(" missing"):
            raise RuntimeError(f"git object missing: {line.split()[0]}")

    raw_stream = run_git(repo, ["cat-file", "--batch"], input_bytes=stdin_payload)
    stream = io.BytesIO(raw_stream)
    objects: dict[str, tuple[str, int, bytes]] = {}
    for expected_sha in shas:
        header = stream.readline()
        if not header:
            raise RuntimeError(f"unexpected EOF reading git object {expected_sha}")
        parts = header.decode("ascii", errors="replace").strip().split()
        if len(parts) != 3:
            raise RuntimeError(f"invalid cat-file header for {expected_sha}: {header!r}")
        obj_sha, obj_type, size_str = parts
        size = int(size_str)
        payload = stream.read(size)
        if len(payload) != size:
            raise RuntimeError(f"truncated payload for git object {obj_sha}")
        newline = stream.read(1)
        if newline != b"\n":
            raise RuntimeError(f"malformed record terminator for git object {obj_sha}")
        objects[obj_sha] = (obj_type, size, payload)
    return objects


def _audit_commit_object(ctx: AuditContext, sha: str, payload: bytes) -> None:
    ctx.stats["commits_scanned"] += 1
    text = payload.decode("utf-8", errors="replace")
    header_part, _, message_part = text.partition("\n\n")
    found_author = False
    found_committer = False
    for line in header_part.splitlines():
        if line.startswith(("author ", "committer ")):
            m = IDENTITY_LINE_RE.match(line)
            if not m:
                ctx.add_redacted("PUB-COMMIT-MALFORMED-IDENTITY", "commit", sha)
                continue
            field_name, name, email = m.group(1), m.group(2), m.group(3)
            if field_name == "author":
                found_author = True
            else:
                found_committer = True
            check_identity(
                ctx,
                name,
                email,
                object_type="commit",
                full_hash=sha,
                field_name=field_name,
            )
    if not found_author or not found_committer:
        ctx.add_public("PUB-COMMIT-MISSING-IDENTITY", "commit", sha)
    scan_text(ctx, message_part, object_type="commit", full_hash=sha, public_detail="commit message")


def _audit_tag_object(ctx: AuditContext, sha: str, payload: bytes) -> None:
    ctx.stats["tags_scanned"] += 1
    text = payload.decode("utf-8", errors="replace")
    header_part, _, message_part = text.partition("\n\n")
    for line in header_part.splitlines():
        if line.startswith("tagger "):
            m = IDENTITY_LINE_RE.match(line)
            if not m:
                ctx.add_redacted("PUB-TAG-MALFORMED-IDENTITY", "tag", sha)
                continue
            check_identity(
                ctx,
                m.group(2),
                m.group(3),
                object_type="tag",
                full_hash=sha,
                field_name="tagger",
            )
    scan_text(ctx, message_part, object_type="tag", full_hash=sha, public_detail="tag message")


def _audit_commit_trees(
    ctx: AuditContext,
    commit_shas: list[str],
    objects: dict[str, tuple[str, int, bytes]],
) -> None:
    blob_sha256_cache: dict[str, str] = {}

    def blob_digest(blob_sha: str) -> tuple[int, str, bytes]:
        if blob_sha not in objects:
            fetched = _read_batch_objects(ctx.repo, [blob_sha])
            objects.update(fetched)
        obj_type, size, payload = objects[blob_sha]
        if obj_type != "blob":
            raise RuntimeError(f"expected blob for {blob_sha}, got {obj_type}")
        digest = blob_sha256_cache.get(blob_sha)
        if digest is None:
            digest = sha256_bytes(payload)
            blob_sha256_cache[blob_sha] = digest
        return size, digest, payload[:16]

    for commit_sha in commit_shas:
        raw_tree = run_git(ctx.repo, ["ls-tree", "-r", "-z", commit_sha])
        entries = [e for e in raw_tree.split(b"\x00") if e]
        tree_files: dict[str, tuple[int, str, str, bytes]] = {}
        manifest_blob_sha: str | None = None

        for entry in entries:
            meta, _, path_bytes = entry.partition(b"\t")
            meta_parts = meta.decode("ascii").split()
            if len(meta_parts) != 3:
                raise RuntimeError(f"unexpected ls-tree metadata in {commit_sha}: {meta!r}")
            mode, obj_type, obj_sha = meta_parts
            rel_path = path_bytes.decode("utf-8", errors="surrogateescape")
            scan_text(
                ctx,
                rel_path,
                object_type="tree",
                full_hash=commit_sha,
                public_detail=f"commit:{short_hash(commit_sha)} path:{rel_path}",
            )
            if mode == "120000":
                ctx.add_public("PUB-SYMLINK-FORBIDDEN", "tree", obj_sha, detail=rel_path)
                continue
            if obj_type != "blob":
                continue
            size, digest, header = blob_digest(obj_sha)
            tree_files[rel_path] = (size, digest, obj_sha, header)
            if rel_path == MANIFEST_REL_PATH:
                manifest_blob_sha = obj_sha

        if manifest_blob_sha is None:
            ctx.add_public("PUB-MANIFEST-MISSING", "commit", commit_sha, detail=MANIFEST_REL_PATH)
            manifest: dict[str, dict[str, Any]] = {}
        else:
            _, _, manifest_payload = objects[manifest_blob_sha]
            try:
                manifest = parse_manifest_bytes(manifest_payload)
            except ValueError as exc:
                ctx.add_public("PUB-MANIFEST-INVALID", "commit", commit_sha, detail=str(exc))
                manifest = {}

        verify_asset_table(
            ctx,
            manifest,
            tree_files,
            scope_type="blob",
            scope_hash=commit_sha,
            stat_key="assets_verified_history",
        )


def audit_git_history(
    ctx: AuditContext,
    *,
    refs: list[str] | None,
    expect_head: str | None,
    require_commits: bool,
) -> dict[str, Any]:
    shallow = run_git(ctx.repo, ["rev-parse", "--is-shallow-repository"]).decode("ascii").strip()
    if shallow != "false":
        ctx.add_public("PUB-SHALLOW-REPO", "repository", "0" * 40, detail="shallow repository rejected")
        return {"head_sha": None, "refs": refs or ["--all"], "shallow": True}

    head_proc = subprocess.run(
        ["git", "-C", str(ctx.repo), "rev-parse", "--verify", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    head_sha = head_proc.stdout.decode("ascii").strip() if head_proc.returncode == 0 else None

    if expect_head is not None and head_sha != expect_head:
        ctx.add_public(
            "PUB-HEAD-MISMATCH",
            "repository",
            head_sha or ("0" * 40),
            detail=f"expected {short_hash(expect_head)}, got {short_hash(head_sha or '')}",
        )

    ref_args = refs if refs else ["--all"]
    ref_list_raw = run_git(ctx.repo, ["for-each-ref", "--format=%(objectname) %(objecttype) %(refname)"])
    ref_lines = [line for line in ref_list_raw.decode("utf-8", errors="replace").splitlines() if line]

    if not ref_lines and head_sha is None:
        if require_commits:
            ctx.add_public("PUB-NO-COMMITS", "repository", "0" * 40, detail="repository has no commits")
        return {"head_sha": None, "refs": ref_args, "shallow": False}

    rev_out = run_git(ctx.repo, ["rev-list", "--objects", *ref_args])
    seen_shas: list[str] = []
    seen_set: set[str] = set()
    object_paths: dict[str, list[str]] = {}

    for raw_line in rev_out.splitlines():
        if not raw_line:
            continue
        sha_bytes, _, path_bytes = raw_line.partition(b" ")
        sha = sha_bytes.decode("ascii")
        if sha not in seen_set:
            seen_set.add(sha)
            seen_shas.append(sha)
        if path_bytes:
            path_str = path_bytes.decode("utf-8", errors="surrogateescape")
            object_paths.setdefault(sha, []).append(path_str)

    # Also include any annotated tag objects referenced directly by refs.
    for line in ref_lines:
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == "tag":
            tag_sha = parts[0]
            if tag_sha not in seen_set:
                seen_set.add(tag_sha)
                seen_shas.append(tag_sha)

    objects = _read_batch_objects(ctx.repo, seen_shas)
    commit_shas: list[str] = []

    for sha in seen_shas:
        obj_type, _, payload = objects[sha]
        if obj_type == "commit":
            commit_shas.append(sha)
            _audit_commit_object(ctx, sha, payload)
        elif obj_type == "tag":
            _audit_tag_object(ctx, sha, payload)
        elif obj_type == "tree":
            ctx.stats["trees_scanned"] += 1
        elif obj_type == "blob":
            ctx.stats["blobs_scanned"] += 1
            paths = object_paths.get(sha, [])
            detail = paths[0] if paths else f"blob:{short_hash(sha)}"
            for p in paths:
                scan_text(ctx, p, object_type="tree", full_hash=sha, public_detail=p)
            scan_bytes(ctx, payload, object_type="blob", full_hash=sha, public_detail=detail)
        else:
            raise RuntimeError(f"unsupported git object type {obj_type} for {sha}")

    _audit_commit_trees(ctx, commit_shas, objects)
    return {"head_sha": head_sha, "refs": ref_args, "shallow": False}


def run_audit(
    *,
    repo: Path,
    private_rules_file: Path | None = None,
    allowed_identities: list[GitIdentity] | None = None,
    refs: list[str] | None = None,
    expect_head: str | None = None,
    require_commits: bool = False,
) -> tuple[bool, dict[str, Any]]:
    repo_real = repo.resolve()
    if not (repo_real / ".git").exists():
        raise RuntimeError("target directory is not a Git repository")

    ctx = AuditContext(repo=repo_real)
    if private_rules_file is not None:
        priv_rules, priv_identities = load_private_rules(private_rules_file.resolve())
        ctx.private_rules.extend(priv_rules)
        ctx.allowed_identities.extend(priv_identities)
    if allowed_identities:
        ctx.allowed_identities.extend(allowed_identities)

    git_meta = audit_git_history(
        ctx,
        refs=refs,
        expect_head=expect_head,
        require_commits=require_commits,
    )
    audit_worktree(ctx)

    # Deduplicate identical findings while keeping deterministic ordering.
    unique_findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, bool, str]] = set()
    for f in ctx.findings:
        key = (f.rule_id, f.object_type, f.short_hash, f.redacted, f.detail if not f.redacted else "")
        if key not in seen_keys:
            seen_keys.add(key)
            unique_findings.append(f.to_dict())

    passed = len(unique_findings) == 0
    receipt = {
        "schema_version": "oss-leak-audit-receipt-1",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "passed": passed,
        "head_sha": git_meta["head_sha"],
        "refs": git_meta["refs"],
        "shallow_repository": git_meta["shallow"],
        "private_rules_loaded": private_rules_file is not None,
        "private_rule_count": len(ctx.private_rules),
        "allowed_identity_count": len(ctx.allowed_identities),
        "stats": ctx.stats,
        "finding_count": len(unique_findings),
        "findings": unique_findings,
    }
    return passed, receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed privacy, provenance, and full Git history audit gate."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the Git repository root to audit.",
    )
    parser.add_argument(
        "--private-rules-file",
        type=Path,
        default=None,
        help="Optional out-of-repo private denylist JSON file (never stored inside the repo).",
    )
    parser.add_argument(
        "--allowed-identity",
        action="append",
        default=[],
        help="Allowed Git commit/tag identity in 'Name <email>' form (repeatable).",
    )
    parser.add_argument(
        "--ref",
        action="append",
        default=None,
        help="Specific Git ref/commit to audit (repeatable; default: --all).",
    )
    parser.add_argument(
        "--expect-head",
        default=None,
        help="Require HEAD to match this exact 40-hex commit SHA.",
    )
    parser.add_argument(
        "--require-commits",
        action="store_true",
        help="Fail if the repository has no commits yet.",
    )
    parser.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Optional path OUTSIDE the repo to write the sanitized JSON audit receipt.",
    )
    args = parser.parse_args(argv)

    repo_real = args.repo.resolve()
    if args.private_rules_file is not None:
        priv_real = args.private_rules_file.resolve()
        if priv_real == repo_real or repo_real in priv_real.parents:
            sys.stderr.write("ERROR: --private-rules-file must live outside the audited repository.\n")
            return 2
    if args.receipt_out is not None:
        rec_real = args.receipt_out.resolve()
        if rec_real == repo_real or repo_real in rec_real.parents:
            sys.stderr.write("ERROR: --receipt-out must live outside the audited repository.\n")
            return 2

    try:
        cli_identities = [parse_identity_spec(spec) for spec in args.allowed_identity]
        passed, receipt = run_audit(
            repo=repo_real,
            private_rules_file=args.private_rules_file,
            allowed_identities=cli_identities,
            refs=args.ref,
            expect_head=args.expect_head,
            require_commits=args.require_commits,
        )
    except Exception as exc:
        # Fail-closed; never echo sensitive external file contents.
        sys.stderr.write(f"AUDIT_ERROR: {exc}\n")
        return 2

    encoded = json.dumps(receipt, ensure_ascii=False, indent=2) + "\n"
    if args.receipt_out is not None:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
