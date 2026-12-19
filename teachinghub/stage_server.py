"""Dedicated read-only zero-API loopback stage server for isolated Web projection.

Security invariants (OPEN_SOURCE_PLAN.md §3.3):
- Runs on its own loopback port separate from the teacher hub origin.
- Exposes ZERO `/api/*` endpoints, ZERO write methods, ZERO `3xx` redirects, ZERO CORS headers.
- Serves ONLY files inside the explicitly allowlisted single deck directory requested via
  `/decks/<deck_id>/<rel_within_deck>`, blocking traversal, symlinks, hidden files, and BUILD.json.
- Enforces fail-closed `static_only` mode by default (`script-src 'none'` + HTML sanitization);
  active sandboxed script decks are served ONLY when BOTH `static_only=False` AND
  `allow_sandboxed_active_decks=True` are explicitly configured.
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import socket
import stat
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from teachinghub.config import WorkspaceConfig
from teachinghub.paths import PathSecurityError, resolve_workspace_path
from teachinghub.scanner import TEACHER_SIGNAL_RE
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore

DECK_ID_RE = re.compile(r"^[0-9a-f]{16}$")
ALLOWED_STAGE_ASSET_EXTS = frozenset(
    {
        ".html",
        ".htm",
        ".css",
        ".js",
        ".mjs",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".ogg",
        ".json",
    }
)

# Static-mode HTML sanitizer patterns (defense-in-depth alongside CSP `script-src 'none'`
# and parent `<iframe sandbox="">`).
_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL)
_DANGEROUS_TAG_BLOCK_RE = re.compile(
    r"<(iframe|frame|frameset|object|embed|applet)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_DANGEROUS_SINGLE_TAG_RE = re.compile(
    r"<(?:meta\b[^>]*http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*|base\b[^>]*|iframe\b[^>]*|object\b[^>]*|embed\b[^>]*)>",
    re.IGNORECASE,
)
_INLINE_EVENT_ATTR_RE = re.compile(
    r"""\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""",
    re.IGNORECASE,
)
_EXTERNAL_URL_ATTR_RE = re.compile(
    r"""(\s+(?:href|src|srcset|action|formaction|poster|data|xlink:href)\s*=\s*)(["']?)\s*(?:https?:|//|javascript:|vbscript:)[^"'\s>]*\2""",
    re.IGNORECASE,
)
_CSS_EXTERNAL_URL_RE = re.compile(
    r"""url\(\s*['"]?\s*(?:https?:|//)[^)]*\)""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RegisteredDeck:
    deck_id: str
    course_id: str
    build_rel: str
    deck_dir: Path
    entry_rel: str
    title: str
    lesson_id: str | None


def compute_deck_id(build_rel: str) -> str:
    return hashlib.sha256(build_rel.encode("utf-8")).hexdigest()[:16]


def sanitize_static_html(raw_html: str) -> str:
    """Strip scripts, refresh redirects, nested frames, inline handlers, and external URLs."""
    cleaned = _SCRIPT_BLOCK_RE.sub("", raw_html or "")
    cleaned = _DANGEROUS_TAG_BLOCK_RE.sub("", cleaned)
    cleaned = _DANGEROUS_SINGLE_TAG_RE.sub("", cleaned)
    cleaned = _INLINE_EVENT_ATTR_RE.sub("", cleaned)
    cleaned = _EXTERNAL_URL_ATTR_RE.sub(r'\1"#"', cleaned)
    cleaned = _CSS_EXTERNAL_URL_RE.sub("none", cleaned)
    return cleaned


def is_sandboxed_active_mode(config: WorkspaceConfig) -> bool:
    """Active decks require BOTH explicit `static_only=False` AND `allow_sandboxed_active_decks=True`."""
    return (not config.projection.static_only) and config.projection.allow_sandboxed_active_decks


def discover_registered_decks(
    config: WorkspaceConfig,
    index_payload: dict[str, Any],
) -> dict[str, RegisteredDeck]:
    """Build allowlist mapping `deck_id -> RegisteredDeck` verified inside workspace & course roots."""
    decks: dict[str, RegisteredDeck] = {}
    root_real = config.workspace_root.resolve()
    for cand in index_payload.get("projection_candidates", []):
        if not isinstance(cand, dict):
            continue
        course_id = str(cand.get("course_id") or "")
        build_rel = str(cand.get("build_rel") or "")
        entry_html = str(cand.get("entry_html") or "")
        course = config.course_by_id(course_id)
        if course is None or not build_rel or not entry_html:
            continue
        try:
            build_path = resolve_workspace_path(
                root_real, build_rel, allow_missing=False, forbid_symlinks=True
            )
            course_root = resolve_workspace_path(
                root_real, course.root, allow_missing=False, forbid_symlinks=True
            )
            deck_dir = build_path.parent
            # Deck MUST reside in a dedicated subdirectory strictly below course_root.
            if deck_dir == course_root or course_root not in deck_dir.parents:
                continue
            entry_path = resolve_workspace_path(
                deck_dir, entry_html, allow_missing=False, forbid_symlinks=True
            )
            st = os.lstat(entry_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            entry_rel = entry_path.relative_to(deck_dir).as_posix()
            # Read optional lesson_id hint from BUILD.json (purely display hint, never a grant).
            lesson_id = None
            try:
                bmeta = json.loads(build_path.read_text(encoding="utf-8"))
                if isinstance(bmeta, dict) and isinstance(bmeta.get("lesson_id"), str) and bmeta["lesson_id"].strip():
                    lesson_id = bmeta["lesson_id"].strip()
            except Exception:
                pass
        except (PathSecurityError, OSError):
            continue

        deck_id = compute_deck_id(build_rel)
        decks[deck_id] = RegisteredDeck(
            deck_id=deck_id,
            course_id=course_id,
            build_rel=build_rel,
            deck_dir=deck_dir,
            entry_rel=entry_rel,
            title=str(cand.get("title") or deck_dir.name),
            lesson_id=lesson_id,
        )
    return decks


class ProjectionStageServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        config_getter,
        snapshot_store: SnapshotStore,
        hub_port: int,
        bind_ipv6: bool = False,
    ) -> None:
        self.address_family = socket.AF_INET6 if bind_ipv6 else socket.AF_INET
        self._config_getter = config_getter
        self.snapshot_store = snapshot_store
        self.hub_port = int(hub_port)
        self._deck_lock = threading.Lock()
        self._deck_cache: tuple[str | None, dict[str, RegisteredDeck]] = (None, {})
        super().__init__(server_address, ProjectionStageHandler)
        self.bound_port = int(self.server_address[1])

    @property
    def config(self) -> WorkspaceConfig:
        return self._config_getter()

    @property
    def allowed_hosts(self) -> set[str]:
        p = self.bound_port
        return {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}"}

    @property
    def hub_frame_ancestors(self) -> str:
        hp = self.hub_port
        if self.address_family == socket.AF_INET6:
            return f"http://[::1]:{hp} http://localhost:{hp}"
        return f"http://127.0.0.1:{hp} http://localhost:{hp}"

    def get_decks(self) -> dict[str, RegisteredDeck]:
        try:
            pair = self.snapshot_store.read_pair()
        except SnapshotIntegrityError:
            return {}
        gen_id = pair.generation_id
        with self._deck_lock:
            if self._deck_cache[0] == gen_id:
                return self._deck_cache[1]
            decks = discover_registered_decks(self.config, pair.index_payload)
            self._deck_cache = (gen_id, decks)
            return decks


class ProjectionStageHandler(BaseHTTPRequestHandler):
    server: ProjectionStageServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_stage(
        self,
        code: int,
        body: bytes,
        content_type: str,
        *,
        csp: str | None = None,
    ) -> None:
        # Stage NEVER returns 3xx redirects and NEVER emits CORS headers.
        assert not (300 <= code < 400), "stage server must never emit 3xx redirects"
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host", [])
        return len(hosts) == 1 and hosts[0].strip().lower() in self.server.allowed_hosts

    def _stage_csp(self) -> str:
        ancestors = self.server.hub_frame_ancestors
        if is_sandboxed_active_mode(self.server.config):
            script_src = "script-src 'unsafe-inline' 'self'"
        else:
            script_src = "script-src 'none'"
        return (
            f"default-src 'none'; {script_src}; style-src 'unsafe-inline' 'self'; "
            f"img-src 'self' data: blob:; font-src 'self' data:; media-src 'self'; "
            f"connect-src 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; "
            f"form-action 'none'; base-uri 'none'; frame-ancestors {ancestors}"
        )

    def do_GET(self) -> None:
        if not self._host_ok():
            self._send_stage(403, b"forbidden\n", "text/plain; charset=utf-8")
            return
        if not self.server.config.projection.enabled:
            self._send_stage(403, b"projection disabled\n", "text/plain; charset=utf-8")
            return

        parsed = urllib.parse.urlparse(self.path)
        raw_path = parsed.path

        # Only `/decks/<deck_id>/<rel_within_deck>` is served; ZERO `/api/*` endpoints.
        if not raw_path.startswith("/decks/"):
            self._send_stage(404, b"not found\n", "text/plain; charset=utf-8")
            return

        remainder = raw_path[len("/decks/") :]
        deck_id, sep, asset_rel = remainder.partition("/")
        if not sep or not DECK_ID_RE.fullmatch(deck_id) or not asset_rel:
            self._send_stage(404, b"invalid deck resource path\n", "text/plain; charset=utf-8")
            return

        decoded_rel = urllib.parse.unquote(asset_rel)
        parts = [p for p in decoded_rel.split("/") if p]
        if not parts or any(p.startswith(".") for p in parts) or parts[-1] == "BUILD.json":
            self._send_stage(403, b"forbidden deck path\n", "text/plain; charset=utf-8")
            return

        deck = self.server.get_decks().get(deck_id)
        if deck is None:
            self._send_stage(404, b"deck not found\n", "text/plain; charset=utf-8")
            return

        try:
            target = resolve_workspace_path(
                deck.deck_dir,
                decoded_rel,
                allow_missing=False,
                forbid_symlinks=True,
            )
            st = os.lstat(target)
        except (PathSecurityError, OSError):
            self._send_stage(403, b"path containment rejected\n", "text/plain; charset=utf-8")
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            self._send_stage(403, b"non-regular file rejected\n", "text/plain; charset=utf-8")
            return

        ext = target.suffix.lower()
        if ext not in ALLOWED_STAGE_ASSET_EXTS:
            self._send_stage(403, b"disallowed deck asset extension\n", "text/plain; charset=utf-8")
            return
        if TEACHER_SIGNAL_RE.search(f"{decoded_rel} {target.name}"):
            self._send_stage(403, b"teacher-signal asset forbidden on stage\n", "text/plain; charset=utf-8")
            return
        active_mode = is_sandboxed_active_mode(self.server.config)
        if not active_mode and ext in {".js", ".mjs", ".cjs"}:
            self._send_stage(403, b"scripts blocked in static_only mode\n", "text/plain; charset=utf-8")
            return

        raw_bytes = target.read_bytes()
        if ext in {".html", ".htm"}:
            if not active_mode:
                sanitized = sanitize_static_html(raw_bytes.decode("utf-8", errors="replace"))
                raw_bytes = sanitized.encode("utf-8")
            self._send_stage(200, raw_bytes, "text/html; charset=utf-8", csp=self._stage_csp())
            return

        guessed, _ = mimetypes.guess_type(target.name)
        ctype = guessed or "application/octet-stream"
        if ctype.startswith("text/"):
            ctype = f"{ctype}; charset=utf-8"
        self._send_stage(200, raw_bytes, ctype, csp=self._stage_csp())

    def do_POST(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_PUT(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_DELETE(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_OPTIONS(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")
