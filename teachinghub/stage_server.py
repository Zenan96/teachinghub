"""Dedicated read-only zero-API loopback stage server for isolated Web projection.

Security invariants (OPEN_SOURCE_PLAN.md §3.3):
- Runs on its own loopback port separate from the teacher hub origin.
- Exposes ZERO `/api/*` endpoints, ZERO write methods, ZERO `3xx` redirects, ZERO CORS headers.
- Authorizes ONLY the single deck currently selected for each active projection session via
  per-session opaque lease tokens (`/s/<lease_token>/<rel_within_deck>`). Switching A -> B
  immediately revokes A's lease for that session; unselected decks are never served; distinct
  sessions remain isolated and do not interfere with one another.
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
import secrets
import socket
import socketserver
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from teachinghub.config import ConfigError, WorkspaceConfig, load_config
from teachinghub.paths import PathSecurityError, resolve_workspace_path
from teachinghub.scanner import TEACHER_SIGNAL_RE
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore

DECK_ID_RE = re.compile(r"^[0-9a-f]{16}$")
SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
LEASE_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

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
    subtitle: str | None = None
    code: str | None = None
    screens: int | None = None
    core: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    first_pool: str | None = None
    first_seconds: int | None = None


@dataclass(frozen=True)
class ActiveDeckLease:
    session_id: str
    lease_token: str
    deck_id: str
    deck: RegisteredDeck
    updated_at: float
    seq: int = 0


class StageSessionRegistry:
    """Per-session active-deck allowlist binding each projection session to at most one deck."""

    def __init__(self, *, max_sessions: int = 256, ttl_seconds: float = 86400.0) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, ActiveDeckLease] = {}
        self._session_seq: dict[str, int] = {}
        self._tokens: dict[str, str] = {}
        self._deliveries: dict[str, dict[str, Any]] = {}
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_seconds = float(ttl_seconds)

    def _evict_expired_unlocked(self, now: float) -> None:
        expired_sids = [
            sid
            for sid, lease in self._sessions.items()
            if (now - lease.updated_at) > self._ttl_seconds
        ]
        for sid in expired_sids:
            old = self._sessions.pop(sid, None)
            self._session_seq.pop(sid, None)
            if old is not None:
                self._tokens.pop(old.lease_token, None)
                self._deliveries.pop(old.lease_token, None)

    def select_deck(
        self,
        session_id: str | None,
        deck: RegisteredDeck | None,
        *,
        seq: int | None = None,
    ) -> tuple[str, ActiveDeckLease | None, bool]:
        """Bind `session_id` to `deck`, revoking its prior lease. Returns `(sid, lease, stale)`."""
        if seq is not None and (type(seq) is not int or seq < 0):
            raise ValueError("seq must be a non-negative integer")
        now = time.monotonic()
        with self._lock:
            self._evict_expired_unlocked(now)
            if isinstance(session_id, str) and SESSION_ID_RE.fullmatch(session_id):
                sid = session_id
            else:
                sid = secrets.token_hex(16)

            if seq is not None:
                last_seq = self._session_seq.get(sid, -1)
                if seq <= last_seq:
                    return sid, None, True
                self._session_seq[sid] = seq

            # Immediately revoke any prior deck lease belonging to THIS session.
            prev = self._sessions.pop(sid, None)
            if prev is not None:
                self._tokens.pop(prev.lease_token, None)
                self._deliveries.pop(prev.lease_token, None)

            if deck is None:
                return sid, None, False

            # Enforce bounded session table by evicting oldest idle session if full.
            if len(self._sessions) >= self._max_sessions:
                oldest_sid = min(self._sessions, key=lambda k: self._sessions[k].updated_at)
                evicted = self._sessions.pop(oldest_sid, None)
                self._session_seq.pop(oldest_sid, None)
                if evicted is not None:
                    self._tokens.pop(evicted.lease_token, None)
                    self._deliveries.pop(evicted.lease_token, None)

            lease_token = secrets.token_hex(16)
            lease = ActiveDeckLease(
                session_id=sid,
                lease_token=lease_token,
                deck_id=deck.deck_id,
                deck=deck,
                updated_at=now,
                seq=seq if seq is not None else 0,
            )
            self._sessions[sid] = lease
            self._tokens[lease_token] = sid
            return sid, lease, False

    def lookup_lease(
        self,
        lease_token: str,
        *,
        current_decks: dict[str, RegisteredDeck],
    ) -> ActiveDeckLease | None:
        if not isinstance(lease_token, str) or not LEASE_TOKEN_RE.fullmatch(lease_token):
            return None
        now = time.monotonic()
        with self._lock:
            self._evict_expired_unlocked(now)
            sid = self._tokens.get(lease_token)
            if sid is None:
                return None
            lease = self._sessions.get(sid)
            if lease is None or lease.lease_token != lease_token:
                return None
            live_deck = current_decks.get(lease.deck_id)
            if live_deck is None or live_deck.deck_dir != lease.deck.deck_dir:
                return None
            return lease

    def record_entry_delivery(
        self,
        lease_token: str,
        *,
        delivered: bool,
        status: int | None,
        content_bytes: int | None,
    ) -> None:
        """Record actual stage entry document delivery status for an active lease."""
        if not isinstance(lease_token, str) or not LEASE_TOKEN_RE.fullmatch(lease_token):
            return
        with self._lock:
            if lease_token not in self._tokens:
                return
            self._deliveries[lease_token] = {
                "delivered": bool(delivered),
                "status": status,
                "entry_bytes": content_bytes,
            }

    def get_lease_status(
        self,
        session_id: str,
        *,
        lease_token: str,
        deck_id: str,
        seq: int | None,
        current_decks: dict[str, RegisteredDeck],
    ) -> dict[str, Any]:
        """Verify whether an exact `(session_id, lease_token, deck_id, seq)` is active and delivered HTTP 200."""
        if (
            not isinstance(session_id, str)
            or not SESSION_ID_RE.fullmatch(session_id)
            or not isinstance(lease_token, str)
            or not LEASE_TOKEN_RE.fullmatch(lease_token)
            or not isinstance(deck_id, str)
            or not DECK_ID_RE.fullmatch(deck_id)
        ):
            return {
                "active": False,
                "delivered": False,
                "delivery_status": None,
                "entry_bytes": None,
                "reason_code": "LEASE_INACTIVE",
            }
        now = time.monotonic()
        with self._lock:
            self._evict_expired_unlocked(now)
            lease = self._sessions.get(session_id)
            if (
                lease is None
                or lease.lease_token != lease_token
                or lease.deck_id != deck_id
                or (seq is not None and lease.seq != seq)
            ):
                return {
                    "active": False,
                    "delivered": False,
                    "delivery_status": None,
                    "entry_bytes": None,
                    "reason_code": "LEASE_INACTIVE",
                }
            live_deck = current_decks.get(lease.deck_id)
            if live_deck is None or live_deck.deck_dir != lease.deck.deck_dir:
                return {
                    "active": False,
                    "delivered": False,
                    "delivery_status": None,
                    "entry_bytes": None,
                    "reason_code": "LEASE_INACTIVE",
                }
            rec = self._deliveries.get(lease_token)
            if rec is None:
                return {
                    "active": True,
                    "delivered": False,
                    "delivery_status": None,
                    "entry_bytes": None,
                    "reason_code": "ENTRY_NOT_DELIVERED",
                }
            if (
                rec["delivered"]
                and rec["status"] == 200
                and isinstance(rec["entry_bytes"], int)
                and rec["entry_bytes"] > 0
            ):
                return {
                    "active": True,
                    "delivered": True,
                    "delivery_status": 200,
                    "entry_bytes": rec["entry_bytes"],
                    "reason_code": "DELIVERED",
                }
            return {
                "active": True,
                "delivered": False,
                "delivery_status": rec["status"],
                "entry_bytes": None,
                "reason_code": "ENTRY_DELIVERY_FAILED",
            }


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
    """Build catalog mapping `deck_id -> RegisteredDeck` verified inside workspace & course roots."""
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
            lesson_id = None
            subtitle = None
            code = None
            screens = None
            core: tuple[str, ...] = ()
            optional: tuple[str, ...] = ()
            first_pool = None
            first_seconds = None
            try:
                bmeta = json.loads(build_path.read_text(encoding="utf-8"))
                if isinstance(bmeta, dict):
                    if isinstance(bmeta.get("lesson_id"), str) and bmeta["lesson_id"].strip():
                        lesson_id = bmeta["lesson_id"].strip()
                    if isinstance(bmeta.get("subtitle"), str) and bmeta["subtitle"].strip():
                        subtitle = bmeta["subtitle"].strip()
                    if isinstance(bmeta.get("code"), str) and bmeta["code"].strip():
                        code = bmeta["code"].strip()
                    if type(bmeta.get("screens")) is int and bmeta["screens"] > 0:
                        screens = bmeta["screens"]
                    if isinstance(bmeta.get("core"), list):
                        core = tuple(str(x).strip() for x in bmeta["core"] if isinstance(x, str) and x.strip())
                    if isinstance(bmeta.get("optional"), list):
                        optional = tuple(str(x).strip() for x in bmeta["optional"] if isinstance(x, str) and x.strip())
                    if isinstance(bmeta.get("first_pool"), str) and bmeta["first_pool"].strip():
                        first_pool = bmeta["first_pool"].strip()
                    if type(bmeta.get("first_seconds")) is int and bmeta["first_seconds"] >= 0:
                        first_seconds = bmeta["first_seconds"]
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
            subtitle=subtitle,
            code=code,
            screens=screens,
            core=core,
            optional=optional,
            first_pool=first_pool,
            first_seconds=first_seconds,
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
        self._live_cfg_lock = threading.Lock()
        self._live_cfg_cache: tuple[bytes, WorkspaceConfig | None] | None = None
        self.sessions = StageSessionRegistry()
        super().__init__(server_address, ProjectionStageHandler)
        self.bound_port = int(self.server_address[1])

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind()'s socket.getfqdn() reverse-DNS lookup, which can
        # stall for tens of seconds on hosts with slow resolvers (e.g. macOS CI runners).
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    @property
    def config(self) -> WorkspaceConfig:
        return self._config_getter()

    def live_config(self) -> WorkspaceConfig | None:
        """Re-read workspace config bytes from disk (cached by exact bytes); fail closed on error."""
        base_cfg = self.config
        cfg_file = base_cfg.config_path
        try:
            st = os.lstat(cfg_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
            raw_bytes = cfg_file.read_bytes()
        except OSError:
            return None
        with self._live_cfg_lock:
            if self._live_cfg_cache is not None and self._live_cfg_cache[0] == raw_bytes:
                return self._live_cfg_cache[1]
        try:
            fresh: WorkspaceConfig | None = load_config(base_cfg.workspace_root)
        except (ConfigError, PathSecurityError, OSError):
            fresh = None
        with self._live_cfg_lock:
            self._live_cfg_cache = (raw_bytes, fresh)
        return fresh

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

    @property
    def hub_timing_allow_origin(self) -> str:
        hp = self.hub_port
        if self.address_family == socket.AF_INET6:
            return f"http://[::1]:{hp}, http://localhost:{hp}"
        return f"http://127.0.0.1:{hp}, http://localhost:{hp}"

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
        timing_allow_origin: str | None = None,
    ) -> bool:
        # Stage NEVER returns 3xx redirects and NEVER emits CORS headers.
        assert not (300 <= code < 400), "stage server must never emit 3xx redirects"
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if timing_allow_origin:
            self.send_header("Timing-Allow-Origin", timing_allow_origin)
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            self.wfile.write(body)
            return True
        except (BrokenPipeError, ConnectionResetError):
            return False

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host", [])
        return len(hosts) == 1 and hosts[0].strip().lower() in self.server.allowed_hosts

    def _stage_csp(self, cfg: WorkspaceConfig | None = None) -> str:
        ancestors = self.server.hub_frame_ancestors
        effective_cfg = cfg or self.server.config
        if is_sandboxed_active_mode(effective_cfg):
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
        live_cfg = self.server.live_config()
        if live_cfg is None or not live_cfg.projection.enabled:
            self._send_stage(403, b"projection disabled\n", "text/plain; charset=utf-8")
            return

        parsed = urllib.parse.urlparse(self.path)
        raw_path = parsed.path

        # ONLY per-session active-deck leases `/s/<lease_token>/<rel_within_deck>` are served.
        # Blanket `/decks/*` and `/api/*` endpoints do not exist on stage.
        if not raw_path.startswith("/s/"):
            self._send_stage(404, b"not found\n", "text/plain; charset=utf-8")
            return

        remainder = raw_path[len("/s/") :]
        lease_token, sep, asset_rel = remainder.partition("/")
        if not sep or not LEASE_TOKEN_RE.fullmatch(lease_token) or not asset_rel:
            self._send_stage(403, b"invalid stage lease path\n", "text/plain; charset=utf-8")
            return

        lease = self.server.sessions.lookup_lease(
            lease_token, current_decks=self.server.get_decks()
        )
        if lease is None:
            self._send_stage(403, b"deck not authorized for active session\n", "text/plain; charset=utf-8")
            return

        decoded_rel = urllib.parse.unquote(asset_rel)
        is_entry = decoded_rel == lease.deck.entry_rel
        parts = [p for p in decoded_rel.split("/") if p]
        if not parts or any(p.startswith(".") for p in parts) or parts[-1] == "BUILD.json":
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"forbidden deck path\n", "text/plain; charset=utf-8")
            return

        try:
            target = resolve_workspace_path(
                lease.deck.deck_dir,
                decoded_rel,
                allow_missing=False,
                forbid_symlinks=True,
            )
            st = os.lstat(target)
        except (PathSecurityError, OSError):
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"path containment rejected\n", "text/plain; charset=utf-8")
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"non-regular file rejected\n", "text/plain; charset=utf-8")
            return

        ext = target.suffix.lower()
        if ext not in ALLOWED_STAGE_ASSET_EXTS:
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"disallowed deck asset extension\n", "text/plain; charset=utf-8")
            return
        if TEACHER_SIGNAL_RE.search(f"{decoded_rel} {target.name}"):
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"teacher-signal asset forbidden on stage\n", "text/plain; charset=utf-8")
            return
        active_mode = is_sandboxed_active_mode(live_cfg)
        if not active_mode and ext in {".js", ".mjs", ".cjs"}:
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=403, content_bytes=None
                )
            self._send_stage(403, b"scripts blocked in static_only mode\n", "text/plain; charset=utf-8")
            return

        try:
            raw_bytes = target.read_bytes()
        except OSError:
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=503, content_bytes=None
                )
            self._send_stage(503, b"stage deck unreadable\n", "text/plain; charset=utf-8")
            return
        if ext in {".html", ".htm"}:
            if not active_mode:
                sanitized = sanitize_static_html(raw_bytes.decode("utf-8", errors="replace"))
                raw_bytes = sanitized.encode("utf-8")
            if is_entry:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=True, status=200, content_bytes=len(raw_bytes)
                )
            sent = self._send_stage(
                200,
                raw_bytes,
                "text/html; charset=utf-8",
                csp=self._stage_csp(live_cfg),
                timing_allow_origin=self.server.hub_timing_allow_origin if is_entry else None,
            )
            if is_entry and not sent:
                self.server.sessions.record_entry_delivery(
                    lease.lease_token, delivered=False, status=None, content_bytes=None
                )
            return

        guessed, _ = mimetypes.guess_type(target.name)
        ctype = guessed or "application/octet-stream"
        if ctype.startswith("text/"):
            ctype = f"{ctype}; charset=utf-8"
        self._send_stage(200, raw_bytes, ctype, csp=self._stage_csp(live_cfg))

    def do_POST(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_PUT(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_DELETE(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")

    def do_OPTIONS(self) -> None:
        self._send_stage(405, b"method not allowed\n", "text/plain; charset=utf-8")
