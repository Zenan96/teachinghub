"""Strict loopback HTTP server for TeachingHub teacher console & local APIs."""
from __future__ import annotations

import gzip
import json
import mimetypes
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import urllib.parse
from collections.abc import Callable
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from teachinghub import __version__
from teachinghub.adapters import (
    ScheduleAdapterError,
    load_all_schedules,
    natural_period_key,
    parse_hhmm_minutes,
    schedule_slot_sort_key,
)
from teachinghub.config import ConfigError, WorkspaceConfig, load_config, validate_loopback_host
from teachinghub.operations import (
    OperationsConflictError,
    OperationsCorruptError,
    OperationsError,
    OperationsStore,
)
from teachinghub.paths import PathSecurityError, resolve_workspace_path, sha256_bytes
from teachinghub.projection_grants import (
    GrantCorruptError,
    GrantError,
    GrantPolicyError,
    evaluate_student_handout_grant,
    grant_student_handout,
    load_grants_ledger,
    revoke_student_handout,
)
from teachinghub.qa import run_qa
from teachinghub.recent import build_recent_view
from teachinghub.scanner import compute_workspace_fingerprint
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore
from teachinghub.stage_server import ProjectionStageServer, is_sandboxed_active_mode

WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_POST_BYTES = 4 * 1024 * 1024
ACTIVE_CONTENT_EXTS = frozenset({".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".js", ".mjs"})
# Plain-text / Markdown / LaTeX notes must be served as text/plain; charset=utf-8
# so browsers preview them inline instead of triggering downloads under nosniff.
INLINE_PLAIN_TEXT_EXTS = frozenset({".md", ".markdown", ".txt", ".tex", ".csv", ".json"})
SAFE_LOCAL_OPEN_EXTS = frozenset(
    {
        ".pdf",
        ".pptx",
        ".ppt",
        ".key",
        ".docx",
        ".doc",
        ".xlsx",
        ".xls",
        ".csv",
        ".txt",
        ".md",
        ".tex",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".rtf",
        ".odt",
        ".ods",
        ".odp",
        ".mp4",
        ".mov",
        ".mp3",
        ".wav",
    }
)
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


def _launch_local_file_action(action: str, target: Path) -> None:
    """Open or reveal a verified workspace document using non-shell OS primitives."""
    if sys.platform == "darwin":
        argv = ["open", "-R", str(target)] if action == "reveal" else ["open", str(target)]
        subprocess.Popen(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        return
    if os.name == "nt":
        if action == "reveal":
            subprocess.Popen(
                ["explorer", f"/select,{target}"],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            os.startfile(str(target))  # type: ignore[attr-defined]
        return
    argv = ["xdg-open", str(target.parent)] if action == "reveal" else ["xdg-open", str(target)]
    subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )


def _lesson_base_print_key(slot: dict[str, Any]) -> str:
    return f"lesson:{slot.get('course_id') or ''}:{slot.get('lesson_id') or ''}"


def _lesson_expected_print_key(slot: dict[str, Any]) -> str:
    base = _lesson_base_print_key(slot)
    sha = slot.get("lesson_content_sha256")
    if slot.get("lesson_id_source") == "slot_derived" and isinstance(sha, str) and sha:
        return f"{base}#{sha}"
    return base


def _find_indexed_slot(
    pair: Any,
    course_id: str,
    lesson_id: str,
) -> dict[str, Any] | None:
    for slot in pair.index_payload.get("schedules", []):
        if slot.get("course_id") == course_id and slot.get("lesson_id") == lesson_id:
            return slot
    return None


def _load_live_projection_config(
    config: WorkspaceConfig,
) -> tuple[WorkspaceConfig | None, str | None]:
    """Re-read current workspace config on disk; fail closed on any error."""
    try:
        return load_config(config.workspace_root), None
    except (ConfigError, PathSecurityError, OSError) as exc:
        return None, str(exc)


def _load_live_projection_state(
    config: WorkspaceConfig,
) -> tuple[WorkspaceConfig | None, list[dict[str, Any]] | None, str | None]:
    """Re-read current config and schedule files on disk; fail closed on any error."""
    fresh_cfg, cfg_error = _load_live_projection_config(config)
    if cfg_error is not None or fresh_cfg is None:
        return None, None, cfg_error
    try:
        live_schedules = load_all_schedules(fresh_cfg)
        return fresh_cfg, live_schedules, None
    except (ConfigError, ScheduleAdapterError, PathSecurityError, OSError) as exc:
        return fresh_cfg, None, str(exc)


def _slot_pointer_ref(slot: dict[str, Any]) -> dict[str, str]:
    return {"course_id": slot["course_id"], "lesson_id": slot["lesson_id"]}


def _pick_unambiguous_day_first(day_slots: list[dict[str, Any]]) -> dict[str, str] | None:
    """Select the unambiguous earliest slot on a single day (valid time first, else natural period)."""
    if not day_slots:
        return None
    timed: list[tuple[int, int | None, dict[str, Any]]] = []
    untimed: list[dict[str, Any]] = []
    for slot in day_slots:
        start_min = parse_hhmm_minutes(slot.get("start_time"))
        end_min = parse_hhmm_minutes(slot.get("end_time"))
        if start_min is not None:
            if end_min is not None and end_min <= start_min:
                return None
            timed.append((start_min, end_min, slot))
        else:
            untimed.append(slot)

    if timed and untimed:
        return None
    if timed:
        earliest_start = min(item[0] for item in timed)
        earliest = [item[2] for item in timed if item[0] == earliest_start]
        if len(earliest) != 1:
            return None
        return _slot_pointer_ref(earliest[0])

    if len(untimed) == 1:
        return _slot_pointer_ref(untimed[0])
    by_period = sorted(untimed, key=lambda s: natural_period_key(s.get("period")))
    first_key = natural_period_key(by_period[0].get("period"))
    second_key = natural_period_key(by_period[1].get("period"))
    if first_key[0] != 0 or first_key == second_key:
        return None
    return _slot_pointer_ref(by_period[0])


def _select_pointer_lesson(
    schedules: list[dict[str, Any]],
    *,
    today_iso: str | None = None,
    now_time: str | None = None,
) -> dict[str, str] | None:
    """Return the active or next unambiguous lesson from local date/time, or None when historical/ambiguous."""
    if not schedules:
        return None
    now_dt = datetime.now()
    ref_today = today_iso or now_dt.date().isoformat()
    ref_now = parse_hhmm_minutes(now_time) if now_time is not None else (now_dt.hour * 60 + now_dt.minute)
    if ref_now is None:
        ref_now = now_dt.hour * 60 + now_dt.minute

    ordered = sorted(schedules, key=schedule_slot_sort_key)
    today_slots = [s for s in ordered if str(s.get("date") or "") == ref_today]
    future_slots = [s for s in ordered if str(s.get("date") or "") > ref_today]

    if today_slots:
        timed_valid: list[tuple[int, int, dict[str, Any]]] = []
        timed_start_only: list[tuple[int, dict[str, Any]]] = []
        untimed: list[dict[str, Any]] = []
        for slot in today_slots:
            start_min = parse_hhmm_minutes(slot.get("start_time"))
            end_min = parse_hhmm_minutes(slot.get("end_time"))
            if start_min is not None:
                if end_min is not None:
                    if end_min <= start_min:
                        return None
                    timed_valid.append((start_min, end_min, slot))
                else:
                    timed_start_only.append((start_min, slot))
            else:
                untimed.append(slot)

        if not (timed_valid or timed_start_only):
            return _pick_unambiguous_day_first(untimed)

        in_progress = [
            slot for start_min, end_min, slot in timed_valid if start_min <= ref_now < end_min
        ]
        started_unknown_end = [
            slot for start_min, slot in timed_start_only if start_min <= ref_now
        ]
        if len(in_progress) > 1:
            return None
        if len(in_progress) == 1:
            if started_unknown_end or untimed:
                return None
            return _slot_pointer_ref(in_progress[0])

        if started_unknown_end:
            return None

        upcoming: list[tuple[int, dict[str, Any]]] = [
            (start_min, slot) for start_min, _end_min, slot in timed_valid if start_min > ref_now
        ]
        upcoming.extend(
            (start_min, slot) for start_min, slot in timed_start_only if start_min > ref_now
        )
        if upcoming:
            if untimed:
                return None
            earliest_start = min(item[0] for item in upcoming)
            earliest = [item[1] for item in upcoming if item[0] == earliest_start]
            if len(earliest) != 1:
                return None
            return _slot_pointer_ref(earliest[0])

        if untimed:
            return None

    if future_slots:
        next_date = str(future_slots[0].get("date") or "")
        next_day_slots = [s for s in future_slots if str(s.get("date") or "") == next_date]
        return _pick_unambiguous_day_first(next_day_slots)
    return None


class LoopbackBindingError(ConfigError):
    """Raised when server startup attempts to bind a non-loopback address."""


class TeachingHubServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: WorkspaceConfig,
        snapshot_store: SnapshotStore,
        operations: OperationsStore,
        *,
        bind_ipv6: bool = False,
    ) -> None:
        self.address_family = socket.AF_INET6 if bind_ipv6 else socket.AF_INET
        self.config = config
        self.startup_config_server_host = config.server.host
        self.startup_config_server_port = int(config.server.port)
        self.startup_projection_enabled = bool(config.projection.enabled)
        self.snapshot_store = snapshot_store
        self.operations = operations
        self.rebuild_lock = threading.Lock()
        self.local_file_launcher: Callable[[str, Path], None] = _launch_local_file_action
        self.stage_server: ProjectionStageServer | None = None
        self._stage_thread: threading.Thread | None = None
        super().__init__(server_address, TeachingHubHandler)
        self.bound_port = int(self.server_address[1])

    def compute_restart_reasons(self, cfg: WorkspaceConfig | None = None) -> list[str]:
        """Return startup-bound setting differences requiring a TeachingHub process restart."""
        target = cfg or self.config
        reasons: list[str] = []
        if target.projection.enabled and self.stage_server is None:
            reasons.append("projection_stage_not_started")
        elif not target.projection.enabled and self.stage_server is not None:
            reasons.append("projection_stage_stop_requires_restart")
        if target.server.host != self.startup_config_server_host:
            reasons.append("server_host_changed")
        if int(target.server.port) != self.startup_config_server_port:
            reasons.append("server_port_changed")
        return reasons

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind()'s socket.getfqdn() reverse-DNS lookup, which can
        # stall for tens of seconds on hosts with slow resolvers (e.g. macOS CI runners).
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    def attach_stage_server(self, stage_server: ProjectionStageServer) -> None:
        self.stage_server = stage_server
        self._stage_thread = threading.Thread(
            target=stage_server.serve_forever, name="teachinghub-stage", daemon=True
        )
        self._stage_thread.start()

    @property
    def stage_port(self) -> int | None:
        return self.stage_server.bound_port if self.stage_server is not None else None

    def server_close(self) -> None:
        if self.stage_server is not None:
            try:
                self.stage_server.shutdown()
            except Exception:
                pass
            try:
                self.stage_server.server_close()
            except Exception:
                pass
            if self._stage_thread is not None:
                self._stage_thread.join(timeout=2)
            self.stage_server = None
            self._stage_thread = None
        super().server_close()

    @property
    def allowed_hosts(self) -> set[str]:
        p = self.bound_port
        return {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}"}

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts}


class TeachingHubHandler(BaseHTTPRequestHandler):
    server: TeachingHubServer

    def log_message(self, format: str, *args: Any) -> None:
        # Keep local test and console output quiet unless explicitly inspected.
        return

    def _send(
        self,
        code: int,
        body: bytes | str,
        content_type: str = "application/json; charset=utf-8",
        *,
        extra_headers: dict[str, str] | None = None,
        content_encoding: str | None = None,
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_encoding:
            self.send_header("Content-Encoding", content_encoding)
            self.send_header("Vary", "Accept-Encoding")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        try:
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, code: int, payload: Any) -> None:
        self._send(code, json.dumps(payload, ensure_ascii=False))

    def _local_request_ok(self) -> bool:
        """Enforce single-valued loopback Host, valid Origin, and safe Sec-Fetch-Site."""
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        sites = self.headers.get_all("Sec-Fetch-Site", [])
        if len(hosts) != 1 or hosts[0].strip().lower() not in self.server.allowed_hosts:
            return False
        if len(origins) > 1:
            return False
        if origins and origins[0].strip().lower() not in self.server.allowed_origins:
            return False
        if len(sites) > 1:
            return False
        site = sites[0].strip().lower() if sites else ""
        if site and site not in {"same-origin", "same-site", "none"}:
            return False
        return True

    def _csrf_ok(self) -> bool:
        """Strict POST dual same-origin credential (Origin + Sec-Fetch-Site) & JSON guard."""
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        sites = self.headers.get_all("Sec-Fetch-Site", [])
        ctypes = self.headers.get_all("Content-Type", [])
        if len(hosts) != 1 or len(origins) != 1 or len(sites) != 1 or len(ctypes) != 1:
            return False
        host = hosts[0].strip().lower()
        origin = origins[0].strip().lower()
        if host not in self.server.allowed_hosts or origin not in self.server.allowed_origins:
            return False
        if origin != f"http://{host}":
            return False
        if sites[0].strip().lower() != "same-origin":
            return False
        ctype = ctypes[0].split(";")[0].strip().lower()
        return ctype == "application/json"

    def _stage_origin_for_request(self) -> str | None:
        stage_port = self.server.stage_port
        if stage_port is None:
            return None
        hosts = self.headers.get_all("Host", [])
        host_val = hosts[0].strip().lower() if hosts else ""
        if host_val.startswith("[::1]:"):
            host_only = "[::1]"
        elif host_val.startswith("localhost:"):
            host_only = "localhost"
        else:
            host_only = "[::1]" if self.server.address_family == socket.AF_INET6 else "127.0.0.1"
        return f"http://{host_only}:{stage_port}"

    def _serve_web_file(
        self,
        filename: str,
        content_type: str,
        *,
        is_html: bool = False,
        frame_src: str | None = None,
    ) -> None:
        try:
            target = resolve_workspace_path(WEB_DIR, filename, allow_missing=False)
        except PathSecurityError:
            self._send_json(404, {"ok": False, "error": "asset not found"})
            return
        headers: dict[str, str] = {}
        if is_html:
            frame_policy = (
                f"frame-src {frame_src}; child-src {frame_src};"
                if frame_src
                else "frame-src 'none'; child-src 'none';"
            )
            headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                f"connect-src 'self'; {frame_policy} object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            )
        self._send(200, target.read_bytes(), content_type=content_type, extra_headers=headers)

    def _serve_workspace_file(self, rel_path: str) -> None:
        if not rel_path:
            self._send_json(400, {"ok": False, "error": "missing 'rel' query parameter"})
            return
        parts = [p for p in rel_path.split("/") if p]
        if any(p.startswith(".") for p in parts) or rel_path == "teachinghub.json":
            self._send_json(403, {"ok": False, "error": "access to hidden or config file denied"})
            return
        try:
            target = resolve_workspace_path(
                self.server.config.workspace_root,
                rel_path,
                allow_missing=False,
                forbid_symlinks=True,
            )
        except PathSecurityError:
            self._send_json(403, {"ok": False, "error": "path outside workspace or symlink rejected"})
            return
        if not target.is_file():
            self._send_json(404, {"ok": False, "error": "file not found"})
            return

        ext = target.suffix.lower()
        safe_name = SAFE_FILENAME_RE.sub("_", target.name) or "download"
        headers: dict[str, str] = {}
        if ext in ACTIVE_CONTENT_EXTS:
            # Never execute untrusted workspace HTML/SVG/JS on the teacher console origin.
            ctype = "text/plain; charset=utf-8"
            headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
            headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        elif ext in INLINE_PLAIN_TEXT_EXTS:
            ctype = "text/plain; charset=utf-8"
            headers["Content-Disposition"] = f'inline; filename="{safe_name}"'
        else:
            guessed, _ = mimetypes.guess_type(target.name)
            ctype = guessed or "application/octet-stream"
            headers["Content-Disposition"] = f'inline; filename="{safe_name}"'
        self._send(200, target.read_bytes(), content_type=ctype, extra_headers=headers)

    def _compute_live_stale_status(self) -> dict[str, Any]:
        """Compare live on-disk teachinghub.json and workspace files against the indexed snapshot."""
        snapshot_error: str | None = None
        indexed_fp: dict[str, Any] = {}
        try:
            pair = self.server.snapshot_store.read_pair()
            indexed_fp = pair.index_payload.get("fingerprint") or {}
        except SnapshotIntegrityError as exc:
            snapshot_error = str(exc)

        live_cfg, config_error = _load_live_projection_config(self.server.config)
        if config_error is not None or live_cfg is None:
            restart_reasons = self.server.compute_restart_reasons(self.server.config)
            return {
                "stale": True,
                "files_stale": snapshot_error is not None,
                "config_stale": True,
                "authority_stale": True,
                "config_error": config_error or "unable to load live workspace configuration",
                "restart_required": bool(restart_reasons),
                "restart_reasons": restart_reasons,
                "now": None,
                "indexed": indexed_fp,
            }

        restart_reasons = self.server.compute_restart_reasons(live_cfg)
        now_fp = compute_workspace_fingerprint(live_cfg)
        indexed_cfg_sha = indexed_fp.get("config_sha256") or self.server.config.config_sha256
        config_stale = live_cfg.config_sha256 != indexed_cfg_sha
        if indexed_fp.get("files_hash") is not None:
            files_stale = (snapshot_error is not None) or (
                now_fp.get("files_hash") != indexed_fp.get("files_hash")
            )
        else:
            files_stale = (snapshot_error is not None) or (
                now_fp["hash"] != indexed_fp.get("hash") and not config_stale
            )
        stale = (
            (snapshot_error is not None)
            or config_stale
            or files_stale
            or (now_fp["hash"] != indexed_fp.get("hash"))
        )
        return {
            "stale": stale,
            "files_stale": files_stale,
            "config_stale": config_stale,
            "authority_stale": config_stale,
            "config_error": None,
            "restart_required": bool(restart_reasons),
            "restart_reasons": restart_reasons,
            "now": now_fp,
            "indexed": indexed_fp,
        }

    def do_GET(self) -> None:
        if not self._local_request_ok():
            self._send_json(403, {"ok": False, "error": "forbidden: non-loopback or cross-site request"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/favicon.ico":
            self._send(204, b"", content_type="image/x-icon")
            return
        if path in {"/", "/index.html", "/calendar", "/materials", "/recent"}:
            self._serve_web_file("index.html", "text/html; charset=utf-8", is_html=True)
            return
        if path == "/adapter.js":
            self._serve_web_file("adapter.js", "application/javascript; charset=utf-8")
            return
        if path in {"/projection", "/projection_shell.html"}:
            live_cfg, _cfg_err = _load_live_projection_config(self.server.config)
            if live_cfg is not None and not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if live_cfg is None and not self.server.config.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            self._serve_web_file(
                "projection_shell.html",
                "text/html; charset=utf-8",
                is_html=True,
                frame_src=self._stage_origin_for_request(),
            )
            return
        if path == "/search.js":
            self._serve_web_file("search.js", "application/javascript; charset=utf-8")
            return
        if path in {"/i18n/zh-CN.json", "/i18n/en.json"}:
            self._serve_web_file(path.lstrip("/"), "application/json; charset=utf-8")
            return

        if path == "/api/health":
            gen_id = None
            try:
                gen_id = self.server.snapshot_store.read_pair().generation_id
            except SnapshotIntegrityError:
                pass
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "workspace_name": self.server.config.workspace_name,
                    "locale": self.server.config.locale,
                    "generation_id": gen_id,
                },
            )
            return

        if path == "/api/index":
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            payload = dict(pair.index_payload)
            payload["generation_id"] = pair.generation_id
            payload["index_sha256"] = pair.index_sha256
            payload["recent"] = build_recent_view(pair.index_payload, days=30)
            payload["capabilities"] = {
                "allow_local_file_actions": bool(self.server.config.server.allow_local_file_actions)
            }
            self._send_json(200, payload)
            return

        if path == "/api/search-index":
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            requested = (query.get("index_sha256") or [None])[0]
            if requested is not None and requested != pair.index_sha256:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "retryable": True,
                        "error": "index generation changed; reload /api/index first",
                    },
                )
                return
            use_gzip = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
            if use_gzip:
                self._send(200, gzip.compress(pair.search_raw, compresslevel=1), content_encoding="gzip")
            else:
                self._send(200, pair.search_raw)
            return

        if path == "/api/recent":
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            try:
                days = int((query.get("days") or ["30"])[0])
            except ValueError:
                days = 30
            days = max(1, min(days, 3650))
            course = (query.get("course") or [None])[0] or None
            kinds = [k for k in query.get("kind", []) if k]
            q_str = (query.get("q") or [""])[0]
            include_archive = (query.get("include_archive") or ["0"])[0] in {"1", "true", "yes"}
            data = build_recent_view(
                pair.index_payload,
                days=days,
                course=course,
                kinds=kinds or None,
                query=q_str,
                include_archive=include_archive,
            )
            self._send_json(200, {"ok": True, "generation_id": pair.generation_id, **data})
            return

        if path == "/api/operations":
            try:
                ops = self.server.operations.summary()
            except OperationsCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
                return
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
                return
            qa_report = run_qa(self.server.config, snapshot_store=self.server.snapshot_store)
            stale_info = self._compute_live_stale_status()
            self._send_json(
                200,
                {
                    "ok": True,
                    "operations": ops,
                    "qa": qa_report,
                    "stale": stale_info["stale"],
                    "config_stale": stale_info["config_stale"],
                    "config_error": stale_info["config_error"],
                    "restart_required": stale_info["restart_required"],
                    "restart_reasons": stale_info["restart_reasons"],
                },
            )
            return

        if path == "/api/feedback":
            try:
                entries = self.server.operations.list_feedback(
                    course_id=(query.get("course_id") or [None])[0],
                    lesson_id=(query.get("lesson_id") or [None])[0],
                    scope=(query.get("scope") or [None])[0],
                    status=(query.get("status") or [None])[0],
                )
            except OperationsCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
                return
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
                return
            self._send_json(200, {"ok": True, "entries": entries})
            return

        if path in {"/api/qa", "/api/run-quality-gate"}:
            report = run_qa(self.server.config, snapshot_store=self.server.snapshot_store)
            self._send_json(200, {"ok": True, "qa": report})
            return

        if path in {"/api/open", "/api/reveal"}:
            action = "reveal" if path == "/api/reveal" else "open"
            if not self.server.config.server.allow_local_file_actions:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "LOCAL_FILE_ACTIONS_DISABLED",
                        "error": (
                            "Local file actions (/api/open, /api/reveal) are disabled by default; "
                            "set server.allow_local_file_actions=true in teachinghub.json to enable."
                        ),
                    },
                )
                return
            rel = str(body.get("rel") or "").strip()
            parts = [p for p in rel.split("/") if p]
            if not rel or any(p.startswith(".") for p in parts) or rel == "teachinghub.json":
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "INVALID_OR_HIDDEN_PATH",
                        "error": "access to empty, hidden, or config file denied",
                    },
                )
                return
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            indexed_rels = {
                str(m.get("rel"))
                for m in pair.index_payload.get("materials", [])
                if isinstance(m, dict) and m.get("rel")
            }
            if rel not in indexed_rels:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "UNINDEXED_PATH",
                        "error": "only indexed workspace materials may be opened or revealed",
                    },
                )
                return
            try:
                target = resolve_workspace_path(
                    self.server.config.workspace_root,
                    rel,
                    allow_missing=False,
                    forbid_symlinks=True,
                )
            except PathSecurityError:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "PATH_SECURITY_VIOLATION",
                        "error": "path outside workspace or symlink rejected",
                    },
                )
                return
            if not target.is_file():
                self._send_json(404, {"ok": False, "error": "file not found"})
                return
            if action == "open" and target.suffix.lower() not in SAFE_LOCAL_OPEN_EXTS:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "UNSAFE_FILE_TYPE_FOR_LOCAL_OPEN",
                        "error": f"refusing to locally open non-document file type {target.suffix.lower() or '(none)'}",
                    },
                )
                return
            try:
                with self.server.operations.audit_transaction():
                    self.server.local_file_launcher(action, target)
                    self.server.operations.append_audit(f"file.{action}", {"rel": rel})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
                return
            self._send_json(200, {"ok": True, "action": action, "rel": rel})
            return

        if path == "/api/stale":
            stale_info = self._compute_live_stale_status()
            self._send_json(200, {"ok": True, **stale_info})
            return

        if path == "/api/file":
            rel = (query.get("rel") or [""])[0]
            self._serve_workspace_file(rel)
            return

        if path == "/api/projection/catalog":
            live_cfg, live_schedules, schedule_error = _load_live_projection_state(self.server.config)
            active_cfg = live_cfg or self.server.config
            if live_cfg is not None and not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if live_cfg is None and not self.server.config.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            stage_origin = self._stage_origin_for_request()
            decks_map = self.server.stage_server.get_decks() if self.server.stage_server is not None else {}
            grants_load_error: str | None = None
            try:
                grants_ledger: dict[str, Any] | None = load_grants_ledger(active_cfg)
            except (GrantCorruptError, PathSecurityError) as exc:
                grants_ledger = None
                grants_load_error = str(exc)

            course_map = {c.id: c for c in active_cfg.courses}
            materials = pair.index_payload.get("materials", [])
            snapshot_schedules = pair.index_payload.get("schedules", [])
            schedule_stale = (schedule_error is not None) or (live_schedules != snapshot_schedules)
            active_schedules = live_schedules if live_schedules is not None else snapshot_schedules

            pointer_lesson = _select_pointer_lesson(active_schedules) if schedule_error is None else None

            student_candidates_by_course: dict[str, list[dict[str, Any]]] = {c.id: [] for c in active_cfg.courses}
            for m in materials:
                if m.get("audience") == "student":
                    mc = str(m.get("course") or "")
                    student_candidates_by_course.setdefault(mc, []).append(
                        {
                            "rel": m["rel"],
                            "name": m["name"],
                            "audience": m["audience"],
                            "unverified_candidate": True,
                        }
                    )

            lessons_out: list[dict[str, Any]] = []
            for slot in active_schedules:
                cid = slot["course_id"]
                lid = slot["lesson_id"]
                c_obj = course_map.get(cid)
                if schedule_error is not None:
                    verdict = {
                        "allowed": False,
                        "reason_code": "SCHEDULE_UNREADABLE_REBUILD_REQUIRED",
                        "reason": (
                            f"Live schedule unreadable ({schedule_error}); "
                            "fix schedule and rebuild index."
                        ),
                        "course_id": cid,
                        "lesson_id": lid,
                        "file_rel": None,
                        "grant": None,
                    }
                elif grants_load_error is not None:
                    verdict = {
                        "allowed": False,
                        "reason_code": "GRANT_LEDGER_INVALID",
                        "reason": f"Student grants ledger unreadable or unsafe: {grants_load_error}",
                        "course_id": cid,
                        "lesson_id": lid,
                        "file_rel": None,
                        "grant": None,
                    }
                else:
                    verdict = evaluate_student_handout_grant(
                        active_cfg,
                        course_id=cid,
                        lesson_id=lid,
                        slot=slot,
                        grants_ledger=grants_ledger,
                    )
                matched_decks = []
                for deck in decks_map.values():
                    if deck.course_id != cid:
                        continue
                    if deck.lesson_id is not None and deck.lesson_id != lid:
                        continue
                    matched_decks.append(
                        {
                            "deck_id": deck.deck_id,
                            "title": deck.title,
                            "subtitle": deck.subtitle,
                            "code": deck.code,
                            "screens": deck.screens,
                            "core": list(deck.core),
                            "optional": list(deck.optional),
                            "first_pool": deck.first_pool,
                            "first_seconds": deck.first_seconds,
                            "entry_rel": deck.entry_rel,
                            "verified": False,
                        }
                    )
                lessons_out.append(
                    {
                        "course_id": cid,
                        "course_name": c_obj.name if c_obj else cid,
                        "course_short": c_obj.short if c_obj else cid,
                        "course_color": c_obj.color if c_obj else "#2C5D82",
                        "lesson_id": lid,
                        "lesson_id_source": slot["lesson_id_source"],
                        "lesson_content_sha256": slot["lesson_content_sha256"],
                        "date": slot["date"],
                        "period": slot.get("period", ""),
                        "start_time": slot.get("start_time", ""),
                        "end_time": slot.get("end_time", ""),
                        "title": slot["title"],
                        "kind": slot["kind"],
                        "topics": list(slot.get("topics") or []),
                        "notes": str(slot.get("notes") or ""),
                        "decks": matched_decks,
                        "handout_grant": verdict,
                    }
                )
            restart_reasons = self.server.compute_restart_reasons(active_cfg)
            stage_available = bool(self.server.stage_server is not None and active_cfg.projection.enabled)
            self._send_json(
                200,
                {
                    "ok": True,
                    "mode": "sandboxed_active" if is_sandboxed_active_mode(active_cfg) else "static_only",
                    "stage_origin": stage_origin,
                    "stage_available": stage_available,
                    "restart_required": bool(restart_reasons),
                    "restart_reasons": restart_reasons,
                    "pointer_lesson": pointer_lesson,
                    "schedule_stale": schedule_stale,
                    "schedule_error": schedule_error,
                    "capabilities": {
                        "allow_local_file_actions": bool(active_cfg.server.allow_local_file_actions),
                    },
                    "courses": [
                        {
                            "id": c.id,
                            "name": c.name,
                            "short": c.short,
                            "color": c.color,
                        }
                        for c in active_cfg.courses
                    ],
                    "student_candidates_by_course": student_candidates_by_course,
                    "lessons": lessons_out,
                },
            )
            return

        if path == "/api/projection/handout":
            live_cfg, live_schedules, schedule_error = _load_live_projection_state(self.server.config)
            if live_cfg is not None and not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if schedule_error is not None or live_cfg is None or live_schedules is None:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "SCHEDULE_UNREADABLE_REBUILD_REQUIRED",
                        "error": (
                            f"Live schedule unreadable ({schedule_error}); "
                            "fix schedule and rebuild index."
                        ),
                    },
                )
                return
            cid = (query.get("course_id") or [""])[0]
            lid = (query.get("lesson_id") or [""])[0]
            slot = next(
                (s for s in live_schedules if s["course_id"] == cid and s["lesson_id"] == lid),
                None,
            )
            verdict = evaluate_student_handout_grant(
                live_cfg,
                course_id=cid,
                lesson_id=lid,
                slot=slot,
            )
            if not verdict["allowed"] or not verdict.get("file_rel"):
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": verdict["reason_code"],
                        "error": verdict["reason"],
                    },
                )
                return
            try:
                target = resolve_workspace_path(
                    live_cfg.workspace_root,
                    verdict["file_rel"],
                    allow_missing=False,
                    forbid_symlinks=True,
                )
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "reason_code": "PATH_SECURITY_VIOLATION", "error": str(exc)})
                return
            raw_bytes = target.read_bytes()
            if len(raw_bytes) != verdict.get("bytes") or sha256_bytes(raw_bytes) != verdict.get("sha256"):
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "FILE_HASH_MISMATCH",
                        "error": "Handout file changed during delivery; re-authorization required.",
                    },
                )
                return
            guessed, _ = mimetypes.guess_type(target.name)
            ctype = guessed or "application/octet-stream"
            safe_name = SAFE_FILENAME_RE.sub("_", target.name) or "handout"
            self._send(
                200,
                raw_bytes,
                content_type=ctype,
                extra_headers={
                    "Content-Disposition": f'inline; filename="{safe_name}"',
                    "Content-Security-Policy": "sandbox; default-src 'none'",
                },
            )
            return

        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        if not self._local_request_ok():
            self._send_json(403, {"ok": False, "error": "forbidden: non-loopback or cross-site request"})
            return
        if not self._csrf_ok():
            self._send_json(403, {"ok": False, "error": "forbidden: CSRF / origin / content-type check failed"})
            return

        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return
        if length < 0 or length > MAX_POST_BYTES:
            self._send_json(413, {"ok": False, "error": "request body exceeds limit"})
            return
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid JSON body"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"ok": False, "error": "JSON body must be an object"})
            return

        path = urllib.parse.urlparse(self.path).path

        if path == "/api/rebuild":
            try:
                with self.server.rebuild_lock:
                    fresh_cfg = load_config(self.server.config.workspace_root)
                    with self.server.operations.audit_transaction():
                        pair = self.server.snapshot_store.build_and_commit(
                            fresh_cfg,
                            pre_commit_hook=lambda _gen_dir, _head: self.server.operations.validate_audit_target(),
                        )
                        self.server.config = fresh_cfg
                        self.server.operations.append_audit(
                            "snapshot.rebuild",
                            {"generation_id": pair.generation_id, "index_sha256": pair.index_sha256[:12]},
                        )
                    restart_reasons = self.server.compute_restart_reasons(fresh_cfg)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "generation_id": pair.generation_id,
                        "index_sha256": pair.index_sha256,
                        "material_count": len(pair.index_payload.get("materials", [])),
                        "restart_required": bool(restart_reasons),
                        "restart_reasons": restart_reasons,
                    },
                )
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if path == "/api/feedback":
            try:
                course_id = str(body.get("course_id") or "")
                scope = str(body.get("scope") or "lesson")
                raw_lesson_id = body.get("lesson_id")
                entry_id = body.get("id")
                bound_sha: str | None = None
                if scope == "lesson":
                    clean_course = course_id.strip()
                    clean_lesson = str(raw_lesson_id).strip() if raw_lesson_id is not None else ""
                    if not clean_course or not clean_lesson:
                        raise OperationsError("course_id and lesson_id are required when scope == 'lesson'")
                    try:
                        pair = self.server.snapshot_store.read_pair()
                    except SnapshotIntegrityError as exc:
                        self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                        return
                    slot = _find_indexed_slot(pair, clean_course, clean_lesson)
                    if slot is None:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": (
                                    f"UNKNOWN_LESSON: ({clean_course}, {clean_lesson}) "
                                    "not found in indexed schedule."
                                ),
                            },
                        )
                        return
                    expected_src = body.get("expected_lesson_id_source")
                    if expected_src is not None and slot.get("lesson_id_source") != expected_src:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": (
                                    "STALE_SLOT_CONTENT_DRIFT: lesson_id_source changed in indexed schedule; "
                                    "reopen the lesson or rebuild the index."
                                ),
                            },
                        )
                        return
                    if slot.get("lesson_id_source") == "slot_derived":
                        expected_sha = slot.get("lesson_content_sha256")
                        provided_sha = body.get("lesson_content_sha256")
                        if not isinstance(provided_sha, str) or provided_sha != expected_sha:
                            self._send_json(
                                409,
                                {
                                    "ok": False,
                                    "error": (
                                        "STALE_SLOT_CONTENT_DRIFT: slot_derived lesson feedback "
                                        "does not match the indexed lesson_content_sha256; "
                                        "reopen the lesson or rebuild the index."
                                    ),
                                },
                            )
                            return
                        bound_sha = expected_sha
                    elif (
                        "lesson_content_sha256" in body
                        and body.get("lesson_content_sha256") is not None
                    ):
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": (
                                    "STALE_SLOT_CONTENT_DRIFT: lesson slot source changed from slot_derived "
                                    "to explicit; reopen the lesson or rebuild the index."
                                ),
                            },
                        )
                        return
                entry = self.server.operations.upsert_feedback(
                    course_id=course_id,
                    scope=scope,
                    lesson_id=raw_lesson_id,
                    entry_id=entry_id,
                    status=str(body.get("status") or "open"),
                    misconception=str(body.get("misconception") or ""),
                    material_action=str(body.get("material_action") or ""),
                    note=str(body.get("note") or ""),
                    category=body.get("category"),
                    priority=body.get("priority"),
                    title=body.get("title"),
                    addressed_by=body.get("addressed_by"),
                    lesson_content_sha256=bound_sha,
                )
                self._send_json(200, {"ok": True, "entry": entry})
            except (OperationsCorruptError, OperationsConflictError) as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except OperationsError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/print-state":
            try:
                item_key = str(body.get("item_key") or "")
                bound_sha: str | None = None
                if item_key.startswith("lesson:"):
                    try:
                        pair = self.server.snapshot_store.read_pair()
                    except SnapshotIntegrityError as exc:
                        self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                        return
                    schedules = pair.index_payload.get("schedules", [])
                    matched_slot = next(
                        (s for s in schedules if _lesson_expected_print_key(s) == item_key),
                        None,
                    )
                    if matched_slot is None:
                        base_key, sep, _ = item_key.rpartition("#")
                        if sep:
                            if any(
                                s.get("lesson_id_source") == "explicit"
                                and _lesson_base_print_key(s) == base_key
                                for s in schedules
                            ):
                                self._send_json(
                                    400,
                                    {
                                        "ok": False,
                                        "error": (
                                            "EXPLICIT_LESSON_NO_FINGERPRINT_SUFFIX: explicit lesson_id "
                                            "print_state keys must not include a #sha256 suffix."
                                        ),
                                    },
                                )
                                return
                            if any(
                                s.get("lesson_id_source") == "slot_derived"
                                and _lesson_base_print_key(s) == base_key
                                for s in schedules
                            ):
                                self._send_json(
                                    409,
                                    {
                                        "ok": False,
                                        "error": (
                                            "STALE_SLOT_CONTENT_DRIFT: slot_derived print_state key "
                                            "does not match the indexed lesson_content_sha256; "
                                            "reopen the lesson or rebuild the index."
                                        ),
                                    },
                                )
                                return
                        elif any(
                            s.get("lesson_id_source") == "slot_derived"
                            and _lesson_base_print_key(s) == item_key
                            for s in schedules
                        ):
                            self._send_json(
                                409,
                                {
                                    "ok": False,
                                    "error": (
                                        "STALE_SLOT_CONTENT_DRIFT: slot_derived print_state key "
                                        "requires the indexed #lesson_content_sha256 suffix; "
                                        "reopen the lesson or rebuild the index."
                                    ),
                                },
                            )
                            return
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": (
                                    f"UNKNOWN_LESSON: lesson not found in indexed schedule for key {item_key!r}."
                                ),
                            },
                        )
                        return
                    if matched_slot.get("lesson_id_source") == "slot_derived":
                        bound_sha = matched_slot.get("lesson_content_sha256")
                state = self.server.operations.set_print_state(
                    item_key=item_key,
                    printed=body.get("printed"),
                    ready=body.get("ready"),
                    copies=body.get("copies"),
                    note=body.get("note"),
                    lesson_content_sha256=bound_sha,
                )
                self._send_json(200, {"ok": True, "state": state})
            except OperationsCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except OperationsError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path in {"/api/qa", "/api/run-quality-gate"}:
            report = run_qa(self.server.config, snapshot_store=self.server.snapshot_store)
            self._send_json(200, {"ok": True, "qa": report})
            return

        if path in {"/api/open", "/api/reveal"}:
            action = "reveal" if path == "/api/reveal" else "open"
            if not self.server.config.server.allow_local_file_actions:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "LOCAL_FILE_ACTIONS_DISABLED",
                        "error": (
                            "Local file actions (/api/open, /api/reveal) are disabled by default; "
                            "set server.allow_local_file_actions=true in teachinghub.json to enable."
                        ),
                    },
                )
                return
            rel = str(body.get("rel") or "").strip()
            parts = [p for p in rel.split("/") if p]
            if not rel or any(p.startswith(".") for p in parts) or rel == "teachinghub.json":
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "INVALID_OR_HIDDEN_PATH",
                        "error": "access to empty, hidden, or config file denied",
                    },
                )
                return
            try:
                pair = self.server.snapshot_store.read_pair()
            except SnapshotIntegrityError as exc:
                self._send_json(503, {"ok": False, "retryable": True, "error": str(exc)})
                return
            indexed_rels = {
                str(m.get("rel"))
                for m in pair.index_payload.get("materials", [])
                if isinstance(m, dict) and m.get("rel")
            }
            if rel not in indexed_rels:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "UNINDEXED_PATH",
                        "error": "only indexed workspace materials may be opened or revealed",
                    },
                )
                return
            try:
                target = resolve_workspace_path(
                    self.server.config.workspace_root,
                    rel,
                    allow_missing=False,
                    forbid_symlinks=True,
                )
            except PathSecurityError:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "PATH_SECURITY_VIOLATION",
                        "error": "path outside workspace or symlink rejected",
                    },
                )
                return
            if not target.is_file():
                self._send_json(404, {"ok": False, "error": "file not found"})
                return
            if action == "open" and target.suffix.lower() not in SAFE_LOCAL_OPEN_EXTS:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "reason_code": "UNSAFE_FILE_TYPE_FOR_LOCAL_OPEN",
                        "error": f"refusing to locally open non-document file type {target.suffix.lower() or '(none)'}",
                    },
                )
                return
            try:
                with self.server.operations.audit_transaction():
                    self.server.local_file_launcher(action, target)
                    self.server.operations.append_audit(f"file.{action}", {"rel": rel})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
                return
            self._send_json(200, {"ok": True, "action": action, "rel": rel})
            return

        if path == "/api/projection/session/select":
            live_cfg, config_error = _load_live_projection_config(self.server.config)
            if config_error is not None or live_cfg is None:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "CONFIG_UNREADABLE_REBUILD_REQUIRED",
                        "error": (
                            f"Live workspace config unreadable ({config_error}); "
                            "fix teachinghub.json before selecting a projection deck."
                        ),
                    },
                )
                return
            if not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if self.server.stage_server is None:
                restart_reasons = self.server.compute_restart_reasons(live_cfg)
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "PROJECTION_STAGE_RESTART_REQUIRED",
                        "restart_required": True,
                        "restart_reasons": restart_reasons,
                        "error": (
                            "Projection was enabled after server startup; restart TeachingHub "
                            "to launch the isolated projection stage."
                        ),
                    },
                )
                return
            stage_origin = self._stage_origin_for_request()
            raw_sid = body.get("session_id")
            session_id = str(raw_sid).strip() if isinstance(raw_sid, str) and raw_sid.strip() else None
            raw_deck = body.get("deck_id")
            deck_id = str(raw_deck).strip() if isinstance(raw_deck, str) and raw_deck.strip() else None
            raw_seq = body.get("seq")
            seq: int | None = None
            if raw_seq is not None:
                if type(raw_seq) is not int or raw_seq < 0:
                    self._send_json(400, {"ok": False, "error": "seq must be a non-negative integer"})
                    return
                seq = raw_seq

            if deck_id is None:
                sid, _, stale = self.server.stage_server.sessions.select_deck(session_id, None, seq=seq)
                self._send_json(
                    200,
                    {"ok": True, "session_id": sid, "deck_id": None, "stage_url": None, "stale": stale},
                )
                return

            deck = self.server.stage_server.get_decks().get(deck_id)
            if deck is None:
                self._send_json(404, {"ok": False, "error": f"unknown deck_id: {deck_id}"})
                return

            sid, lease, stale = self.server.stage_server.sessions.select_deck(session_id, deck, seq=seq)
            if stale:
                self._send_json(
                    200,
                    {"ok": True, "session_id": sid, "deck_id": None, "stage_url": None, "stale": True},
                )
                return
            assert lease is not None
            encoded_entry = urllib.parse.quote(deck.entry_rel, safe="/")
            stage_url = f"{stage_origin}/s/{lease.lease_token}/{encoded_entry}" if stage_origin else ""
            self._send_json(
                200,
                {
                    "ok": True,
                    "session_id": sid,
                    "deck_id": deck.deck_id,
                    "lease_token": lease.lease_token,
                    "seq": lease.seq,
                    "stage_url": stage_url,
                    "stale": False,
                },
            )
            return

        if path == "/api/projection/session/status":
            live_cfg, config_error = _load_live_projection_config(self.server.config)
            if config_error is not None or live_cfg is None:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "CONFIG_UNREADABLE_REBUILD_REQUIRED",
                        "error": (
                            f"Live workspace config unreadable ({config_error}); "
                            "fix teachinghub.json before checking stage status."
                        ),
                    },
                )
                return
            if not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if self.server.stage_server is None:
                restart_reasons = self.server.compute_restart_reasons(live_cfg)
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "PROJECTION_STAGE_RESTART_REQUIRED",
                        "restart_required": True,
                        "restart_reasons": restart_reasons,
                        "error": (
                            "Projection was enabled after server startup; restart TeachingHub "
                            "to launch the isolated projection stage."
                        ),
                    },
                )
                return
            raw_sid = str(body.get("session_id") or "").strip()
            raw_tok = str(body.get("lease_token") or "").strip()
            raw_deck = str(body.get("deck_id") or "").strip()
            raw_seq = body.get("seq")
            seq_val: int | None = None
            if raw_seq is not None:
                if type(raw_seq) is not int or raw_seq < 0:
                    self._send_json(400, {"ok": False, "error": "seq must be a non-negative integer"})
                    return
                seq_val = raw_seq
            status_info = self.server.stage_server.sessions.get_lease_status(
                raw_sid,
                lease_token=raw_tok,
                deck_id=raw_deck,
                seq=seq_val,
                current_decks=self.server.stage_server.get_decks(),
            )
            self._send_json(200, {"ok": True, **status_info})
            return

        if path == "/api/projection/grant":
            live_cfg, live_schedules, schedule_error = _load_live_projection_state(self.server.config)
            if live_cfg is not None and not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            if schedule_error is not None or live_cfg is None or live_schedules is None:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "SCHEDULE_UNREADABLE_REBUILD_REQUIRED",
                        "error": (
                            f"Live schedule unreadable ({schedule_error}); "
                            "fix schedule and rebuild index."
                        ),
                    },
                )
                return
            try:
                record = grant_student_handout(
                    live_cfg,
                    course_id=str(body.get("course_id") or ""),
                    lesson_id=str(body.get("lesson_id") or ""),
                    rel_path=str(body.get("rel_path") or ""),
                    schedules=live_schedules,
                )
                self._send_json(200, {"ok": True, "grant": record})
            except GrantCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except (GrantPolicyError, GrantError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/projection/revoke":
            live_cfg, config_error = _load_live_projection_config(self.server.config)
            if config_error is not None or live_cfg is None:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "reason_code": "CONFIG_UNREADABLE_REBUILD_REQUIRED",
                        "error": (
                            f"Live workspace config unreadable ({config_error}); "
                            "fix teachinghub.json before revoking grants."
                        ),
                    },
                )
                return
            if not live_cfg.projection.enabled:
                self._send_json(403, {"ok": False, "error": "classroom projection disabled in config"})
                return
            try:
                record = revoke_student_handout(
                    live_cfg,
                    course_id=str(body.get("course_id") or ""),
                    lesson_id=str(body.get("lesson_id") or ""),
                )
                self._send_json(200, {"ok": True, "grant": record})
            except GrantCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except (GrantPolicyError, GrantError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        self._send_json(404, {"ok": False, "error": "not found"})


def create_server(
    workspace_root: Path | str,
    *,
    host: str | None = None,
    port: int | None = None,
    stage_port: int = 0,
    auto_build: bool = True,
) -> TeachingHubServer:
    """Create a strictly loopback-bound TeachingHub HTTP server (+ isolated stage server)."""
    config = load_config(workspace_root)
    raw_host = config.server.host if host is None else host
    try:
        validated_host = validate_loopback_host(raw_host)
    except ConfigError as exc:
        raise LoopbackBindingError(str(exc)) from exc

    bind_ipv6 = validated_host == "::1"
    bind_ip = "::1" if bind_ipv6 else "127.0.0.1"
    bind_port = config.server.port if port is None else int(port)

    snapshot_store = SnapshotStore(config.workspace_root)
    if auto_build and not snapshot_store.exists():
        snapshot_store.build_and_commit(config)

    operations = OperationsStore(config.workspace_root)
    hub = TeachingHubServer(
        (bind_ip, bind_port),
        config=config,
        snapshot_store=snapshot_store,
        operations=operations,
        bind_ipv6=bind_ipv6,
    )
    if config.projection.enabled:
        stage = ProjectionStageServer(
            (bind_ip, int(stage_port)),
            config_getter=lambda: hub.config,
            snapshot_store=snapshot_store,
            hub_port=hub.bound_port,
            bind_ipv6=bind_ipv6,
        )
        hub.attach_stage_server(stage)
    return hub
