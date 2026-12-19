"""Strict loopback HTTP server for TeachingHub teacher console & local APIs."""
from __future__ import annotations

import gzip
import json
import mimetypes
import re
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from teachinghub import __version__
from teachinghub.config import ConfigError, WorkspaceConfig, load_config, validate_loopback_host
from teachinghub.operations import OperationsCorruptError, OperationsError, OperationsStore
from teachinghub.paths import PathSecurityError, resolve_workspace_path
from teachinghub.qa import run_qa
from teachinghub.recent import build_recent_view
from teachinghub.scanner import compute_workspace_fingerprint
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore

WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_POST_BYTES = 4 * 1024 * 1024
ACTIVE_CONTENT_EXTS = frozenset({".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".js", ".mjs"})
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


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
        self.snapshot_store = snapshot_store
        self.operations = operations
        self.rebuild_lock = threading.Lock()
        super().__init__(server_address, TeachingHubHandler)
        self.bound_port = int(self.server_address[1])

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

    def _serve_web_file(self, filename: str, content_type: str, *, is_html: bool = False) -> None:
        try:
            target = resolve_workspace_path(WEB_DIR, filename, allow_missing=False)
        except PathSecurityError:
            self._send_json(404, {"ok": False, "error": "asset not found"})
            return
        headers: dict[str, str] = {}
        if is_html:
            headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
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
        else:
            guessed, _ = mimetypes.guess_type(target.name)
            ctype = guessed or "application/octet-stream"
            headers["Content-Disposition"] = f'inline; filename="{safe_name}"'
        self._send(200, target.read_bytes(), content_type=ctype, extra_headers=headers)

    def do_GET(self) -> None:
        if not self._local_request_ok():
            self._send_json(403, {"ok": False, "error": "forbidden: non-loopback or cross-site request"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in {"/", "/index.html", "/calendar", "/materials", "/recent"}:
            self._serve_web_file("index.html", "text/html; charset=utf-8", is_html=True)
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
            stale = False
            try:
                pair = self.server.snapshot_store.read_pair()
                now_fp = compute_workspace_fingerprint(self.server.config)
                stale = now_fp["hash"] != (pair.index_payload.get("fingerprint") or {}).get("hash")
            except SnapshotIntegrityError:
                stale = True
            self._send_json(200, {"ok": True, "operations": ops, "qa": qa_report, "stale": stale})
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

        if path == "/api/qa":
            report = run_qa(self.server.config, snapshot_store=self.server.snapshot_store)
            self._send_json(200, {"ok": True, "qa": report})
            return

        if path == "/api/stale":
            now_fp = compute_workspace_fingerprint(self.server.config)
            try:
                pair = self.server.snapshot_store.read_pair()
                indexed_fp = pair.index_payload.get("fingerprint") or {}
                stale = now_fp["hash"] != indexed_fp.get("hash")
            except SnapshotIntegrityError:
                indexed_fp = {}
                stale = True
            self._send_json(200, {"ok": True, "stale": stale, "now": now_fp, "indexed": indexed_fp})
            return

        if path == "/api/file":
            rel = (query.get("rel") or [""])[0]
            self._serve_workspace_file(rel)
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
                    self.server.operations.validate_audit_target()
                    pair = self.server.snapshot_store.build_and_commit(
                        fresh_cfg,
                        pre_commit_hook=lambda _gen_dir, _head: self.server.operations.validate_audit_target(),
                    )
                    self.server.config = fresh_cfg
                    self.server.operations.append_audit(
                        "snapshot.rebuild",
                        {"generation_id": pair.generation_id, "index_sha256": pair.index_sha256[:12]},
                    )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "generation_id": pair.generation_id,
                        "index_sha256": pair.index_sha256,
                        "material_count": len(pair.index_payload.get("materials", [])),
                    },
                )
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if path == "/api/feedback":
            try:
                entry = self.server.operations.upsert_feedback(
                    course_id=str(body.get("course_id") or ""),
                    scope=str(body.get("scope") or "lesson"),
                    lesson_id=body.get("lesson_id"),
                    entry_id=body.get("id"),
                    status=str(body.get("status") or "open"),
                    misconception=str(body.get("misconception") or ""),
                    material_action=str(body.get("material_action") or ""),
                    note=str(body.get("note") or ""),
                )
                self._send_json(200, {"ok": True, "entry": entry})
            except OperationsCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except OperationsError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/print-state":
            try:
                state = self.server.operations.set_print_state(
                    item_key=str(body.get("item_key") or ""),
                    printed=body.get("printed"),
                    ready=body.get("ready"),
                    copies=body.get("copies"),
                    note=body.get("note"),
                )
                self._send_json(200, {"ok": True, "state": state})
            except OperationsCorruptError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except PathSecurityError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except OperationsError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/qa":
            report = run_qa(self.server.config, snapshot_store=self.server.snapshot_store)
            self._send_json(200, {"ok": True, "qa": report})
            return

        self._send_json(404, {"ok": False, "error": "not found"})


def create_server(
    workspace_root: Path | str,
    *,
    host: str | None = None,
    port: int | None = None,
    auto_build: bool = True,
) -> TeachingHubServer:
    """Create a strictly loopback-bound TeachingHub HTTP server."""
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
    return TeachingHubServer(
        (bind_ip, bind_port),
        config=config,
        snapshot_store=snapshot_store,
        operations=operations,
        bind_ipv6=bind_ipv6,
    )
