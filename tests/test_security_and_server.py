"""Security, snapshot atomicity, QA hook boundary, and loopback HTTP server tests."""
from __future__ import annotations

import http.client
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from tests.test_core_engine import build_synthetic_workspace
from teachinghub.config import ConfigError, load_config
from teachinghub.paths import PathSecurityError, resolve_workspace_path, sha256_file
from teachinghub.qa import AuthorizedHook, QAHookSecurityError, run_qa
from teachinghub.server import LoopbackBindingError, create_server
from teachinghub.snapshot import SnapshotIntegrityError, SnapshotStore


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True)
        hdrs = headers or {}
        if "Host" not in hdrs and "host" not in hdrs:
            conn.putheader("Host", f"127.0.0.1:{port}")
        if body is not None and "Content-Length" not in hdrs:
            conn.putheader("Content-Length", str(len(body)))
        for k, v in hdrs.items():
            if isinstance(v, list):
                for item in v:
                    conn.putheader(k, item)
            else:
                conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


class TestSecurityAndServer(unittest.TestCase):
    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(base / "workspace")
            outside = base / "outside_secret.txt"
            outside.write_text("do-not-read\n", encoding="utf-8")

            # Traversal, absolute paths, NUL bytes, backslashes rejected.
            for bad in ("../outside_secret.txt", "courses/../../outside_secret.txt", "/etc/passwd", "a\\b", "a\x00b"):
                with self.assertRaises(PathSecurityError):
                    resolve_workspace_path(ws, bad, allow_missing=True)

            # Symlink pointing outside workspace rejected.
            sym_file = ws / "courses" / "Calc1" / "escape.txt"
            os.symlink(outside, sym_file)
            with self.assertRaises(PathSecurityError):
                resolve_workspace_path(ws, "courses/Calc1/escape.txt", allow_missing=False)

            # Scanner skips symlinks cleanly and records warning without leaking outside bytes.
            cfg = load_config(ws)
            store = SnapshotStore(ws)
            pair = store.build_and_commit(cfg)
            rels = {m["rel"] for m in pair.index_payload["materials"]}
            self.assertNotIn("courses/Calc1/escape.txt", rels)
            codes = {w["code"] for w in pair.index_payload["warnings"]}
            self.assertIn("SYMLINK_SKIPPED", codes)

    def test_non_loopback_server_host_rejected_fail_closed(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.168.1.50", "example.com", ""):
            with tempfile.TemporaryDirectory() as tmp:
                ws = build_synthetic_workspace(Path(tmp), extra_config={"server": {"host": bad_host, "port": 8787}})
                with self.assertRaises(ConfigError):
                    load_config(ws)

        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            with self.assertRaises(LoopbackBindingError):
                create_server(ws, host="0.0.0.0", port=0)

    def test_snapshot_same_generation_atomic_switch_and_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))
            cfg = load_config(ws)
            store = SnapshotStore(ws)

            gen1 = store.build_and_commit(cfg)
            self.assertEqual(gen1.search_payload["index_sha256"], gen1.index_sha256)

            # Simulate mid-build failure before SNAPSHOT_HEAD commit -> gen1 stays intact.
            def _abort_before_commit(_gen_dir: Path, _head: dict) -> None:
                raise RuntimeError("injected crash prior to HEAD switch")

            with self.assertRaises(RuntimeError):
                store.build_and_commit(cfg, pre_commit_hook=_abort_before_commit)

            still_gen1 = store.read_pair()
            self.assertEqual(still_gen1.generation_id, gen1.generation_id)
            self.assertEqual(still_gen1.index_sha256, gen1.index_sha256)

            # Concurrent readers + writers never observe cross-generation mismatch.
            errors: list[Exception] = []
            stop = threading.Event()

            def _reader() -> None:
                while not stop.is_set():
                    try:
                        p = store.read_pair()
                        assert p.search_payload["index_sha256"] == p.index_sha256
                    except Exception as exc:
                        errors.append(exc)
                        break

            readers = [threading.Thread(target=_reader) for _ in range(4)]
            for r in readers:
                r.start()
            try:
                for i in range(4):
                    (ws / "courses" / "Calc1" / "worksheets" / f"Extra_{i}.md").write_text(
                        f"Concurrent update {i}\n", encoding="utf-8"
                    )
                    store.build_and_commit(cfg)
            finally:
                stop.set()
                for r in readers:
                    r.join(timeout=5)
            self.assertEqual(errors, [])

            # Tampering with search_index.json fails closed on read.
            latest = store.read_pair()
            search_file = store.runtime_dir / latest.head["search_index_rel"]
            search_file.write_bytes(search_file.read_bytes() + b" ")
            with self.assertRaises(SnapshotIntegrityError):
                store.read_pair()

    def test_qa_external_hooks_never_auto_execute_and_require_explicit_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            marker = base / "hook_executed.marker"
            untrusted_script = base / "workspace_hook.sh"
            untrusted_script.write_text(f"#!/bin/sh\necho pwn > '{marker}'\n", encoding="utf-8")
            untrusted_script.chmod(0o755)

            ws = build_synthetic_workspace(
                base / "ws",
                extra_config={"qa": {"hooks": [str(untrusted_script)]}},
            )
            cfg = load_config(ws)

            # Default QA run MUST NOT execute workspace-declared hook.
            report = run_qa(cfg)
            self.assertFalse(marker.exists())
            self.assertEqual(len(report["blocked_workspace_hooks"]), 1)
            self.assertFalse(report["blocked_workspace_hooks"][0]["executed"])

            # Wrong SHA-256 fails closed without execution.
            with self.assertRaises(QAHookSecurityError):
                run_qa(cfg, authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256="0" * 64)])
            self.assertFalse(marker.exists())

            # World-writable hook rejected fail-closed without execution.
            untrusted_script.chmod(0o777)
            real_sha = sha256_file(untrusted_script)
            with self.assertRaises(QAHookSecurityError):
                run_qa(cfg, authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256=real_sha)])
            self.assertFalse(marker.exists())

            # Symlink hook rejected fail-closed.
            untrusted_script.chmod(0o755)
            sym_hook = base / "sym_hook.sh"
            os.symlink(untrusted_script, sym_hook)
            with self.assertRaises(QAHookSecurityError):
                run_qa(cfg, authorized_hooks=[AuthorizedHook(path=sym_hook, expected_sha256=real_sha)])
            self.assertFalse(marker.exists())

            # Explicitly authorized pinned hook executes cleanly.
            ok_report = run_qa(
                cfg,
                authorized_hooks=[AuthorizedHook(path=untrusted_script, expected_sha256=real_sha)],
            )
            self.assertTrue(ok_report["ok"])
            self.assertTrue(marker.exists())

    def test_http_get_and_post_host_origin_csrf_and_file_containment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = build_synthetic_workspace(base / "ws")
            outside = base / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            os.symlink(outside, ws / "courses" / "Calc1" / "sym.txt")
            (ws / "courses" / "Calc1" / "untrusted.html").write_text(
                "<script>alert(1)</script>", encoding="utf-8"
            )

            server = create_server(ws, host="127.0.0.1", port=0, auto_build=True)
            port = server.bound_port
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. GET Host / Origin / Sec-Fetch-Site checks.
                code, _, _ = _http_request(port, "GET", "/api/index", headers={"Host": f"evil.example:{port}"})
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port,
                    "GET",
                    "/api/index",
                    headers={"Host": [f"127.0.0.1:{port}", f"evil.example:{port}"]},  # type: ignore[dict-item]
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port, "GET", "/api/index", headers={"Origin": "https://evil.example"}
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port, "GET", "/api/index", headers={"Sec-Fetch-Site": "cross-site"}
                )
                self.assertEqual(code, 403)

                # 2. Valid GET index + paired search-index + stale index_sha256 -> 409.
                code, hdrs, raw = _http_request(port, "GET", "/api/index")
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                idx = json.loads(raw)
                code, _, sraw = _http_request(
                    port, "GET", f"/api/search-index?index_sha256={idx['index_sha256']}"
                )
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(sraw)["index_sha256"], idx["index_sha256"])

                code, _, _ = _http_request(port, "GET", "/api/search-index?index_sha256=" + ("0" * 64))
                self.assertEqual(code, 409)

                # 3. UI HTML, search.js, and bilingual i18n JSON endpoints serve cleanly.
                for url in ("/", "/search.js", "/i18n/zh-CN.json", "/i18n/en.json", "/api/operations", "/api/recent"):
                    code, _, _ = _http_request(port, "GET", url)
                    self.assertEqual(code, 200, f"failed GET {url}")

                # 4. File containment: traversal, symlink, config, dotfile rejected; HTML neutralized.
                for blocked_rel in (
                    "../secret.txt",
                    "courses/Calc1/sym.txt",
                    "teachinghub.json",
                    ".teachinghub/runtime/SNAPSHOT_HEAD.json",
                ):
                    code, _, _ = _http_request(port, "GET", f"/api/file?rel={blocked_rel}")
                    self.assertEqual(code, 403, f"expected 403 for {blocked_rel}")

                code, hdrs, _ = _http_request(port, "GET", "/api/file?rel=courses/Calc1/untrusted.html")
                self.assertEqual(code, 200)
                self.assertTrue(hdrs.get("content-type", "").startswith("text/plain"))
                self.assertIn("attachment", hdrs.get("content-disposition", ""))
                self.assertIn("sandbox", hdrs.get("content-security-policy", ""))

                # 5. POST CSRF checks: bad Origin, bad Sec-Fetch-Site, wrong Content-Type rejected.
                payload = json.dumps({"course_id": "CALC1", "scope": "course", "note": "Check"}).encode("utf-8")
                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Origin": "https://attacker.example", "Content-Type": "application/json"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                code, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "text/plain"},
                    body=payload,
                )
                self.assertEqual(code, 403)

                # Legitimate same-origin JSON POST succeeds.
                code, _, raw = _http_request(
                    port,
                    "POST",
                    "/api/feedback",
                    headers={
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                    body=payload,
                )
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(raw)["ok"])

                # Rebuild endpoint succeeds and updates generation.
                code, _, raw = _http_request(
                    port,
                    "POST",
                    "/api/rebuild",
                    headers={
                        "Origin": f"http://127.0.0.1:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                    body=b"{}",
                )
                self.assertEqual(code, 200)
                self.assertNotEqual(json.loads(raw)["generation_id"], idx["generation_id"])
            finally:
                server.shutdown()
                server.server_close()

    def test_cli_build_qa_doctor_and_non_loopback_serve_rejection(self) -> None:
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)
        with tempfile.TemporaryDirectory() as tmp:
            ws = build_synthetic_workspace(Path(tmp))

            p_build = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "build", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_build.returncode, 0, p_build.stderr)
            self.assertTrue(json.loads(p_build.stdout)["ok"])

            p_qa = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "qa", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_qa.returncode, 0, p_qa.stderr)
            self.assertTrue(json.loads(p_qa.stdout)["ok"])

            p_doc = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "doctor", "--workspace", str(ws)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_doc.returncode, 0, p_doc.stderr)
            self.assertTrue(json.loads(p_doc.stdout)["snapshot_ready"])

            p_bad_serve = subprocess.run(
                [sys.executable, "-B", "-m", "teachinghub", "serve", "--workspace", str(ws), "--host", "0.0.0.0"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad_serve.returncode, 2)
            self.assertIn("loopback", p_bad_serve.stderr.lower())


if __name__ == "__main__":
    unittest.main()
