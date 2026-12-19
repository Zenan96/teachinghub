#!/usr/bin/env python3
"""Build a wheel from the current tree, install it offline into an isolated venv,
and verify `teachinghub serve --demo` launches from an empty out-of-repo directory
with zero writes to the installed package directory.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SRC = REPO_ROOT / "examples" / "demo-workspace"
EXCLUDE_DIRS = {".git", ".teachinghub", "__pycache__", "build", "dist", ".pytest_cache"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _snapshot_tree(root: Path, *, ignore_pycache: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if ignore_pycache and "__pycache__" in rel_parts:
            continue
        if ignore_pycache and p.suffix in {".pyc", ".pyo"}:
            continue
        out[p.relative_to(root).as_posix()] = _sha256_bytes(p.read_bytes())
    return out


def _copy_source_tree(src: Path, dst: Path) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {
            n
            for n in names
            if n in EXCLUDE_DIRS or n.endswith(".egg-info") or n.endswith((".pyc", ".pyo"))
        }

    shutil.copytree(src, dst, ignore=_ignore)


def _venv_exe(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def _http_get(port: int, path: str) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def main() -> int:
    expected_demo = _snapshot_tree(DEMO_SRC, ignore_pycache=False)
    assert len(expected_demo) == 18, f"expected 18 demo template files, found {len(expected_demo)}"

    with tempfile.TemporaryDirectory(prefix="teachinghub-wheel-verify-") as tmp:
        tmp_root = Path(tmp).resolve()
        src_copy = tmp_root / "src"
        dist_dir = tmp_root / "dist"
        venv_dir = tmp_root / "venv"
        outside_dir = tmp_root / "outside"
        dist_dir.mkdir()
        outside_dir.mkdir()
        _copy_source_tree(REPO_ROOT, src_copy)

        # Create isolated venv for wheel build + offline install verification.
        subprocess.run(
            [sys.executable, "-m", "venv", str(venv_dir)],
            check=True,
        )
        vpy = _venv_exe(venv_dir, "python")
        vcli = _venv_exe(venv_dir, "teachinghub")

        # Build wheel from the copied source tree (PEP 517 or preinstalled setuptools).
        wheel_cmd = [str(vpy), "-m", "pip", "-q", "wheel", "--no-deps", "--wheel-dir", str(dist_dir), str(src_copy)]
        proc = subprocess.run(wheel_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"pip wheel failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")

        wheels = sorted(dist_dir.glob("*.whl"))
        if len(wheels) != 1:
            raise RuntimeError(f"expected exactly 1 built wheel, found {[w.name for w in wheels]}")
        whl = wheels[0]

        # Inspect wheel contents: all 18 synthetic demo assets byte-exact, no repo-only dirs.
        demo_prefix = "teachinghub/_demo_workspace/"
        found_demo: dict[str, str] = {}
        forbidden_prefixes = ("tests/", "docs/", "scripts/", "assets/")
        with zipfile.ZipFile(whl, "r") as zf:
            names = zf.namelist()
            for name in names:
                if name.startswith(forbidden_prefixes):
                    raise AssertionError(f"wheel unexpectedly contains non-package entry: {name}")
                if name.startswith(demo_prefix) and not name.endswith("/"):
                    rel = name[len(demo_prefix) :]
                    found_demo[rel] = _sha256_bytes(zf.read(name))
        if found_demo != expected_demo:
            missing = sorted(set(expected_demo) - set(found_demo))
            extra = sorted(set(found_demo) - set(expected_demo))
            diff = sorted(k for k in set(expected_demo) & set(found_demo) if expected_demo[k] != found_demo[k])
            raise AssertionError(
                f"wheel demo resources mismatch (missing={missing}, extra={extra}, diff={diff})"
            )

        # Install the wheel strictly offline without dependencies.
        subprocess.run(
            [str(vpy), "-m", "pip", "-q", "install", "--no-index", "--no-deps", str(whl)],
            check=True,
        )

        # Confirm imports resolve strictly inside the venv, never from REPO_ROOT.
        clean_env = dict(os.environ)
        clean_env.pop("PYTHONPATH", None)
        pkg_file = subprocess.check_output(
            [str(vpy), "-B", "-c", "import teachinghub; print(teachinghub.__file__)"],
            cwd=str(outside_dir),
            env=clean_env,
            text=True,
        ).strip()
        pkg_dir = Path(pkg_file).resolve().parent
        if venv_dir not in pkg_dir.parents:
            raise AssertionError(f"teachinghub imported from outside venv: {pkg_dir}")
        if REPO_ROOT in pkg_dir.parents or pkg_dir == REPO_ROOT:
            raise AssertionError(f"teachinghub imported from repo tree: {pkg_dir}")

        before_install_snap = _snapshot_tree(pkg_dir, ignore_pycache=True)

        # Start installed console script `teachinghub serve --demo --port 0` from empty outside dir.
        t0 = time.monotonic()
        srv = subprocess.Popen(
            [str(vcli), "serve", "--demo", "--port", "0"],
            cwd=str(outside_dir),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert srv.stdout is not None
            banner = srv.stdout.readline()
            elapsed = time.monotonic() - t0
            if elapsed >= 5.0:
                raise AssertionError(f"installed demo took {elapsed:.2f}s (> 5s budget)")
            m = re.search(r"http://127\.0\.0\.1:(\d+)/", banner)
            if not m:
                err_tail = srv.stderr.read() if srv.stderr is not None else ""
                raise AssertionError(f"unexpected installed demo banner: {banner!r} stderr={err_tail!r}")
            port = int(m.group(1))

            c_health, _ = _http_get(port, "/api/health")
            c_idx, raw_idx = _http_get(port, "/api/index")
            c_proj, _ = _http_get(port, "/projection")
            c_cat, raw_cat = _http_get(port, "/api/projection/catalog")
            c_ho, raw_ho = _http_get(port, "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01")
            assert c_health == 200, f"/api/health={c_health}"
            assert c_idx == 200, f"/api/index={c_idx}"
            idx_obj = json.loads(raw_idx)
            assert idx_obj["workspace_name"] == "TeachingHub Demo Workspace", idx_obj["workspace_name"]
            assert c_proj == 200, f"/projection={c_proj}"
            assert c_cat == 200, f"/api/projection/catalog={c_cat}"
            cat_obj = json.loads(raw_cat)
            assert len(cat_obj["lessons"]) >= 4
            assert c_ho == 200, f"/api/projection/handout={c_ho}"
            assert raw_ho.startswith(b"%PDF-"), "handout response is not a PDF"
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait(timeout=5)
            if srv.stdout is not None:
                srv.stdout.close()
            if srv.stderr is not None:
                srv.stderr.close()

        after_install_snap = _snapshot_tree(pkg_dir, ignore_pycache=True)
        if before_install_snap != after_install_snap:
            raise AssertionError("installed package directory was modified while running serve --demo")

        print(
            json.dumps(
                {
                    "ok": True,
                    "wheel": whl.name,
                    "demo_assets_verified": len(found_demo),
                    "startup_seconds": round(elapsed, 3),
                    "installed_pkg_dir_unchanged": True,
                    "out_of_repo_import_verified": True,
                }
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
