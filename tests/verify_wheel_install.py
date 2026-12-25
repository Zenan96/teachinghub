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
import tarfile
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


def _verify_installed_demo(
    *,
    vpy: Path,
    vcli: Path,
    venv_dir: Path,
    outside_dir: Path,
    clean_env: dict[str, str],
    expected_license_relpaths: tuple[str, ...],
    label: str,
) -> float:
    pkg_file = subprocess.check_output(
        [str(vpy), "-B", "-c", "import teachinghub; print(teachinghub.__file__)"],
        cwd=str(outside_dir),
        env=clean_env,
        text=True,
    ).strip()
    pkg_dir = Path(pkg_file).resolve().parent
    if venv_dir not in pkg_dir.parents:
        raise AssertionError(f"[{label}] teachinghub imported from outside venv: {pkg_dir}")
    if REPO_ROOT in pkg_dir.parents or pkg_dir == REPO_ROOT:
        raise AssertionError(f"[{label}] teachinghub imported from repo tree: {pkg_dir}")

    installed_dist_infos = sorted(pkg_dir.parent.glob("teachinghub-*.dist-info"))
    assert len(installed_dist_infos) == 1, f"[{label}] expected 1 installed dist-info, found {installed_dist_infos}"
    for rel_lic in expected_license_relpaths:
        inst_lic = installed_dist_infos[0] / "licenses" / rel_lic
        assert inst_lic.is_file(), f"[{label}] installed package missing offline license file: {inst_lic}"
        assert inst_lic.read_bytes() == (REPO_ROOT / rel_lic).read_bytes()

    cli_version = subprocess.check_output(
        [str(vcli), "--version"],
        cwd=str(outside_dir),
        env=clean_env,
        text=True,
    ).strip()
    expected_cli_ver = subprocess.check_output(
        [str(vpy), "-B", "-c", "import teachinghub; print(teachinghub.__version__)"],
        cwd=str(outside_dir),
        env=clean_env,
        text=True,
    ).strip()
    assert cli_version == f"teachinghub {expected_cli_ver}", (
        f"[{label}] CLI --version mismatch: {cli_version!r} vs {expected_cli_ver!r}"
    )

    before_install_snap = _snapshot_tree(pkg_dir, ignore_pycache=True)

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
            raise AssertionError(f"[{label}] installed demo took {elapsed:.2f}s (> 5s budget)")
        m = re.search(r"http://127\.0\.0\.1:(\d+)/", banner)
        if not m:
            err_tail = srv.stderr.read() if srv.stderr is not None else ""
            raise AssertionError(f"[{label}] unexpected installed demo banner: {banner!r} stderr={err_tail!r}")
        port = int(m.group(1))

        c_root, raw_root = _http_get(port, "/")
        c_recent, _ = _http_get(port, "/recent")
        c_mat, _ = _http_get(port, "/materials")
        c_classic, _ = _http_get(port, "/classic")
        c_health, _ = _http_get(port, "/api/health")
        c_idx, raw_idx = _http_get(port, "/api/index")
        c_proj, _ = _http_get(port, "/projection")
        c_cat, raw_cat = _http_get(port, "/api/projection/catalog")
        c_ho, raw_ho = _http_get(port, "/api/projection/handout?course_id=CALC1&lesson_id=CALC1-L01")
        c_ho_phys, raw_ho_phys = _http_get(port, "/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01")
        assert c_root == 200 and b'id="hub-chrome"' in raw_root, f"[{label}] /={c_root}"
        assert c_recent == 200, f"[{label}] /recent={c_recent}"
        assert c_mat == 200, f"[{label}] /materials={c_mat}"
        assert c_classic == 404, f"[{label}] retired /classic must return 404, got {c_classic}"
        assert c_health == 200, f"[{label}] /api/health={c_health}"
        assert c_idx == 200, f"[{label}] /api/index={c_idx}"
        idx_obj = json.loads(raw_idx)
        assert idx_obj["workspace_name"] == "TeachingHub Demo Workspace", idx_obj["workspace_name"]
        assert c_proj == 200, f"[{label}] /projection={c_proj}"
        assert c_cat == 200, f"[{label}] /api/projection/catalog={c_cat}"
        cat_obj = json.loads(raw_cat)
        assert len(cat_obj["lessons"]) >= 4
        assert c_ho == 200, f"[{label}] /api/projection/handout={c_ho}"
        assert raw_ho.startswith(b"%PDF-"), f"[{label}] CALC1 handout response is not a PDF"
        assert c_ho_phys == 200, f"[{label}] /api/projection/handout (PHYS1)={c_ho_phys}"
        assert raw_ho_phys.startswith(b"%PDF-"), f"[{label}] PHYS1 handout response is not a PDF"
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
        raise AssertionError(f"[{label}] installed package directory was modified while running serve --demo")
    return elapsed


def main() -> int:
    expected_version = subprocess.check_output(
        [sys.executable, "-B", "-c", "import teachinghub; print(teachinghub.__version__)"],
        cwd=str(REPO_ROOT),
        text=True,
    ).strip()
    pyproject_ver = re.search(
        r'(?m)^version\s*=\s*"([^"]+)"\s*$',
        (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"),
    )
    assert pyproject_ver is not None and pyproject_ver.group(1) == expected_version, (
        f"pyproject.toml version mismatch vs teachinghub.__version__ ({expected_version})"
    )

    expected_demo = _snapshot_tree(DEMO_SRC, ignore_pycache=False)
    assert len(expected_demo) == 21, f"expected 21 demo template files, found {len(expected_demo)}"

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

        # Inspect wheel contents: all 21 demo assets byte-exact, full offline licenses/notices, no repo-only dirs.
        demo_prefix = "teachinghub/_demo_workspace/"
        found_demo: dict[str, str] = {}
        forbidden_prefixes = ("tests/", "docs/", "scripts/", "assets/")
        expected_license_relpaths = (
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "LICENSES/OFL-1.1.txt",
        )
        with zipfile.ZipFile(whl, "r") as zf:
            names = zf.namelist()
            for name in names:
                if name.startswith(forbidden_prefixes):
                    raise AssertionError(f"wheel unexpectedly contains non-package entry: {name}")
                if name.endswith("/classic.html") or name == "classic.html":
                    raise AssertionError(f"wheel unexpectedly contains retired classic.html: {name}")
                if name.startswith(demo_prefix) and not name.endswith("/"):
                    rel = name[len(demo_prefix) :]
                    found_demo[rel] = _sha256_bytes(zf.read(name))

            dist_info_dirs = sorted({n.split("/", 1)[0] for n in names if ".dist-info/" in n})
            assert len(dist_info_dirs) == 1, f"expected 1 dist-info directory in wheel, found {dist_info_dirs}"
            dist_info = dist_info_dirs[0]

            meta_text = zf.read(f"{dist_info}/METADATA").decode("utf-8")
            assert f"Version: {expected_version}" in meta_text.splitlines(), (
                f"wheel METADATA missing Version: {expected_version}"
            )
            assert "License-Expression: MIT AND OFL-1.1" in meta_text, "wheel METADATA missing MIT AND OFL-1.1"
            for rel_lic in expected_license_relpaths:
                assert f"License-File: {rel_lic}" in meta_text, f"wheel METADATA missing License-File: {rel_lic}"
                whl_lic_path = f"{dist_info}/licenses/{rel_lic}"
                assert whl_lic_path in names, f"wheel missing offline license file: {whl_lic_path}"
                whl_bytes = zf.read(whl_lic_path)
                repo_bytes = (REPO_ROOT / rel_lic).read_bytes()
                assert whl_bytes == repo_bytes, f"wheel {whl_lic_path} diverges from repo {rel_lic}"

            notices_text = zf.read(f"{dist_info}/licenses/THIRD_PARTY_NOTICES.md").decode("utf-8")
            ofl_text = zf.read(f"{dist_info}/licenses/LICENSES/OFL-1.1.txt").decode("utf-8")
            for required_token in (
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
                "PERMISSION & CONDITIONS",
                "TERMINATION",
                "DISCLAIMER",
                "Permission is hereby granted, free of charge",
            ):
                assert required_token in notices_text, f"wheel THIRD_PARTY_NOTICES.md missing: {required_token}"
            for required_ofl in (
                "Copyright (c) 2009-2010, Design Science, Inc.",
                "Copyright (c) 2014-2018 Khan Academy",
                "KaTeX_AMS",
                "SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007",
                "PERMISSION & CONDITIONS",
                "TERMINATION",
                "DISCLAIMER",
            ):
                assert required_ofl in ofl_text, f"wheel LICENSES/OFL-1.1.txt missing: {required_ofl}"
        if found_demo != expected_demo:
            missing = sorted(set(expected_demo) - set(found_demo))
            extra = sorted(set(found_demo) - set(expected_demo))
            diff = sorted(k for k in set(expected_demo) & set(found_demo) if expected_demo[k] != found_demo[k])
            raise AssertionError(
                f"wheel demo resources mismatch (missing={missing}, extra={extra}, diff={diff})"
            )

        # Install the wheel strictly offline without index or cache.
        clean_env = dict(os.environ)
        clean_env.pop("PYTHONPATH", None)
        wheel_offline_env = dict(clean_env)
        wheel_offline_env.update({"PIP_NO_INDEX": "1", "PIP_NO_CACHE_DIR": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
        subprocess.run(
            [str(vpy), "-m", "pip", "-q", "install", "--no-index", "--no-cache-dir", "--no-deps", str(whl)],
            cwd=str(outside_dir),
            env=wheel_offline_env,
            check=True,
        )
        elapsed = _verify_installed_demo(
            vpy=vpy,
            vcli=vcli,
            venv_dir=venv_dir,
            outside_dir=outside_dir,
            clean_env=clean_env,
            expected_license_relpaths=expected_license_relpaths,
            label="wheel",
        )

        # Prepare a local build-backend wheelhouse upfront (explicitly scoped local dependency dir).
        wheelhouse_dir = tmp_root / "build_wheelhouse"
        sdist_build_venv = tmp_root / "venv_sdist_build"
        sdist_venv = tmp_root / "venv_sdist"
        sdist_dist = tmp_root / "sdist_dist"
        wheelhouse_dir.mkdir()
        sdist_dist.mkdir()
        subprocess.run([sys.executable, "-m", "venv", str(sdist_build_venv)], check=True)
        sb_py = _venv_exe(sdist_build_venv, "python")
        proc_dl = subprocess.run(
            [
                str(sb_py),
                "-m",
                "pip",
                "-q",
                "download",
                "--dest",
                str(wheelhouse_dir),
                "--only-binary=:all:",
                "setuptools>=77.0",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_dl.returncode != 0:
            raise RuntimeError(
                f"build wheelhouse download failed: {proc_dl.stderr.strip() or proc_dl.stdout.strip()}"
            )
        staged_build_wheels = sorted(p.name for p in wheelhouse_dir.glob("*.whl"))
        assert any(w.startswith("setuptools-") for w in staged_build_wheels), (
            f"expected setuptools wheel in local wheelhouse, found {staged_build_wheels}"
        )

        offline_sdist_env = dict(clean_env)
        offline_sdist_env.update(
            {
                "PIP_NO_INDEX": "1",
                "PIP_NO_CACHE_DIR": "1",
                "PIP_FIND_LINKS": str(wheelhouse_dir),
                "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            }
        )
        proc_st = subprocess.run(
            [
                str(sb_py),
                "-m",
                "pip",
                "-q",
                "install",
                "--no-index",
                "--no-cache-dir",
                "--find-links",
                str(wheelhouse_dir),
                "setuptools>=77.0",
            ],
            env=offline_sdist_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_st.returncode != 0:
            raise RuntimeError(
                f"offline setuptools install for sdist build failed: {proc_st.stderr.strip() or proc_st.stdout.strip()}"
            )
        proc_sd = subprocess.run(
            [
                str(sb_py),
                "-B",
                "-c",
                "import sys; from setuptools import build_meta; print(build_meta.build_sdist(sys.argv[1]))",
                str(sdist_dist),
            ],
            cwd=str(src_copy),
            env=offline_sdist_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_sd.returncode != 0:
            raise RuntimeError(f"build_sdist failed: {proc_sd.stderr.strip() or proc_sd.stdout.strip()}")
        sdists = sorted(sdist_dist.glob("*.tar.gz"))
        assert len(sdists) == 1, f"expected 1 sdist tarball, found {sdists}"
        sdist_path = sdists[0]
        with tarfile.open(sdist_path, "r:gz") as tf:
            members = {m.name: m for m in tf.getmembers() if m.isfile()}
            top_prefix = sorted({n.split("/", 1)[0] for n in members})[0] + "/"
            assert not any(n.endswith("/classic.html") for n in members), "sdist unexpectedly contains classic.html"
            pkg_info_raw = tf.extractfile(members[f"{top_prefix}PKG-INFO"]).read().decode("utf-8")
            assert f"Version: {expected_version}" in pkg_info_raw.splitlines(), (
                f"sdist PKG-INFO missing Version: {expected_version}"
            )
            assert "License-Expression: MIT AND OFL-1.1" in pkg_info_raw
            for rel_lic in expected_license_relpaths:
                key = f"{top_prefix}{rel_lic}"
                assert key in members, f"sdist missing {rel_lic}"
                assert tf.extractfile(members[key]).read() == (REPO_ROOT / rel_lic).read_bytes()
            sdist_demo: dict[str, str] = {}
            sdist_demo_prefix = f"{top_prefix}examples/demo-workspace/"
            for name, mem in members.items():
                if name.startswith(sdist_demo_prefix):
                    rel = name[len(sdist_demo_prefix) :]
                    sdist_demo[rel] = _sha256_bytes(tf.extractfile(mem).read())
            assert sdist_demo == expected_demo, "sdist demo workspace files mismatch"

        # Install the actual .tar.gz sdist directly inside a fresh out-of-repo venv
        # with index & cache strictly disabled and build deps restricted to wheelhouse_dir.
        subprocess.run([sys.executable, "-m", "venv", str(sdist_venv)], check=True)
        sv_py = _venv_exe(sdist_venv, "python")
        sv_cli = _venv_exe(sdist_venv, "teachinghub")
        proc_si = subprocess.run(
            [
                str(sv_py),
                "-m",
                "pip",
                "-q",
                "install",
                "--no-index",
                "--no-cache-dir",
                "--find-links",
                str(wheelhouse_dir),
                "--no-deps",
                str(sdist_path),
            ],
            cwd=str(outside_dir),
            env=offline_sdist_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_si.returncode != 0:
            raise RuntimeError(
                f"offline direct sdist install failed ({proc_si.returncode}): "
                f"{proc_si.stderr.strip() or proc_si.stdout.strip()}"
            )
        sdist_elapsed = _verify_installed_demo(
            vpy=sv_py,
            vcli=sv_cli,
            venv_dir=sdist_venv,
            outside_dir=outside_dir,
            clean_env=clean_env,
            expected_license_relpaths=expected_license_relpaths,
            label="sdist",
        )

        print(
            json.dumps(
                {
                    "ok": True,
                    "wheel": whl.name,
                    "sdist": sdist_path.name,
                    "demo_assets_verified": len(found_demo),
                    "wheel_licenses_verified": list(expected_license_relpaths),
                    "sdist_verified": True,
                    "sdist_offline_direct_install": True,
                    "sdist_build_wheelhouse": staged_build_wheels,
                    "startup_seconds": round(elapsed, 3),
                    "sdist_startup_seconds": round(sdist_elapsed, 3),
                    "installed_pkg_dir_unchanged": True,
                    "out_of_repo_import_verified": True,
                }
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
