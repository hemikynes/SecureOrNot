"""LONGPATH regressions: long/Unicode paths, packaging hygiene and license/release assets."""
from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path

import pytest

from security_scanner import platform_support
from security_scanner.adapters.bandit_adapter import BanditAdapter
from security_scanner.detector import detect_project, prepare_workspace
from security_scanner.orchestrator import ScanOrchestrator

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "SOURCE"
PACKAGING = ROOT / "packaging"
STAGING = ROOT / "dist" / "staging" / "SecureOrNot"


def _write_long(path: Path, data: str | bytes) -> None:
    target = platform_support.to_long_path(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if isinstance(data, bytes):
        with open(target, "wb") as handle:
            handle.write(data)
    else:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(data)


def _rmtree_long(root: Path) -> None:
    target = platform_support.to_long_path(root)
    if not os.path.exists(target):
        return
    for directory, dirs, files in os.walk(target, topdown=False):
        for name in files:
            try:
                os.chmod(os.path.join(directory, name), stat.S_IWRITE)
            except OSError:
                pass
            try:
                os.unlink(os.path.join(directory, name))
            except OSError:
                pass
        for name in dirs:
            try:
                os.rmdir(os.path.join(directory, name))
            except OSError:
                pass
    try:
        os.rmdir(target)
    except OSError:
        pass


def _make_long_project(tmp_path: Path):
    root = tmp_path / "Proje Türkçe ığüşöç"
    parts = ["çok uzun klasör seviyesi %02d" % i for i in range(1, 8)]
    deep = root.joinpath(*parts)
    src = deep / "src"
    _write_long(
        src / "güvenlik açığı.py",
        "import pickle, subprocess\n"
        "def run(command, data):\n"
        "    subprocess.call(command, shell=True)\n"
        "    pickle.loads(data)\n"
        "    return eval(data)\n",
    )
    _write_long(deep / "requirements.txt", "requests==2.19.0\n")
    _write_long(deep / "Dockerfile", "FROM alpine:3.18\nUSER root\nRUN apt-get update\n")
    _write_long(deep / "app.sh", "#!/bin/bash\necho $UNQUOTED\n")
    _write_long(root / "go-app" / "go.mod", "module example.com/longpath\n\ngo 1.21\n")
    _write_long(root / "go-app" / "main.go", "package main\nfunc main() {}\n")
    _write_long(root / ".github" / "workflows" / "ci.yml", "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
    assert len(str(src / "güvenlik açığı.py")) > 260
    return root, deep, src


def test_longpath_long_path_unicode_project_detection_and_scan(tmp_path):
    root, deep, src = _make_long_project(tmp_path)
    try:
        assert platform_support.tree_needs_long_path(root) is True
        assert platform_support.fs_dir_path(root).startswith("\\\\?\\")
        logical = platform_support.to_long_path(root)
        assert logical.startswith("\\\\?\\")
        assert platform_support.strip_long_path(logical) == str(root.resolve()) or platform_support.strip_long_path(logical).lower() == str(root).lower()
        assert platform_support.strip_long_path("//?/C:/Users/x") == "C:/Users/x"
        assert platform_support.strip_long_path("\\\\?\\C:\\Users\\x") == "C:\\Users\\x"
        assert platform_support.tree_needs_long_path(tmp_path / "kısa") is False

        files, total = platform_support.directory_file_stats(root)
        assert files >= 7 and total > 100

        ws = prepare_workspace(str(root), tmp_path / "workspaces")
        profile = detect_project(str(root), ws)
        assert {"python", "dockerfile", "shell", "go"}.issubset(set(profile.languages))
        assert profile.has_docker is True and profile.has_lockfiles is True
        assert "github-actions" in profile.frameworks
        assert "bandit" in profile.selected_tools and "trivy" in profile.selected_tools

        adapter = BanditAdapter()
        ok, _version = adapter.is_available()
        if not ok:
            pytest.skip("bandit engine is not installed in this test environment")
        raw = tmp_path / "raw-bandit"
        raw.mkdir()
        run, findings = adapter.run(profile, raw)
        assert run.status.value == "PASS", (run.status, run.reason)
        assert len(findings) >= 2
        assert all(f.file_path and not f.file_path.startswith("\\\\?\\") for f in findings)

        data_root = tmp_path / "orch-data"
        orchestrator = ScanOrchestrator(data_root)
        scan = orchestrator.run_scan(
            source=str(root),
            scan_id="scan-longpath-long-unit",
            scan_profile="custom",
            tools_override=["bandit"],
            lang="tr",
        )
        assert scan.get("status") == "COMPLETED", (scan.get("status"), scan.get("tool_runs"))
        summary = scan.get("summary", {})
        assert summary.get("total_findings", 0) >= 2
        assert summary.get("coverage", {}).get("files_count", 0) >= 7
        assert (data_root / "reports" / "scan-longpath-long-unit.json").is_file()
        assert (data_root / "reports" / "scan-longpath-long-unit.html").is_file()
        assert all(not str(f.get("file_path") or "").startswith(("\\\\?\\", "//?/")) for f in scan.get("findings", []))
    finally:
        _rmtree_long(root)


def test_longpath_license_inventory_and_release_notes_assets():
    inventory = PACKAGING / "LICENSE_INVENTORY.md"
    notes = PACKAGING / "RELEASE_NOTES_v1.0.0.md"
    notices = PACKAGING / "THIRD_PARTY_NOTICES.txt"
    license_file = SOURCE / "LICENSE"
    for path in (inventory, notes, notices, license_file):
        assert path.is_file() and path.stat().st_size > 100, path
    inv = inventory.read_text(encoding="utf-8")
    for runtime in ("CPython", "3.14.11", "3.13.17", "Node.js", "26.15.1", "Temurin", "21.0.13.1+2", "WeasyPrint", "70.0"):
        assert runtime in inv, runtime
    for engine in (
        "gitleaks", "trivy", "bandit", "semgrep", "wapiti", "zap", "pip-audit", "nuclei", "osv",
        "syft", "zizmor", "hadolint", "shellcheck", "retire", "checkov", "actionlint", "cppcheck",
        "sslyze", "flawfinder", "gosec",
    ):
        assert engine.lower() in inv.lower(), engine
    for category in ("MIT", "Apache-2.0", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "AGPL-3.0", "MPL-1.1", "BSD-3-Clause", "pywebview", "WeasyPrint"):
        assert category in inv, category
    rel = notes.read_text(encoding="utf-8")
    for needle in ("Authenticode", "Inno Setup", "Non-commercial", "WebView2", "unins000.exe", "LICENSE_INVENTORY.md"):
        assert needle in rel, needle
    notice_text = notices.read_text(encoding="utf-8")
    assert "pywebview 6.2.1" in notice_text and "WeasyPrint 70.0" in notice_text


def test_longpath_packaging_hygiene_and_no_bridge_reference():
    forbidden_bridge = "8188"
    app_files = [
        *(SOURCE / "src" / "security_scanner").glob("*.py"),
        *(SOURCE / "src" / "security_scanner" / "adapters").glob("*.py"),
        ROOT / "scripts" / "desktop_app.py",
        *(PACKAGING.glob("*.ps1")),
        *(PACKAGING.glob("*.iss")),
        *(PACKAGING.glob("*.spec")),
    ]
    for path in app_files:
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert forbidden_bridge not in text, f"forbidden 8188 bridge reference in shipped app file: {path}"

    if not STAGING.is_dir():
        pytest.skip("staging package has not been built in this workspace")
    assert (STAGING / "LICENSE").is_file()
    assert (STAGING / "THIRD_PARTY_NOTICES.txt").is_file()
    assert (STAGING / "LICENSE_INVENTORY.md").is_file()
    bad_dirs = {"__pycache__", ".git"}
    bad_suffixes = {".pyc", ".pyo", ".log"}
    found = []
    for directory, dirs, files in os.walk(platform_support.to_long_path(STAGING)):
        for name in list(dirs):
            if name in bad_dirs:
                found.append(str(Path(directory) / name))
                dirs.remove(name)
        for name in files:
            low = name.lower()
            path = Path(directory) / name
            if (
                low in {".env", "scanner.db"}
                or low.startswith(".env.")
                or Path(name).suffix.lower() in bad_suffixes
                or low.startswith("scan-") and low.endswith((".json", ".html", ".pdf"))
            ):
                found.append(str(path))
    assert found == [], found[:20]
