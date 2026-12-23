"""BASIC native Windows engine registry/pointer and real engine regressions."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

from security_scanner import platform_support
from security_scanner import registry
from security_scanner.adapters import ADAPTERS
from security_scanner.adapters.base import SCANNER_HOME
from security_scanner.models import ProjectProfile
from security_scanner.registry import data_path, engine_path, engine_version

BASIC_IDS = ["gitleaks", "trivy", "osv", "syft", "zizmor", "hadolint", "shellcheck", "cppcheck", "actionlint"]
WORKSPACE = Path(__file__).resolve().parents[2]
FINDING_FIXTURE = WORKSPACE / "fixtures" / "basic" / "finding-project"


def _gen(home: Path, engine: str, version: str = "1.2.3") -> tuple[Path, str]:
    directory = home / "managed" / engine
    name = f"{version}-basic-test"
    gen = directory / name
    gen.mkdir(parents=True, exist_ok=True)
    (gen / f"{engine}.exe").write_bytes(b"MZ-test")
    (gen / "manifest.json").write_text(json.dumps({"id": engine, "version": version, "entry": f"{engine}.exe"}), encoding="utf-8")
    return directory, name


def test_pointer_generation_uses_json_without_symlink(tmp_path):
    home = tmp_path / "engines"
    directory, name = _gen(home, "gitleaks", "8.30.1")
    platform_support.write_pointer(directory, "active.json", name, version="8.30.1")
    assert not (directory / "active").exists()
    assert registry.active_generation("gitleaks", home) == (directory / name).resolve()
    assert engine_path("gitleaks", home) == (directory / name / "gitleaks.exe")
    assert engine_version("gitleaks", home) == "8.30.1"


def test_pointer_rejects_traversal_and_missing_manifest(tmp_path):
    directory = tmp_path / "engines" / "managed" / "gitleaks"
    directory.mkdir(parents=True)
    for bad in ("../outside", "a/b", "a\\b", "..", ""):
        (directory / "active.json").write_text(json.dumps({"generation": bad}), encoding="utf-8")
        assert platform_support.pointer_generation(directory, "active.json") is None
    (directory / "active.json").write_text(json.dumps({"generation": "missing-gen"}), encoding="utf-8")
    assert registry.active_generation("gitleaks", directory.parent.parent) is None


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows data-path mapping")
def test_security_data_path_maps_to_security_data_root(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_SCANNER_HOME", str(tmp_path))
    monkeypatch.delenv("SECURITY_SCANNER_SECURITY_DATA", raising=False)
    home = tmp_path / "engines"
    monkeypatch.setattr(registry, "HOME", home)
    assert data_path("trivy", "db/trivy", home) == tmp_path / "security-data" / "trivy" / "db" / "trivy"
    assert data_path("osv", "db/osv", home) == tmp_path / "security-data" / "osv" / "db" / "osv"
    # Custom/foreign homes (used by tests and rollback fixtures) keep the legacy relative layout.
    assert data_path("trivy", "db/trivy", tmp_path / "custom-home") == tmp_path / "custom-home" / "db" / "trivy"


def test_data_pointer_overrides_security_data_root(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_SCANNER_HOME", str(tmp_path))
    home = tmp_path / "engines"
    directory = home / "managed" / "trivy"
    gen = directory / "data-gen"
    (gen / "payload").mkdir(parents=True)
    (gen / "manifest.json").write_text(json.dumps({"id": "trivy", "kind": "data"}), encoding="utf-8")
    platform_support.write_pointer(directory, "data-active.json", "data-gen")
    assert data_path("trivy", "db/trivy", home) == gen / "payload"


def test_security_data_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_SCANNER_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("SECURITY_SCANNER_SECURITY_DATA", str(tmp_path / "custom-security"))
    assert platform_support.security_data_root() == (tmp_path / "custom-security").resolve()


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows 8.3 short path")
def test_short_path_keeps_legacy_tool_paths_ascii(tmp_path):
    target = tmp_path / "Profil ığüşöç" / "araç.exe"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ")
    short = platform_support.windows_short_path(target)
    assert Path(short).exists()
    assert short == str(target) or short.isascii()


def test_installer_archive_member_validation():
    script = WORKSPACE / "scripts" / "basic_install_engines.py"
    spec = importlib.util.spec_from_file_location("basic_install_engines", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    seen: set[str] = set()
    module._safe_member("bin/tool.exe", seen)
    for bad in ("../escape.exe", "/abs.exe", "C:/drive.exe", "a\\b.exe", "CON", "docs/CON.txt", "dir/file. ", "a//b"):
        with pytest.raises(ValueError):
            module._safe_member(bad, set())


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows engine installation")
def test_basic_nine_engines_are_reported_installed():
    missing = [eid for eid in BASIC_IDS if not engine_path(eid, SCANNER_HOME).is_file()]
    if missing:
        pytest.skip("BASIC engines not installed in this test root: " + ", ".join(missing))
    for eid in BASIC_IDS:
        expected = registry.ACCEPTED_RELEASES[eid]
        assert engine_version(eid, SCANNER_HOME) == expected, eid
        ok, version = ADAPTERS[eid].is_available()
        assert ok and version == expected, (eid, ok, version)
    # PYTHON/NODE complete the roster (20 installed total) and v1.1.0 adds
    # foxguard 0.15.0 (21 installed total).
    others = [eid for eid in registry.REGISTRY if eid not in BASIC_IDS]
    assert len(others) == 12
    assert all(engine_path(eid, SCANNER_HOME).is_file() for eid in ("zap", "retire", "foxguard"))
    assert len([eid for eid in registry.REGISTRY if engine_path(eid, SCANNER_HOME).is_file()]) == 21


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows real-engine acceptance")
def test_basic_real_engines_run_on_finding_fixture(tmp_path):
    if not FINDING_FIXTURE.is_dir():
        pytest.skip("BASIC finding fixture not present")
    missing = [eid for eid in BASIC_IDS if not engine_path(eid, SCANNER_HOME).is_file()]
    if missing:
        pytest.skip("BASIC engines not installed in this test root: " + ", ".join(missing))
    if not data_path("trivy", "db/trivy", SCANNER_HOME).joinpath("db", "trivy.db").is_file():
        pytest.skip("Trivy offline DB not present in this test root")
    if not data_path("osv", "db/osv", SCANNER_HOME).joinpath("manifest.json").is_file():
        pytest.skip("OSV offline snapshot not present in this test root")
    profile = ProjectProfile(
        source=str(FINDING_FIXTURE), workspace_path=str(FINDING_FIXTURE),
        languages=["python", "javascript", "c", "shell", "dockerfile"],
        frameworks=["github-actions"], has_lockfiles=True, target_url=None,
        selected_tools=BASIC_IDS, skipped_tools={},
    )
    expected_min = {"gitleaks": 1, "trivy": 1, "osv": 1, "syft": 0, "zizmor": 1, "hadolint": 1, "shellcheck": 1, "cppcheck": 1, "actionlint": 1}
    for eid in BASIC_IDS:
        raw_dir = tmp_path / eid
        raw_dir.mkdir()
        run, findings = ADAPTERS[eid].run(profile, raw_dir, timeout_scale=1.0)
        assert run.status.value == "PASS", (eid, run.status.value, run.reason)
        assert len(findings) >= expected_min[eid], (eid, len(findings), run.reason)
        assert run.version == registry.ACCEPTED_RELEASES[eid], (eid, run.version)
        if eid == "syft":
            assert "SBOM components" in run.reason and (raw_dir / "sbom.json").is_file()
        else:
            assert any(f.tool == eid for f in findings), eid
            assert all(f.rule_id for f in findings), eid
