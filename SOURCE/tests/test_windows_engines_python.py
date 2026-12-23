"""PYTHON native Windows engine regressions (7 Python venv engines + gosec + nuclei)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from security_scanner import platform_support
from security_scanner import registry
from security_scanner.adapters import ADAPTERS
from security_scanner.adapters.base import SCANNER_HOME
from security_scanner.models import ProjectProfile
from security_scanner.registry import data_path, engine_path, engine_version

PYTHON_PYTHON_IDS = ["bandit", "pip_audit", "flawfinder", "semgrep", "checkov", "sslyze", "wapiti"]
PYTHON_NATIVE_IDS = ["gosec", "nuclei"]
PYTHON_IDS = PYTHON_PYTHON_IDS + PYTHON_NATIVE_IDS
PYTHON_STATIC_IDS = ["bandit", "pip_audit", "flawfinder", "semgrep", "checkov", "gosec"]
VERSIONS = {"bandit": "1.9.4", "pip_audit": "2.10.1", "flawfinder": "2.0.20", "semgrep": "1.190.0",
            "checkov": "3.4.15", "sslyze": "7.0.1", "wapiti": "3.3.8", "gosec": "2.30.0", "nuclei": "3.11.1"}
EXPECTED_COUNTS = {"bandit": 4, "pip_audit": 8, "flawfinder": 1, "semgrep": 1, "checkov": 5, "gosec": 2}

WORKSPACE = Path(__file__).resolve().parents[2]
FINDING_FIXTURE = WORKSPACE / "fixtures" / "python" / "finding-project"
CLEAN_FIXTURE = WORKSPACE / "fixtures" / "python" / "clean-project"


def _missing() -> list[str]:
    return [eid for eid in PYTHON_IDS if not engine_path(eid, SCANNER_HOME).is_file()]


def _profile(path: Path, target_url: str | None = None) -> ProjectProfile:
    return ProjectProfile(
        source=str(path), workspace_path=str(path),
        languages=["python", "go", "c", "cpp", "shell", "dockerfile", "javascript", "yaml"],
        frameworks=["github-actions"], has_lockfiles=True, target_url=target_url,
        selected_tools=list(PYTHON_STATIC_IDS), skipped_tools={},
    )


def _run_static(root: Path, tmp_path: Path, ids: list[str] | None = None) -> dict[str, tuple]:
    ids = ids or PYTHON_STATIC_IDS
    out = {}
    for eid in ids:
        raw = tmp_path / eid
        raw.mkdir(parents=True, exist_ok=True)
        out[eid] = ADAPTERS[eid].run(_profile(root), raw, timeout_scale=1.0)
    return out


def test_python_installed_versions_and_scope():
    if _missing():
        pytest.skip("PYTHON engines not installed in this test root: " + ", ".join(_missing()))
    for eid, version in VERSIONS.items():
        assert engine_version(eid, SCANNER_HOME) == version, eid
        ok, reported = ADAPTERS[eid].is_available()
        assert ok and reported == version, (eid, ok, reported)
    assert engine_version("zap", SCANNER_HOME) == "2.17.1"
    assert engine_version("retire", SCANNER_HOME) == "6.1.3"
    installed = [eid for eid in registry.REGISTRY if engine_path(eid, SCANNER_HOME).is_file()]
    assert len(installed) == 21, sorted(installed)


def test_python_python_engines_use_isolated_python313_venvs():
    if _missing():
        pytest.skip("PYTHON engines not installed in this test root")
    for eid in PYTHON_PYTHON_IDS:
        gen = registry.active_generation(eid, SCANNER_HOME)
        assert gen is not None, eid
        manifest = json.loads((gen / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["kind"] == "python", eid
        assert manifest["entry"].startswith("venv/Scripts/") and manifest["entry"].endswith(".exe"), manifest["entry"]
        assert manifest["runtime_version"] == "3.13.17"
        venv_py = gen / "venv" / "Scripts" / "python.exe"
        assert venv_py.is_file(), eid
        cfg = (gen / "venv" / "pyvenv.cfg").read_text(encoding="utf-8")
        assert "python313" in cfg and "3.13.17" in cfg, (eid, cfg[:200])
        assert (gen / manifest["entry"]).is_file(), eid


def test_python_native_engines_and_go_runtime():
    if _missing():
        pytest.skip("PYTHON engines not installed in this test root")
    for eid in PYTHON_NATIVE_IDS:
        gen = registry.active_generation(eid, SCANNER_HOME)
        assert gen is not None
        manifest = json.loads((gen / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["kind"] == "native" and manifest["entry"] == f"{eid}.exe"
        assert engine_path(eid, SCANNER_HOME).is_file()
    go = ADAPTERS["gosec"]._go_bin_dir() / "go.exe"
    assert go.is_file()
    assert ADAPTERS["gosec"].is_available()[0] is True


def test_python_security_data_layout_and_pip_audit_snapshot_validator():
    if _missing():
        pytest.skip("PYTHON engines not installed in this test root")
    semgrep_rules = data_path("semgrep", "rules/semgrep", SCANNER_HOME)
    assert semgrep_rules.is_dir() and len(list(semgrep_rules.glob("*.yaml"))) == 13
    nuclei_tpl = data_path("nuclei", "nuclei-templates-safe", SCANNER_HOME)
    assert any(nuclei_tpl.glob("*local-safe.yaml"))
    cache = data_path("pip_audit", "db/pip-audit-pypi", SCANNER_HOME)
    manifest = json.loads((cache / "manifest.json").read_text(encoding="utf-8"))
    assert "requests==2.25.1" in manifest["entries"] and "idna==3.22" in manifest["entries"]
    python_exe = engine_path("pip_audit", SCANNER_HOME).with_name("python.exe")
    validator = Path(__file__).resolve().parents[1] / "src" / "security_scanner" / "adapters" / "pip_audit_offline.py"
    proc = subprocess.run([str(python_exe), "-I", "-X", "utf8", str(validator), "--validate", str(cache)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    assert proc.returncode == 0, proc.stderr[-500:]


def test_python_real_static_engines_on_finding_fixture(tmp_path):
    if _missing() or not FINDING_FIXTURE.is_dir():
        pytest.skip("PYTHON engines/fixture not present in this test root")
    if not (data_path("pip_audit", "db/pip-audit-pypi", SCANNER_HOME) / "manifest.json").is_file():
        pytest.skip("pip-audit offline snapshot not present in this test root")
    results = _run_static(FINDING_FIXTURE, tmp_path)
    for eid, (run, findings) in results.items():
        assert run.status.value == "PASS", (eid, run.status.value, run.reason)
        assert len(findings) == EXPECTED_COUNTS[eid], (eid, len(findings), run.reason)
        assert run.version == VERSIONS[eid], (eid, run.version)
        assert all(f.tool == eid and f.rule_id for f in findings), eid


def test_python_real_static_engines_on_clean_fixture(tmp_path):
    if _missing() or not CLEAN_FIXTURE.is_dir():
        pytest.skip("PYTHON engines/fixture not present in this test root")
    results = _run_static(CLEAN_FIXTURE, tmp_path)
    for eid, (run, findings) in results.items():
        assert run.status.value == "PASS", (eid, run.status.value, run.reason)
        assert len(findings) == 0, (eid, len(findings))


def test_python_real_static_engines_unicode_and_spaces(tmp_path):
    if _missing() or not FINDING_FIXTURE.is_dir():
        pytest.skip("PYTHON engines/fixture not present in this test root")
    target = tmp_path / "PYTHON Unicode Test ığüşöç" / "bulgu projesi"
    shutil.copytree(FINDING_FIXTURE, target)
    results = _run_static(target, tmp_path / "raw")
    for eid, (run, findings) in results.items():
        assert run.status.value == "PASS", (eid, run.status.value, run.reason)
        assert len(findings) == EXPECTED_COUNTS[eid], (eid, len(findings), run.reason)


def test_python_target_engines_skip_without_target_url(tmp_path):
    if _missing():
        pytest.skip("PYTHON engines not installed in this test root")
    profile = _profile(CLEAN_FIXTURE, target_url=None)
    for eid in ("wapiti", "nuclei", "sslyze"):
        raw = tmp_path / eid
        raw.mkdir()
        run, findings = ADAPTERS[eid].run(profile, raw, timeout_scale=1.0)
        assert run.status.value == "SKIPPED" and findings == [], (eid, run.status.value, run.reason)
