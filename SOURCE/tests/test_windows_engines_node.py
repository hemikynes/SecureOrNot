"""NODE native Windows engine regressions: Retire.js 6.1.3 + OWASP ZAP 2.17.1.

The final two engines completed the 20-engine Windows parity roster; v1.1.0
adds Foxguard 0.15.0 as the 21st native engine.  Private
Node.js and Temurin JRE runtimes live under ``runtime/`` and are never added
to the system PATH.  ZAP tests only use a loopback HTTP fixture in passive mode.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from security_scanner import platform_support
from security_scanner import registry
from security_scanner.adapters import ADAPTERS
from security_scanner.adapters.base import SCANNER_HOME
from security_scanner.models import ProjectProfile
from security_scanner.registry import active_generation, engine_path, engine_version

NODE_IDS = ["retire", "zap"]
WORKSPACE = Path(__file__).resolve().parents[2]
RUNTIME = WORKSPACE / "runtime"
FINDING_FIXTURE = WORKSPACE / "fixtures" / "node" / "finding-project"
CLEAN_FIXTURE = WORKSPACE / "fixtures" / "node" / "clean-project"


def _missing() -> list[str]:
    return [eid for eid in NODE_IDS if not engine_path(eid, SCANNER_HOME).is_file()]


def _profile(path: Path, target_url: str | None = None, languages: list[str] | None = None) -> ProjectProfile:
    return ProjectProfile(
        source=str(path), workspace_path=str(path),
        languages=languages or ["javascript"], frameworks=[], has_lockfiles=False,
        target_url=target_url, selected_tools=list(NODE_IDS), skipped_tools={},
    )


def test_node_engines_complete_20_of_20_inventory():
    if _missing():
        pytest.skip("NODE engines not installed in this test root: " + ", ".join(_missing()))
    assert platform_support.IS_WINDOWS, "NODE runtime layout requires Windows"
    assert engine_version("retire", SCANNER_HOME) == "6.1.3"
    assert engine_version("zap", SCANNER_HOME) == "2.17.1"
    assert registry.ACCEPTED_RELEASES["retire"] == "6.1.3"
    assert registry.REGISTRY["zap"].version == "2.17.1"
    for eid, version in (("retire", "6.1.3"), ("zap", "2.17.1")):
        ok, reported = ADAPTERS[eid].is_available()
        assert ok and reported == version, (eid, ok, reported)
    installed = sorted(eid for eid in registry.REGISTRY if engine_path(eid, SCANNER_HOME).is_file())
    assert len(installed) == 21, installed
    assert set(installed) == set(registry.REGISTRY), set(registry.REGISTRY) - set(installed)


def test_node_private_node_and_jre_runtimes():
    if _missing():
        pytest.skip("NODE engines not installed in this test root")
    node_exe = RUNTIME / "node" / "node.exe"
    java_exe = RUNTIME / "jre" / "bin" / "java.exe"
    assert node_exe.is_file(), node_exe
    assert java_exe.is_file(), java_exe
    node = subprocess.run([str(node_exe), "--version"], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert node.returncode == 0 and node.stdout.strip().startswith("v"), node.stderr[:200]
    java = subprocess.run([str(java_exe), "-version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert java.returncode == 0 and "21.0.13" in (java.stderr + java.stdout), (java.stderr + java.stdout)[:200]
    assert platform_support.runtime_dir("node") == RUNTIME / "node"
    assert platform_support.runtime_dir("jre") == RUNTIME / "jre"


def test_node_engine_generations_and_manifests():
    if _missing():
        pytest.skip("NODE engines not installed in this test root")
    retire_gen = active_generation("retire", SCANNER_HOME)
    zap_gen = active_generation("zap", SCANNER_HOME)
    assert retire_gen is not None and zap_gen is not None
    retire = json.loads((retire_gen / "manifest.json").read_text(encoding="utf-8"))
    assert retire["version"] == "6.1.3" and retire["kind"] == "node"
    assert (retire_gen / "retire.cmd").is_file()
    assert (retire_gen / retire["cli"]).is_file()
    assert (retire_gen / "jsrepository.json").is_file()
    zap = json.loads((zap_gen / "manifest.json").read_text(encoding="utf-8"))
    assert zap["version"] == "2.17.1" and zap["kind"] == "java"
    assert (zap_gen / zap["jar"]).is_file()
    assert (zap_gen / zap["entry"]).is_file()


def test_node_retire_real_finding_clean_unicode_and_error(tmp_path):
    if _missing():
        pytest.skip("NODE engines not installed in this test root")
    if not FINDING_FIXTURE.is_dir() or not CLEAN_FIXTURE.is_dir():
        pytest.skip("NODE Retire fixtures not present in this test root")
    raw = tmp_path / "retire-finding"
    raw.mkdir()
    run, findings = ADAPTERS["retire"].run(_profile(FINDING_FIXTURE), raw)
    assert run.status.value == "PASS", (run.status.value, run.reason)
    assert run.version == "6.1.3"
    assert len(findings) == 6, sorted(f.rule_id for f in findings)
    assert all(f.tool == "retire" and f.rule_id for f in findings)
    assert any(f.rule_id == "CVE-2019-11358" for f in findings)

    raw_clean = tmp_path / "retire-clean"
    raw_clean.mkdir()
    run_clean, findings_clean = ADAPTERS["retire"].run(_profile(CLEAN_FIXTURE), raw_clean)
    assert run_clean.status.value == "PASS" and findings_clean == [], (run_clean.status.value, run_clean.reason)

    unicode_target = tmp_path / "NODE Unicode Test ığüşöç" / "bulgu projesi"
    shutil.copytree(FINDING_FIXTURE, unicode_target)
    raw_unicode = tmp_path / "retire-unicode"
    raw_unicode.mkdir()
    run_unicode, findings_unicode = ADAPTERS["retire"].run(_profile(unicode_target), raw_unicode)
    assert run_unicode.status.value == "PASS", (run_unicode.status.value, run_unicode.reason)
    assert len(findings_unicode) == 6

    raw_missing = tmp_path / "retire-missing"
    raw_missing.mkdir()
    run_missing, findings_missing = ADAPTERS["retire"].run(_profile(tmp_path / "does-not-exist"), raw_missing)
    assert run_missing.status.value in {"PARTIAL", "FAILED", "SKIPPED"}
    assert findings_missing == []


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "StaticFixture"
    sys_version = ""

    def version_string(self):
        return self.server_version

    def log_message(self, *args):
        return

    def do_GET(self):
        if getattr(self.server, "mode", "clean") == "finding":
            body = (b"<html><head><title>NODE finding fixture</title></head><body><h1>hello</h1>"
                    b"<form action='/submit' method='get'><input name='q'></form></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "nodesession=abc123; Path=/")
        else:
            body = b"<html><head><title>NODE clean fixture</title></head><body><p>ok</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_fixture(mode: str):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    server.mode = mode
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def test_node_zap_loopback_passive_scan(monkeypatch, tmp_path):
    if _missing():
        pytest.skip("NODE engines not installed in this test root")
    monkeypatch.setenv("ZAP_PASSIVE_ONLY", "1")
    server, url = _start_fixture("finding")
    try:
        raw = tmp_path / "zap-finding"
        raw.mkdir()
        run, findings = ADAPTERS["zap"].run(_profile(CLEAN_FIXTURE, url), raw)
        assert run.status.value == "PASS", (run.status.value, run.reason)
        assert run.version == "2.17.1"
        assert findings and all(f.tool == "zap" and f.rule_id.startswith("ZAP-") for f in findings)
    finally:
        server.shutdown()
        server.server_close()
    server, url = _start_fixture("clean")
    try:
        raw_clean = tmp_path / "zap-clean"
        raw_clean.mkdir()
        run_clean, findings_clean = ADAPTERS["zap"].run(_profile(CLEAN_FIXTURE, url), raw_clean)
        assert run_clean.status.value == "PASS", (run_clean.status.value, run_clean.reason)
        assert findings_clean == [], [f.rule_id for f in findings_clean]
    finally:
        server.shutdown()
        server.server_close()


def test_node_zap_skips_without_target(tmp_path):
    if _missing():
        pytest.skip("NODE engines not installed in this test root")
    raw = tmp_path / "zap-no-target"
    raw.mkdir()
    run, findings = ADAPTERS["zap"].run(_profile(CLEAN_FIXTURE, None), raw)
    assert run.status.value == "SKIPPED" and findings == []
