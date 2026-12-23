"""v1.1.0 regressions: Foxguard 0.15.0 offline native engine, Job Object, updates and dedup."""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

import security_scanner.adapters.p1 as p1
import security_scanner.updates as updates_mod
from security_scanner import platform_support, registry
from security_scanner.adapters import ADAPTERS
from security_scanner.adapters.base import SCANNER_HOME, run_cmd as real_run_cmd
from security_scanner.correlation import coalesce_findings
from security_scanner.models import Finding, ProjectProfile, Severity, ToolStatus
from security_scanner.updates import Manager, digest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "python" / "finding-project"
WIN_ONLY = pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows native path")


def _profile(root: Path) -> ProjectProfile:
    return ProjectProfile(source=str(root), workspace_path=str(root), languages=["python", "go", "c", "cpp", "shell", "dockerfile"],
                          selected_tools=["foxguard"], skipped_tools={})


def _foxguard_json(snippet: str = 'result = eval(user_input)') -> dict:
    secret_snippet = "pass" + 'word = "' + "hunter2" + 'supersecret"'
    return {
        "scanner": {"command": "scan", "name": "foxguard", "version": "0.15.0"},
        "target": {"files_scanned": 2},
        "findings": [
            {
                "rule_id": "py/taint-command-injection", "severity": "critical", "confidence": 0.93,
                "cwe": "CWE-78", "file": r"C:\proj\src\app.py", "line": 12, "end_line": 12,
                "description": "user input reaches subprocess.call — command injection",
                "snippet": snippet, "source_line": 10, "sink_line": 12,
                "source_description": "request.args.get", "sink_description": "subprocess.call",
                "fix_suggestion": "Use a fixed argument list and never pass shell=True.",
            },
            {
                "rule_id": "py/hardcoded-password", "severity": "high", "confidence": 0.55,
                "cwe": "CWE-798", "file": r"C:\proj\src\app.py", "line": 20,
                "description": "hardcoded password literal", "snippet": secret_snippet,
            },
        ],
    }


@WIN_ONLY
def test_modern_foxguard_registry_discovery_and_21_api(monkeypatch):
    assert registry.REGISTRY["foxguard"].version == "0.15.0"
    assert registry.REGISTRY["foxguard"].license == "Apache-2.0"
    assert registry.ACCEPTED_RELEASES["foxguard"] == "0.15.0"
    assert registry.engine_display_name("foxguard") == "Foxguard"
    assert len(registry.REGISTRY) == 21 and len(ADAPTERS) == 21
    if not registry.engine_path("foxguard", SCANNER_HOME).is_file():
        pytest.skip("foxguard engine is not installed in this test environment")
    assert registry.engine_version("foxguard", SCANNER_HOME) == "0.15.0"
    assert ADAPTERS["foxguard"].is_available() == (True, "0.15.0")
    selected, skipped = registry.choose_tools(["python"], [], False, None, False, "standard")
    assert "foxguard" in selected and "foxguard" not in skipped
    quick, _ = registry.choose_tools(["python"], [], False, None, False, "quick")
    assert "foxguard" in quick

    from fastapi.testclient import TestClient
    from security_scanner import web
    client = TestClient(web.app)
    tools = client.get("/api/tools").json()
    assert len(tools) == 21 and tools["foxguard"]["available"] is True and tools["foxguard"]["version_or_reason"] == "0.15.0"
    engines = client.get("/api/engines").json()["engines"]
    assert len(engines) == 21 and engines["foxguard"]["installed"] == "0.15.0"
    assert all(v.get("installed") != "not installed" for v in engines.values())
    assert engines["foxguard"]["data_health"]["status"] == "current"


@WIN_ONLY
def test_modern_foxguard_json_parsing_redaction_and_forbidden_modes(tmp_path, monkeypatch):
    fake_bin = tmp_path / "foxguard.exe"
    fake_bin.write_bytes(b"MZ" + b"\0" * 62)
    monkeypatch.setattr(p1, "engine_path", lambda eid, home: fake_bin)
    monkeypatch.setattr(p1, "engine_version", lambda eid, home: "0.15.0")
    project = tmp_path / "proj"
    project.mkdir()
    (project / "app.py").write_text("x=1\n", encoding="utf-8")
    raw = tmp_path / "raw"
    raw.mkdir()
    captured = {}

    def fake_run(cmd, timeout_sec=300, env=None, cancel_event=None, cwd=None):
        captured["cmd"] = list(cmd)
        config = Path(cmd[cmd.index("--config") + 1])
        captured["config_exists_during_run"] = config.is_file()
        captured["config_text"] = config.read_text(encoding="utf-8")
        return 1, json.dumps(_foxguard_json()), "", False

    monkeypatch.setattr(p1, "run_cmd", fake_run)
    run, findings = ADAPTERS["foxguard"].run(_profile(project), raw)
    assert run.status == ToolStatus.PASS and run.version == "0.15.0"
    assert run.findings_count == 2 and "Offline SAST only" in run.reason
    cmd = captured["cmd"]
    tokens = [str(x).strip().lower() for x in cmd[1:]]
    forbidden = p1._FOXGUARD_FORBIDDEN_TOKENS
    assert not (set(tokens) & forbidden), cmd
    assert "sca" not in tokens and "secrets" not in tokens and "pqc" not in tokens
    assert "--sca" not in tokens and "--sca-offline" not in tokens and "--sca-db" not in tokens
    assert "--format" in cmd and cmd[cmd.index("--format") + 1] == "json"
    assert captured["config_exists_during_run"] and captured["config_text"] == ""
    assert not Path(cmd[cmd.index("--config") + 1]).exists(), "temporary empty config should be removed"

    first, second = findings
    assert first.rule_id == "py/taint-command-injection" and first.severity == Severity.CRITICAL
    assert first.confidence == "HIGH" and first.cwe == "CWE-78" and first.line == 12
    assert first.file_path == r"C:\proj\src\app.py"
    assert "Data flow: source: request.args.get (line 10); sink: subprocess.call (line 12)" in first.description
    assert first.remediation.startswith("Use a fixed argument list")
    assert first.redacted_evidence == "result = eval(user_input)"
    assert second.confidence == "MEDIUM" and second.cwe == "CWE-798"
    assert ("hunter2" + "supersecret") not in second.redacted_evidence
    assert "***REDACTED***" in second.redacted_evidence

    # Every forbidden integration token is rejected if it ever reaches the command builder.
    for token in sorted(p1._FOXGUARD_FORBIDDEN_TOKENS):
        with pytest.raises(ValueError, match="Forbidden Foxguard"):
            p1.foxguard_command("foxguard.exe", token, tmp_path / "empty.yml")


@WIN_ONLY
def test_modern_foxguard_nonzero_rc_and_invalid_output_are_partial(tmp_path, monkeypatch):
    fake_bin = tmp_path / "foxguard.exe"
    fake_bin.write_bytes(b"MZ" + b"\0" * 62)
    monkeypatch.setattr(p1, "engine_path", lambda eid, home: fake_bin)
    monkeypatch.setattr(p1, "engine_version", lambda eid, home: "0.15.0")
    project = tmp_path / "proj"
    project.mkdir()
    (project / "a.py").write_text("x=1\n", encoding="utf-8")
    raw = tmp_path / "raw"
    raw.mkdir()
    for rc, out, expected in ((2, "", "Foxguard exit 2"), (1, "not-json", "Invalid Foxguard output")):
        monkeypatch.setattr(p1, "run_cmd", lambda *a, **k: (rc, out, "", False))
        run, findings = ADAPTERS["foxguard"].run(_profile(project), raw)
        assert run.status == ToolStatus.PARTIAL and findings == [] and expected in run.reason


@WIN_ONLY
def test_modern_foxguard_real_fixture_unicode_and_long_path(tmp_path):
    if not registry.engine_path("foxguard", SCANNER_HOME).is_file():
        pytest.skip("foxguard engine is not installed in this test environment")
    raw = tmp_path / "raw-fixture"
    raw.mkdir()
    run, findings = ADAPTERS["foxguard"].run(_profile(FIXTURE), raw)
    assert run.status == ToolStatus.PASS and run.version == "0.15.0"
    assert len(findings) == 3 and all(f.tool == "foxguard" and f.rule_id for f in findings)
    assert {f.cwe for f in findings} == {"CWE-78", "CWE-95"}
    assert all(f.file_path and not f.file_path.startswith("\\\\?\\") for f in findings)

    unicode_target = tmp_path / "Foxguard Türkçe ığüşöç" / "bulgu projesi"
    import shutil
    shutil.copytree(FIXTURE, unicode_target)
    raw_unicode = tmp_path / "raw-unicode"
    raw_unicode.mkdir()
    run_u, findings_u = ADAPTERS["foxguard"].run(_profile(unicode_target), raw_unicode)
    assert run_u.status == ToolStatus.PASS and len(findings_u) == 3

    long_root = tmp_path / "uzun"
    for i in range(1, 7):
        long_root = long_root / f"çok uzun klasör seviyesi {i:02d} ığüşöç"
    assert len(str(long_root / "güvenlik.py")) > 260
    os.makedirs(platform_support.to_long_path(long_root), exist_ok=True)
    target_file = platform_support.to_long_path(long_root / "güvenlik açığı.py")
    with open(target_file, "w", encoding="utf-8") as fh:
        fh.write("import os\nresult = eval(os.environ.get('X'))\n")
    raw_long = tmp_path / "raw-long"
    raw_long.mkdir()
    run_l, findings_l = ADAPTERS["foxguard"].run(_profile(long_root), raw_long)
    assert run_l.status in {ToolStatus.PASS, ToolStatus.PARTIAL}
    assert len(findings_l) >= 1 and all(not str(f.file_path).startswith("\\\\?\\") for f in findings_l)
    assert any(f.rule_id == "py/no-eval" for f in findings_l)


def _pid_alive(pid: int) -> bool:
    if not platform_support.IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return False
    try:
        code = ctypes.c_ulong(0)
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        return code.value == 259
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


def _wait_not_alive(pids: list[int], timeout: float = 8.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = [pid for pid in pids if _pid_alive(pid)]
        if not alive:
            return []
        time.sleep(0.1)
    return [pid for pid in pids if _pid_alive(pid)]


@WIN_ONLY
def test_modern_foxguard_job_object_cancel_and_timeout_no_orphans(tmp_path, monkeypatch):
    fake_bin = tmp_path / "foxguard.exe"
    fake_bin.write_bytes(b"MZ" + b"\0" * 62)
    monkeypatch.setattr(p1, "engine_path", lambda eid, home: fake_bin)
    monkeypatch.setattr(p1, "engine_version", lambda eid, home: "0.15.0")
    project = tmp_path / "proj"
    project.mkdir()
    (project / "a.py").write_text("x=1\n", encoding="utf-8")
    helper = tmp_path / "slow_tree.py"
    helper.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        "pidfile = pathlib.Path(sys.argv[1])\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "pidfile.write_text(str(os.getpid()) + '\\n' + str(child.pid) + '\\n', encoding='utf-8')\n"
        "time.sleep(120)\n", encoding="utf-8",
    )

    def install_slow(pidfile: Path):
        def fake_run(cmd, timeout_sec=300, env=None, cancel_event=None, cwd=None):
            return real_run_cmd([sys.executable, str(helper), str(pidfile)], timeout_sec=timeout_sec, cancel_event=cancel_event)
        monkeypatch.setattr(p1, "run_cmd", fake_run)

    def start_worker(pidfile: Path, raw: Path, cancel=None, timeout_scale=1.0):
        holder = {}
        def worker():
            holder["result"] = ADAPTERS["foxguard"].run(_profile(project), raw, cancel_event=cancel, timeout_scale=timeout_scale)
        thread = threading.Thread(target=worker)
        thread.start()
        deadline = time.monotonic() + 10
        while not pidfile.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pidfile.is_file(), "helper process did not write pidfile"
        pids = [int(x) for x in pidfile.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert len(pids) == 2
        return thread, holder, pids

    # User cancellation
    cancel = threading.Event()
    pidfile = tmp_path / "cancel-pids.txt"
    raw_cancel = tmp_path / "raw-cancel"
    raw_cancel.mkdir()
    install_slow(pidfile)
    thread, holder, pids = start_worker(pidfile, raw_cancel, cancel=cancel)
    cancel.set()
    thread.join(timeout=15)
    assert not thread.is_alive() and "result" in holder
    run_cancel, findings_cancel = holder["result"]
    assert run_cancel.status == ToolStatus.CANCELLED and findings_cancel == []
    assert _wait_not_alive(pids) == []

    # Timeout path (adapter timeout_sec=2; run_cmd kills the Job Object)
    pidfile2 = tmp_path / "timeout-pids.txt"
    raw_timeout = tmp_path / "raw-timeout"
    raw_timeout.mkdir()
    install_slow(pidfile2)
    monkeypatch.setattr(ADAPTERS["foxguard"], "timeout_sec", 2)
    thread, holder, pids = start_worker(pidfile2, raw_timeout)
    thread.join(timeout=20)
    assert not thread.is_alive() and "result" in holder
    run_timeout, findings_timeout = holder["result"]
    assert run_timeout.status == ToolStatus.PARTIAL and findings_timeout == []
    assert "Foxguard exit -2" in run_timeout.reason
    assert _wait_not_alive(pids) == []
    monkeypatch.setattr(ADAPTERS["foxguard"], "timeout_sec", 180)


@WIN_ONLY
def test_modern_foxguard_native_update_rollback_and_rejections(tmp_path, monkeypatch):
    home = tmp_path / "engines"
    manager = Manager(home)
    calls = []

    class Result:
        def __init__(self, stdout="foxguard 0.15.0"):
            self.returncode = 0
            self.stdout = stdout
            self.stderr = ""

    def fake_run(cmd, generation, **kwargs):
        calls.append(list(cmd))
        return Result()

    monkeypatch.setattr(updates_mod, "_run", fake_run)
    fake = tmp_path / "foxguard.exe"
    fake.write_bytes(b"MZ" + b"\0" * 62)
    sha = digest(fake)
    assert manager.install_native("foxguard", fake, "0.15.0", sha) == {"version": "0.15.0"}
    assert calls and calls[-1][-1] == "--version" and calls[-1][0].endswith("foxguard.exe")
    directory = home / "managed" / "foxguard"
    active1 = platform_support.pointer_generation(directory, "active.json")
    assert active1 is not None
    mf = json.loads((active1 / "manifest.json").read_text(encoding="utf-8"))
    assert mf["id"] == "foxguard" and mf["version"] == "0.15.0" and mf["entry"] == "foxguard.exe"
    assert mf["binary_sha256"] == sha and (active1 / "foxguard.exe").is_file()

    # Second verified package creates a new generation and records previous pointer.
    assert manager.install_native("foxguard", fake, "0.15.0", sha) == {"version": "0.15.0"}
    active2 = platform_support.pointer_generation(directory, "active.json")
    assert active2 is not None and active2.name != active1.name
    assert json.loads((directory / "previous.json").read_text(encoding="utf-8"))["generation"] == active1.name

    # Rollback restores generation 1; a second rollback toggles to generation 2.
    assert manager.rollback("foxguard") == {"version": "0.15.0"}
    assert platform_support.pointer_generation(directory, "active.json").name == active1.name
    assert manager.rollback("foxguard") == {"version": "0.15.0"}
    assert platform_support.pointer_generation(directory, "active.json").name == active2.name
    gen_dirs = sorted(p.name for p in directory.iterdir() if p.is_dir())

    # Rejections preserve the active generation and leave no partial generation.
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        manager.install_native("foxguard", fake, "0.15.0", "0" * 64)
    assert platform_support.pointer_generation(directory, "active.json").name == active2.name

    bad_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(bad_zip, "w") as z:
        z.writestr("foxguard.exe", fake.read_bytes())
        z.writestr("../escape.txt", b"x")
    with pytest.raises(ValueError):
        manager.install_native("foxguard", bad_zip, "0.15.0", digest(bad_zip))
    assert platform_support.pointer_generation(directory, "active.json").name == active2.name
    assert sorted(p.name for p in directory.iterdir() if p.is_dir()) == gen_dirs
    assert not list(directory.glob("*/escape.txt"))

    no_exe = tmp_path / "no-exe.zip"
    with zipfile.ZipFile(no_exe, "w") as z:
        z.writestr("README.txt", "no binary")
    with pytest.raises(ValueError, match="Unexpected executable"):
        manager.install_native("foxguard", no_exe, "0.15.0", digest(no_exe))

    not_pe = tmp_path / "not-pe.exe"
    not_pe.write_bytes(b"#!/bin/sh\necho nope\n")
    with pytest.raises(ValueError, match="Expected verified Windows PE executable"):
        manager.install_native("foxguard", not_pe, "0.15.0", digest(not_pe))

    monkeypatch.setattr(updates_mod, "_run", lambda *a, **k: Result("foxguard 0.14.0"))
    with pytest.raises(ValueError, match="Engine version mismatch"):
        manager.install_native("foxguard", fake, "0.15.0", sha)
    assert platform_support.pointer_generation(directory, "active.json").name == active2.name


def test_modern_foxguard_semgrep_overlap_coalescing_is_conservative():
    fox = Finding("foxguard", "go/taint-command-injection", "os.Args reaches exec.Command", Severity.CRITICAL,
                  confidence="HIGH", cwe="CWE-78", file_path="C:/p/go-app/main.go", line=12, redacted_evidence="exec.Command(os.Args[1])")
    sem = Finding("semgrep", "command-injection", "go command injection", Severity.HIGH,
                  confidence="MEDIUM", cwe="CWE-78", file_path=r"C:\p\go-app\main.go", line=12, redacted_evidence="exec.Command(os.Args[1])")
    other_tool = Finding("bandit", "B602", "subprocess call", Severity.MEDIUM, confidence="MEDIUM", cwe="CWE-78",
                         file_path="/p/go-app/main.go", line=12, redacted_evidence="exec.Command(os.Args[1])")
    other_line = Finding("semgrep", "command-injection", "different line", Severity.HIGH, cwe="CWE-78",
                         file_path="/p/go-app/main.go", line=13, redacted_evidence="x")
    other_cwe = Finding("semgrep", "other-rule", "different cwe", Severity.HIGH, cwe="CWE-78",
                        file_path="/p/other.go", line=12, redacted_evidence="x")
    no_cwe = Finding("semgrep", "no-cwe", "missing cwe", Severity.HIGH, file_path="/p/go-app/main.go", line=12, redacted_evidence="x")
    fox_second_rule = Finding("foxguard", "go/no-command-injection", "exec.Command dynamic", Severity.CRITICAL,
                              confidence="HIGH", cwe="CWE-78", file_path=r"C:\p\go-app\main.go", line=12, redacted_evidence="exec.Command(os.Args[1])")
    kept, evidence, removed = coalesce_findings([fox, sem, other_tool, other_line, other_cwe, no_cwe, fox_second_rule])
    assert removed == 2
    merged = next(f for f in kept if f.tool == "foxguard,semgrep")
    assert "bandit" not in merged.tool and "bandit" in {t.strip() for f in kept for t in f.tool.split(",")}
    assert len({f.fingerprint for f in kept}) == len(kept)
    assert merged.fingerprint in evidence and len(evidence[merged.fingerprint]) == 3
    assert any(f.tool == "semgrep" and f.line == 13 for f in kept)
    assert any(f.tool == "semgrep" and f.rule_id == "no-cwe" for f in kept)
