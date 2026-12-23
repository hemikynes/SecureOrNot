from pathlib import Path
from fastapi.testclient import TestClient

from security_scanner.db import ScannerDB, deduplicate_findings
from security_scanner.detector import detect_project
from security_scanner.models import Finding, Severity, ToolRun, ToolStatus
from security_scanner.redaction import mask_secret, redact_text
from security_scanner.web import app


def test_redaction_masks_secrets():
    apple_like = "AIza" + "SyDummySecretKey" + "1234567890"
    assert "***REDACTED***" in mask_secret(apple_like)
    bearer_value = "super_secret_" + "token_12345"
    key_value = "sk-" + "1234567890abcdef1234"
    txt = redact_text("Authorization: Bearer " + bearer_value + " api_key=" + key_value)
    assert bearer_value not in txt
    assert key_value not in txt


def test_detector_selects_python_django_tools(tmp_path: Path):
    (tmp_path / "manage.py").write_text("print('django')")
    (tmp_path / "app.py").write_text("x = 1")
    (tmp_path / "requirements.txt").write_text("django==5.0\n")
    prof = detect_project(str(tmp_path), tmp_path, target_url=None, enable_optional=False)
    assert "python" in prof.languages
    assert "django" in prof.frameworks
    assert "bandit" in prof.selected_tools
    assert "semgrep" in prof.selected_tools
    assert "gitleaks" in prof.selected_tools
    assert "trivy" in prof.selected_tools
    assert "wapiti" in prof.skipped_tools


def test_db_dedup_and_history_diff(tmp_path: Path):
    db = ScannerDB(tmp_path / "test.db")
    prof = detect_project("/proj", tmp_path)
    f1 = Finding(tool="bandit", rule_id="B101", title="Assert", severity=Severity.LOW, file_path="a.py", line=10)
    f1_dup = Finding(tool="semgrep", rule_id="B101", title="Assert", severity=Severity.MEDIUM, file_path="a.py", line=10)
    deduped = deduplicate_findings([f1, f1_dup])
    assert len(deduped) == 1
    assert deduped[0].severity == Severity.MEDIUM

    runs = [ToolRun("bandit", ToolStatus.PASS), ToolRun("semgrep", ToolStatus.PASS), ToolRun("gitleaks", ToolStatus.PASS)]
    summary = {"total_findings": 1, "scan_profile": "standard", "engine_snapshot": {"bandit": "1.9.4", "semgrep": "1.190.0", "gitleaks": "8.30.1"}}
    db.create_scan("s1", prof, "2026-12-18T10:00:00Z")
    db.finish_scan("s1", "COMPLETED", "2026-12-18T10:00:05Z", 5.0, runs, deduped, summary)

    f2 = Finding(tool="gitleaks", rule_id="sec", title="Secret", severity=Severity.HIGH, file_path="b.py", line=2)
    db.create_scan("s2", prof, "2026-12-18T10:05:00Z")
    db.finish_scan("s2", "COMPLETED", "2026-12-18T10:05:05Z", 5.0, runs, [f2], summary)

    diff = db.compare_with_previous("s2")
    assert diff["previous_scan_id"] == "s1"
    assert len(diff["new"]) == 1
    assert len(diff["resolved"]) == 1
    assert len(diff["persisting"]) == 0


def test_web_ui_endpoints():
    client = TestClient(app)
    r = client.get("/?lang=tr")
    assert r.status_code == 200
    assert "SecureOrNot?" in r.text
    r_tools = client.get("/api/tools")
    assert r_tools.status_code == 200
    assert "bandit" in r_tools.json()


def test_update_db_endpoint():
    client = TestClient(app)
    r = client.get("/api/update-db")
    assert r.status_code == 200
    assert "trivy_db" in r.json()


def test_run_cmd_timeout_and_cancel():
    import sys
    import threading
    from security_scanner.adapters.base import run_cmd
    sleeper = [sys.executable, "-c", "import time; time.sleep(5)"]
    rc, _, err, cancelled = run_cmd(sleeper, timeout_sec=1)
    assert rc == -2 and not cancelled and "Timed out" in err

    ev = threading.Event()
    ev.set()
    rc2, _, _, cancelled2 = run_cmd(sleeper, timeout_sec=10, cancel_event=ev)
    assert rc2 == -1 and cancelled2


def test_display_helpers():
    from security_scanner.reporting import local_time, project_name, severity_label, status_label

    assert local_time("2026-12-18T16:27:04+00:00") == "2026-12-18 19:27:04"
    assert local_time(None) == ""
    assert project_name("/home/example/security-lab/sample-app/src") == "src"
    assert project_name("https://github.com/pallets/click/") == "click"
    assert status_label("COMPLETED", "tr") == "Tamamlandı"
    assert status_label("SKIPPED", "en") == "Skipped"
    assert severity_label("medium", "tr") == "ORTA"
    assert severity_label("HIGH", "en") == "High"


def test_db_status_freshness(tmp_path, monkeypatch):
    import json
    from security_scanner import adapters
    from security_scanner.adapters import base

    db_dir = tmp_path / "db" / "trivy" / "db"
    db_dir.mkdir(parents=True)
    (db_dir / "metadata.json").write_text(json.dumps({
        "Version": 2,
        "UpdatedAt": "2020-01-01T00:00:00Z",
        "NextUpdate": "2020-01-02T00:00:00Z",
    }))
    rules = tmp_path / "rules" / "semgrep"
    rules.mkdir(parents=True)
    (rules / "python.yaml").write_text("rules: []")
    templates = tmp_path / "nuclei-templates-safe"
    templates.mkdir()
    (templates / "x.yaml").write_text("id: x")
    monkeypatch.setattr(base, "SCANNER_HOME", tmp_path)

    status = adapters.get_db_status()
    assert status["trivy_db"]["present"] is True
    assert status["trivy_db"]["stale"] is True
    assert status["semgrep_rules"]["present"] is True
    assert status["nuclei_templates"]["present"] is True
    assert status["trivy_db"]["next_update"] == "2020-01-02T00:00:00Z"
from fastapi.testclient import TestClient
from security_scanner import web


def test_upload_enforces_cumulative_limit_and_cleans_partial_workspace(monkeypatch, tmp_path):
    monkeypatch.setattr(web, "MAX_UPLOAD_BYTES", 8)
    monkeypatch.setattr(web.orchestrator, "workspaces_dir", tmp_path)
    response = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 12345)).post(
        "/scan-upload",
        files=[("files", ("a.py", b"123456", "text/plain")), ("files", ("b.py", b"7890", "text/plain"))],
        headers={"Origin": web.ALLOWED_ORIGIN},
    )
    assert response.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_upload_rejects_parent_traversal(monkeypatch, tmp_path):
    monkeypatch.setattr(web.orchestrator, "workspaces_dir", tmp_path)
    response = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 12345)).post("/scan-upload", files=[("files", ("../escape.py", b"x", "text/plain"))], headers={"Origin": web.ALLOWED_ORIGIN})
    assert response.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_run_cmd_drains_large_output_without_deadlock():
    from security_scanner.adapters.base import run_cmd
    rc, out, err, cancelled = run_cmd([__import__("sys").executable, "-c", "import sys; sys.stderr.write('x' * 200000); print('done')"], timeout_sec=5)
    assert rc == 0 and not cancelled and out.strip() == "done" and len(err) == 200000

def test_mutating_routes_reject_cross_site_and_missing_origin():
    client = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 12345))
    assert client.post("/scan", headers={"Origin": "https://attacker.invalid"}, data={}).status_code == 403
    assert client.post("/scan", data={}).status_code == 403
    assert client.post("/scan", headers={"Origin": web.ALLOWED_ORIGIN}, data={}).status_code == 422
    assert client.post("/scan", headers={"Origin": web.ALLOWED_ORIGIN, "Sec-Fetch-Site": "cross-site"}, data={}).status_code == 403
    bad_host = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 12345))
    assert bad_host.post("/scan", headers={"Origin": web.ALLOWED_ORIGIN, "Host": "attacker.invalid"}, data={}).status_code == 403
    remote = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("192.0.2.1", 12345))
    assert remote.post("/scan", headers={"Origin": web.ALLOWED_ORIGIN}, data={}).status_code == 403
    allowed = client.post("/scans/nonexistent/cancel", headers={"Origin": web.ALLOWED_ORIGIN})
    assert allowed.status_code == 200 and allowed.json() == {"cancelled": False}
    assert client.get("/api/update-db").status_code == 200


def test_run_cmd_timeout_terminates_process_group(tmp_path):
    import os
    import sys
    import time
    from security_scanner.adapters.base import run_cmd
    pid_file = tmp_path / "child.pid"
    code = "import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); open(sys.argv[1],'w').write(str(p.pid)); time.sleep(30)"
    rc, _, _, cancelled = run_cmd([sys.executable, "-c", code, str(pid_file)], timeout_sec=1)
    assert rc == -2 and not cancelled
    child_pid = int(pid_file.read_text())
    time.sleep(0.1)
    stat = Path(f"/proc/{child_pid}/stat")
    assert not stat.exists() or stat.read_text().split()[2] == "Z"


def test_upload_requires_content_length_for_streaming_requests():
    import asyncio
    from starlette.requests import Request
    scope = {"type": "http", "method": "POST", "path": "/scan-upload", "headers": [(b"host", b"127.0.0.1:8090"), (b"origin", b"http://127.0.0.1:8090"), (b"transfer-encoding", b"chunked")], "client": ("127.0.0.1", 12345), "scheme": "http", "server": ("127.0.0.1", 8090), "query_string": b""}
    request = Request(scope)
    response = asyncio.run(web.protect_mutating_requests(request, lambda req: None))
    assert response.status_code == 411


def test_run_cmd_cancel_terminates_process_group(tmp_path):
    import sys
    import threading
    import time
    from security_scanner.adapters.base import run_cmd
    pid_file = tmp_path / "cancel-child.pid"
    code = "import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); open(sys.argv[1],'w').write(str(p.pid)); time.sleep(30)"
    event = threading.Event()
    timer = threading.Timer(0.5, event.set)
    timer.start()
    try:
        rc, _, _, cancelled = run_cmd([sys.executable, "-c", code, str(pid_file)], timeout_sec=10, cancel_event=event)
    finally:
        timer.cancel()
    assert rc == -1 and cancelled
    child_pid = int(pid_file.read_text())
    time.sleep(0.1)
    stat = Path(f"/proc/{child_pid}/stat")
    assert not stat.exists() or stat.read_text().split()[2] == "Z"


def test_zap_scope_regex_handles_ipv4_domains_and_ipv6():
    import re
    from urllib.parse import urlsplit
    from security_scanner.adapters.zap_runner import target_scope_regex, off_scope_regex
    for target in ("http://127.0.0.1:8090/path", "https://scanner.example:8443/path", "http://[::1]:8080/path"):
        parsed = urlsplit(target)
        assert re.match(target_scope_regex(parsed), target)
        assert not re.match(off_scope_regex(parsed), target)
        assert re.match(off_scope_regex(parsed), "http://other.invalid/path")


def test_zap_does_not_report_pass_after_runner_failure(monkeypatch, tmp_path):
    from security_scanner.adapters import zap_adapter
    from security_scanner.adapters.zap_adapter import ZapAdapter
    from security_scanner.models import ProjectProfile
    zap_dir = tmp_path / "ZAP_2.17.1"
    java_dir = tmp_path / "jdk"
    monkeypatch.setattr(ZapAdapter, "_installations", property(lambda self: (zap_dir, java_dir)))
    monkeypatch.setattr(zap_adapter, "dast_namespace_prefix", lambda url: ([], None))
    def failed_runner(command, **kwargs):
        Path(command[-2]).write_text('{"site": []}', encoding="utf-8")
        return 1, '{"active_status":"100","complete":true}', "runner error", False
    monkeypatch.setattr(zap_adapter, "run_cmd", failed_runner)
    profile = ProjectProfile(source="fixture", workspace_path=str(tmp_path), target_url="http://127.0.0.1:8000/")
    result, _ = ZapAdapter().run(profile, tmp_path, None)
    assert result.status.value == "PARTIAL"
    assert "Runner exited 1" in result.reason


def test_zap_rejects_invalid_targets_before_runner(monkeypatch, tmp_path):
    from security_scanner.adapters import zap_adapter
    from security_scanner.adapters.zap_adapter import ZapAdapter
    from security_scanner.models import ProjectProfile
    monkeypatch.setattr(ZapAdapter, "_installations", property(lambda self: (tmp_path / "ZAP_2.17.1", tmp_path / "jdk")))
    monkeypatch.setattr(zap_adapter, "run_cmd", lambda *a, **k: (_ for _ in ()).throw(AssertionError("runner must not start")))
    for target in ("http://[bad", "ftp://example.com/path", "http://user:secret@example.com/path"):
        result, findings = ZapAdapter().run(ProjectProfile(source="fixture", workspace_path=str(tmp_path), target_url=target), tmp_path, None)
        assert result.status.value == "UNSUPPORTED" and not findings


def test_zap_cancellation_cleans_workspace(monkeypatch, tmp_path):
    from security_scanner.adapters import zap_adapter
    from security_scanner.adapters.zap_adapter import ZapAdapter
    from security_scanner.models import ProjectProfile
    monkeypatch.setattr(ZapAdapter, "_installations", property(lambda self: (tmp_path / "ZAP_2.17.1", tmp_path / "jdk")))
    monkeypatch.setattr(zap_adapter, "dast_namespace_prefix", lambda url: ([], None))
    def cancelled_runner(command, **kwargs):
        (tmp_path / "zap-home").mkdir()
        (tmp_path / "zap-daemon.log").write_text("sensitive fixture", encoding="utf-8")
        return -1, "", "Cancelled by user", True
    monkeypatch.setattr(zap_adapter, "run_cmd", cancelled_runner)
    profile = ProjectProfile(source="fixture", workspace_path=str(tmp_path), target_url="http://127.0.0.1:8000/")
    result, _ = ZapAdapter().run(profile, tmp_path, None)
    assert result.status.value == "CANCELLED"
    assert not (tmp_path / "zap-home").exists()
    assert not (tmp_path / "zap-daemon.log").exists()


def test_project_name_prefers_safe_repo_marker(tmp_path):
    from security_scanner.reporting import project_name

    workspace = tmp_path / "gh-fixture"
    workspace.mkdir()
    marker = workspace / ".repo_name"
    marker.write_text("sample-owner/sample-repo", encoding="utf-8")
    assert project_name(str(workspace)) == "sample-owner/sample-repo"
    marker.write_text("../outside", encoding="utf-8")
    assert project_name(str(workspace)) == "gh-fixture"
