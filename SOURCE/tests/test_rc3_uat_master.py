import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from security_scanner import data_health, settings_store
from security_scanner.finding_view import context_assessment, finding_counts
from security_scanner.models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from security_scanner.registry import choose_tools
from security_scanner.report_presentation import present_report
from security_scanner.updates import Manager


@pytest.fixture()
def web_env(tmp_path, monkeypatch):
    from security_scanner import web
    monkeypatch.setattr(web, "BASE_DIR", tmp_path)
    monkeypatch.setattr(web, "ENGINE_HOME", tmp_path / "engines")
    monkeypatch.setattr(web, "manager", Manager(tmp_path / "engines"))
    return web, tmp_path


def _client(web):
    return TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 12345))


def _post_headers(web):
    return {"Origin": web.ALLOWED_ORIGIN}


def test_settings_persist_validate_and_reset(tmp_path):
    saved = settings_store.update(tmp_path, {
        "default_language": "en", "default_theme": "dark", "default_profile": "deep",
        "optional_engines_default": "true", "auto_update_check": "true",
        "default_report_language": "en", "timezone": "UTC",
    })
    assert saved["default_language"] == "en" and saved["optional_engines_default"] is True
    assert settings_store.update(tmp_path, {"default_theme": "system"})["default_theme"] == "system"
    reloaded = settings_store.load(tmp_path)
    assert reloaded["default_profile"] == "deep" and reloaded["timezone"] == "UTC"
    with pytest.raises(ValueError):
        settings_store.update(tmp_path, {"timezone": "Not/A_Zone"})
    with pytest.raises(ValueError):
        settings_store.update(tmp_path, {"default_theme": "neon"})
    with pytest.raises(ValueError):
        settings_store.update(tmp_path, {"unknown_key": "x"})
    # A rejected batch must not partially change stored values.
    assert settings_store.load(tmp_path)["default_language"] == "en"
    reset = settings_store.reset(tmp_path)
    assert reset == settings_store.DEFAULTS


def test_settings_api_roundtrip_and_rejection(web_env):
    web, tmp_path = web_env
    c = _client(web)
    r = c.post("/api/settings", data={
        "default_language": "en", "default_theme": "dark", "default_profile": "quick",
        "default_report_language": "en", "timezone": "Europe/Berlin",
        "optional_engines_default": "true", "auto_update_check": "true", "stale_data_warnings": "false",
    }, headers=_post_headers(web))
    assert r.status_code == 200 and r.json()["settings"]["default_theme"] == "dark"
    assert json.loads((tmp_path / "data" / "settings.json").read_text(encoding="utf-8"))["default_language"] == "en"
    bad = c.post("/api/settings", data={"timezone": "../../etc/passwd"}, headers=_post_headers(web))
    assert bad.status_code == 422
    # Default language/theme/profile come from persisted settings.
    page = c.get("/")
    assert 'lang="en"' in page.text and 'data-bs-theme="dark"' in page.text
    assert '<option value="quick" selected>' in page.text
    # Mandatory warning text remains even when detailed stale warnings are disabled.
    assert "mandatory" in page.text.lower() or "zorunlu" in page.text.lower()
    reset = c.post("/api/settings/reset", headers=_post_headers(web))
    assert reset.status_code == 200 and reset.json()["settings"] == settings_store.DEFAULTS


def test_per_engine_data_freshness_models(tmp_path):
    now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
    trivy_db = tmp_path / "db" / "trivy" / "db"
    trivy_db.mkdir(parents=True)
    (trivy_db / "metadata.json").write_text(json.dumps({
        "Version": 2, "UpdatedAt": "2026-12-18T00:00:00Z", "NextUpdate": "2026-12-19T00:00:00Z"}))
    trivy = data_health.engine_data_health("trivy", tmp_path, now)
    assert trivy["status"] == "stale" and trivy["model"] == "official_db_expiry"
    assert trivy["valid_until"].startswith("2026-12-19")

    rules = tmp_path / "rules" / "semgrep"
    rules.mkdir(parents=True)
    for name in data_health.SEMGREP_RULE_NAMES:
        (rules / f"{name}.yaml").write_text("rules: []")
    semgrep = data_health.engine_data_health("semgrep", tmp_path, now)
    assert semgrep["status"] == "current" and semgrep["valid_until"] is None
    # No artificial 48-hour expiry is applied to bundled Semgrep rules.
    (rules / "rust.yaml").unlink()
    assert data_health.engine_data_health("semgrep", tmp_path, now)["status"] == "missing"

    nuclei = data_health.engine_data_health("nuclei", tmp_path, now)
    assert nuclei["status"] == "missing"
    assert data_health.warnings_for_tools(["trivy"], tmp_path) == []
    # stale trivy with executable installed produces a pre-scan warning
    (tmp_path / "managed" / "trivy").mkdir(parents=True)
    gen = tmp_path / "managed" / "trivy" / "gen"
    (gen / "bin").mkdir(parents=True)
    (gen / "bin" / "trivy").write_bytes(b"x")
    (gen / "manifest.json").write_text(json.dumps({"id": "trivy", "version": "0.77.0", "entry": "bin/trivy"}))
    (tmp_path / "managed" / "trivy" / "active").symlink_to(gen.name)
    warnings = data_health.warnings_for_tools(["trivy"], tmp_path)
    assert len(warnings) == 1 and warnings[0]["status"] == "stale"


def test_pip_audit_deep_optional_and_offline_conditions(tmp_path):
    from security_scanner.detector import detect_project
    (tmp_path / "requirements.txt").write_text("Django==2.2.0\n")
    deep = detect_project("demo", tmp_path, enable_optional=True)
    # detector itself calls choose_tools without the profile; the web profile passes deep later.
    selected, skipped = choose_tools(["python"], [], True, None, True, "deep")
    assert "pip_audit" in selected and "pip_audit" not in skipped
    selected_no, skipped_no = choose_tools(["python"], [], True, None, False, "deep")
    assert "pip_audit" not in selected_no and "pip_audit" in skipped_no
    selected_custom, _ = choose_tools(["python"], [], True, None, False, "custom", ["pip_audit"])
    assert selected_custom == ["pip_audit"]


def test_contextual_assessment_b101_and_zizmor():
    test_assert = {"tool": "bandit", "rule_id": "B101", "title": "assert_used", "severity": "LOW",
                   "file_path": "/p/backend/tests/api/test_items.py", "line": 19,
                   "redacted_evidence": "assert response.status_code == 200"}
    c = context_assessment(test_assert, "test", "tr")
    assert c["context_assessment"] == "test_code" and "yanlış pozitif" in c["context_note"].lower()

    prod_assert = {"tool": "bandit", "rule_id": "B101", "title": "assert_used", "severity": "LOW",
                   "file_path": "/p/backend/app/utils.py", "line": 40,
                   "redacted_evidence": "assert settings.emails_enabled"}
    assert context_assessment(prod_assert, "production_candidate")["context_assessment"] == "code_quality"

    security_assert = {"tool": "bandit", "rule_id": "B101", "title": "assert_used", "severity": "LOW",
                       "file_path": "/p/app/auth.py", "line": 5,
                       "redacted_evidence": "assert user.is_admin and token_is_valid"}
    assert context_assessment(security_assert, "production_candidate")["context_assessment"] == "real_security_risk"

    unpinned = {"tool": "zizmor", "rule_id": "unpinned-uses", "title": "unpinned action reference",
                "severity": "HIGH", "file_path": "/p/.github/workflows/ci.yml", "line": 10,
                "redacted_evidence": "actions/checkout@v4"}
    assert context_assessment(unpinned, "ci")["context_assessment"] == "security_hardening"
    dangerous = dict(unpinned, rule_id="dangerous-triggers", redacted_evidence="workflow_run")
    assert context_assessment(dangerous, "ci")["context_assessment"] == "real_security_risk"
    # Neither is turned into a false positive automatically.
    for item in (test_assert, prod_assert, security_assert, unpinned, dangerous):
        item.setdefault("description", "")
        assert item["severity"] == ("LOW" if item["rule_id"] == "B101" or item["tool"] == "bandit" else "HIGH")


def test_raw_vs_unique_counts_and_report_groups(tmp_path):
    from security_scanner.db import ScannerDB
    from security_scanner.finding_view import Reviews
    db = ScannerDB(tmp_path / "scanner.db")
    profile = ProjectProfile(source="demo", workspace_path=str(tmp_path / "ws"), languages=["python"])
    db.create_scan("scan-a", profile, "2026-12-22T10:00:00+00:00")
    findings = [
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_a.py", line=3, redacted_evidence="assert a"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_b.py", line=8, redacted_evidence="assert b"),
        Finding("trivy", "CVE-2026-1", "foo: CVE-2026-1", Severity.HIGH, file_path="/ws/requirements.txt",
                redacted_evidence="foo==1.0", remediation="Fixed in: 1.2"),
        Finding("trivy", "CVE-2026-2", "foo: CVE-2026-2", Severity.MEDIUM, file_path="/ws/requirements.txt",
                redacted_evidence="foo==1.0", remediation="Fixed in: 1.3"),
    ]
    runs = [ToolRun("bandit", ToolStatus.PASS, 1.0, 3), ToolRun("trivy", ToolStatus.PASS, 1.0, 2)]
    summary = {"fingerprint_schema": 2, "raw_findings": 5, "total_findings": 4, "scan_profile": "deep",
               "engine_snapshot": {"trivy": {"version": "0.77.0", "data": {"db": {"Version": 2, "UpdatedAt": "2026-12-18T00:00:00Z", "NextUpdate": "2026-12-19T00:00:00Z"}}}}}
    db.finish_scan("scan-a", "COMPLETED", "2026-12-22T10:00:05+00:00", 5, runs, findings, summary)
    scan = db.get_scan("scan-a")
    scan["findings"] = Reviews(tmp_path / "reviews.json").annotate(scan, "tr")
    counts = finding_counts(scan, scan["findings"])
    assert counts["raw"] == 5 and counts["unique"] == 4 and counts["merged_removed"] == 1
    scan["_has_baseline"] = False
    ctx = present_report(scan, scan["findings"], "tr")
    assert ctx["raw_count"] == 5 and ctx["unique_count"] == 4
    # Both Bandit findings share one group; every identity and evidence row is retained.
    groups = [g for _, entries in ctx["detail_risk_groups"] for g in entries if g["grouped"]]
    assert groups and groups[0]["count"] == 2
    assert {x["id"] for x in groups[0]["items"]} == {scan["findings"][0]["id"], scan["findings"][1]["id"]}
    # Same-package CVEs are grouped with engine-verified affected/fixed versions only.
    pkg = next(g for g in ctx["package_groups"] if g["component"] == "foo")
    assert pkg["cves"] == ["CVE-2026-1", "CVE-2026-2"]
    assert pkg["affected"] == ["1.0"] and pkg["fixed"] == ["1.2", "1.3"]
    assert any(d["state"] == "expired" for e in ctx["engine_rows"] if e["tool"] == "trivy" for d in e["datasets"])
    assert any(f["tool"] == "trivy" for f in ctx["data_flags"])


def test_pip_audit_upload_wrapper_requirements(tmp_path):
    from security_scanner.adapters.pip_audit_adapter import PipAuditAdapter
    ws = tmp_path / "workspaces" / "upload-scan-20261222120000-abcdef"
    proj = ws / "myproj"
    proj.mkdir(parents=True)
    req = proj / "requirements.txt"
    req.write_text("requests==2.33.0\n")
    profile = ProjectProfile(source="myproj", workspace_path=str(ws))
    assert PipAuditAdapter._requirements_path(profile) == req
    ambiguous = ws / "other"
    ambiguous.mkdir()
    (ws / "requirements.txt").unlink(missing_ok=True)
    # Still resolves the explicitly named uploaded project folder.
    assert PipAuditAdapter._requirements_path(profile) == req


def test_partial_repeat_comparison_and_upload_digest(tmp_path):
    from security_scanner.db import ScannerDB
    from security_scanner.models import ToolRun, ToolStatus
    root1 = tmp_path / "workspaces" / "upload-scan-20261222120000-aaaaaa"
    root2 = tmp_path / "workspaces" / "upload-scan-20261222120100-bbbbbb"
    root3 = tmp_path / "workspaces" / "upload-scan-20261222120200-cccccc"
    ws1, ws2, ws3 = root1 / "proj", root2 / "proj", root3 / "proj"
    for ws, text in ((ws1, "same"), (ws2, "same"), (ws3, "different")):
        ws.mkdir(parents=True)
        (ws / "app.py").write_text(text, encoding="utf-8")
    db = ScannerDB(tmp_path / "scanner.db")
    prof = ProjectProfile(source="proj", workspace_path=str(root1), languages=["python"], selected_tools=["bandit", "trivy"])
    f1 = Finding("bandit", "B101", "assert_used", Severity.LOW, file_path=str(ws1 / "app.py"), line=1, redacted_evidence="assert a")
    snap = {"fingerprint_schema": 2, "scan_profile": "deep", "raw_findings": 1, "engine_snapshot": {"bandit": {"version": "1.9.4"}}}
    runs = [ToolRun("bandit", ToolStatus.PASS, 1, 1), ToolRun("trivy", ToolStatus.PARTIAL, 1, 0)]
    db.create_scan("p1", prof, "2026-12-22T10:00:00+00:00")
    db.finish_scan("p1", "PARTIAL", "2026-12-22T10:00:05+00:00", 5, runs, [f1], snap)
    prof2 = ProjectProfile(source="proj", workspace_path=str(root2), languages=["python"], selected_tools=["bandit", "trivy"])
    f2 = Finding("bandit", "B101", "assert_used", Severity.LOW, file_path=str(ws2 / "app.py"), line=1, redacted_evidence="assert a")
    db.create_scan("p2", prof2, "2026-12-22T10:05:00+00:00")
    db.finish_scan("p2", "PARTIAL", "2026-12-22T10:05:05+00:00", 5, runs, [f2], snap)
    diff = db.compare_with_previous("p2")
    assert diff["previous_scan_id"] == "p1" and len(diff["persisting"]) == 1 and not diff["resolved"]
    # Same folder name but different contents must not be treated as comparable.
    prof3 = ProjectProfile(source="proj", workspace_path=str(root3), languages=["python"], selected_tools=["bandit", "trivy"])
    f3 = Finding("bandit", "B101", "assert_used", Severity.LOW, file_path=str(ws3 / "app.py"), line=1, redacted_evidence="assert a")
    db.create_scan("p3", prof3, "2026-12-22T10:10:00+00:00")
    db.finish_scan("p3", "PARTIAL", "2026-12-22T10:10:05+00:00", 5, runs, [f3], snap)
    diff3 = db.compare_with_previous("p3")
    assert diff3["previous_scan_id"] is None and len(diff3["new"]) == 1 and not diff3["resolved"] and not diff3["unassessed"]


def test_suffixed_github_workspace_is_comparable(tmp_path):
    from security_scanner.project_identity import project_key, scan_name, workspace_kind
    ws = tmp_path / "workspaces" / "gh-753adb4b4720-222be4fefc0b"
    ws.mkdir(parents=True)
    (ws / ".repo_name").write_text("tbrlpld/flaskr", encoding="utf-8")
    scan = {"project_source": "tbrlpld/flaskr", "workspace_path": str(ws)}
    assert workspace_kind(str(ws)) == "github"
    assert project_key(scan) == ("github", "tbrlpld/flaskr")
    assert scan_name(scan) == "tbrlpld/flaskr"


def test_scan_report_consistency_and_no_baseline(web_env, tmp_path):
    web, _ = web_env
    from security_scanner.db import ScannerDB
    from security_scanner.finding_view import Reviews
    db = ScannerDB(tmp_path / "scanner.db")
    profile = ProjectProfile(source="demo", workspace_path=str(tmp_path / "ws"), languages=["python"])
    db.create_scan("scan-first", profile, "2026-12-22T10:00:00+00:00")
    findings = [Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_a.py", line=3, redacted_evidence="assert a")]
    db.finish_scan("scan-first", "COMPLETED", "2026-12-22T10:00:05+00:00", 5, [ToolRun("bandit", ToolStatus.PASS, 1, 2)],
                   findings, {"fingerprint_schema": 2, "raw_findings": 2, "total_findings": 1, "scan_profile": "deep", "engine_snapshot": {}})
    diff = db.compare_with_previous("scan-first")
    assert diff["previous_scan_id"] is None and len(diff["new"]) == 1
    annot = Reviews(tmp_path / "reviews.json").annotate(db.get_scan("scan-first"), "tr")
    ctx = present_report(db.get_scan("scan-first"), annot, "tr")
    assert ctx["has_baseline"] is False and ctx["raw_count"] == 2 and ctx["unique_count"] == 1


def test_engine_admin_ui_contract():
    root = Path(__file__).resolve().parents[1] / "src" / "security_scanner"
    js = (root / "static" / "engine-admin.js").read_text(encoding="utf-8")
    css = (root / "static" / "app.css").read_text(encoding="utf-8")
    html = (root / "templates" / "engine_settings.html").read_text(encoding="utf-8")
    index = (root / "templates" / "index.html").read_text(encoding="utf-8")
    # Root cause guards: no dead bridge port, selection not tied to update_available,
    # indeterminate/select-all/clear/import/rollback flows present.
    assert "8091" not in js and "engine-catalog" not in js
    assert "c.disabled = working || !selectable" in js
    assert "x.update_available" not in js.split("function checkboxFor", 1)[1].split("function actionButton", 1)[0]
    assert "indeterminate" in js and "select-all-engines" in js and "clear-engines" in js
    assert "engine-import" in js and "rollback" in js and "indeterminate" in js
    assert "engine-overview-table" in index and "engine-admin-table" in html
    assert "display_name" in js
    # single visible logo rules and compact mobile engine styles remain present
    assert ".brand-lockup .brand-dark" in css and "brand-mobile" in css
    assert "@media(max-width:767.98px)" in css and "engine-overview-table" in css
