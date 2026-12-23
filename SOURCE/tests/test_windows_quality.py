"""v1.0.1 quality regressions: OSV offline handling, report semantics, i18n and layout."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security_scanner import PRODUCT_RELEASE, report_product
from security_scanner.adapters import ADAPTERS
from security_scanner.adapters import gitleaks_adapter
from security_scanner.adapters.gitleaks_adapter import GitleaksAdapter
from security_scanner.finding_view import (
    CONTEXT_ASSESSMENTS, _GUIDE, _REASON, context_assessment, finding_counts, guidance, Reviews,
)
from security_scanner.models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from security_scanner.redaction import mask_secret, redact_text
from security_scanner.report_presentation import (
    DATA_STATE_LABELS, _semver_key, present_report,
)
from security_scanner.reporting import (
    LABELS, SEVERITY_LABELS, STATUS_LABELS, reason_label, tool_label,
)


def _client_templates():
    from security_scanner import web
    return web.templates.env


def _scan(findings, *, summary=None, runs=None, started="2026-12-23T10:00:00+00:00"):
    base = {
        "id": "scan-quality-test",
        "status": "COMPLETED",
        "project_source": "demo",
        "workspace_path": "/ws",
        "started_at": started,
        "duration_sec": 1.25,
        "summary": {
            "fingerprint_schema": 2,
            "raw_findings": len(findings),
            "total_findings": len(findings),
            "scan_profile": "standard",
            "by_severity": {},
            "coverage": {"files_count": 2, "bytes_total": 100},
            "engine_snapshot": {},
            **(summary or {}),
        },
        "tool_runs": [r.to_dict() if hasattr(r, "to_dict") else r for r in (runs or [])],
        "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in findings],
    }
    return base


def _render_report(tmp_path, findings, lang, *, summary=None, runs=None, mode="detail", started="2026-12-23T10:00:00+00:00"):
    scan = _scan(findings, summary=summary, runs=runs, started=started)
    reviewer = Reviews(tmp_path / f"reviews-{lang}.json")
    annotated = reviewer.annotate(scan, lang)
    scan["finding_counts"] = finding_counts(scan, annotated)
    ctx = present_report(scan, annotated, lang)
    return _client_templates().get_template("print_report.html").render(
        scan=scan, findings=annotated, diff={"new": [], "resolved": [], "persisting": [], "previous_scan_id": None},
        has_baseline=False, lang=lang, mode=mode, project_title="demo", standalone=True,
        counts=scan["finding_counts"], report_timezone="UTC", **{k: v for k, v in ctx.items() if k != "has_baseline"},
    )


def test_quality_osv_offline_skips_missing_ecosystem_without_exit_127(tmp_path, monkeypatch):
    assert "osv" in ADAPTERS
    project = tmp_path / "Proje Türkçe boşluk"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (project / "package-lock.json").write_text(json.dumps({
        "name": "demo", "version": "1.0.0", "lockfileVersion": 3,
        "packages": {"": {"name": "demo", "version": "1.0.0"}, "node_modules/lodash": {"version": "4.17.4"}},
    }), encoding="utf-8")
    adapter = ADAPTERS["osv"]
    ok, version = adapter.is_available()
    if not ok:
        pytest.skip(version)
    raw = tmp_path / "raw"
    raw.mkdir()
    profile = ProjectProfile(source="demo", workspace_path=str(project), languages=["python", "javascript"], has_lockfiles=True)
    run, findings = adapter.run(profile, raw)
    assert run.status.value == "PARTIAL"
    assert "Engine exit 127" not in run.reason
    assert "npm lockfiles skipped offline" in run.reason
    assert "Explicit local lockfile inputs: 1" in run.reason
    assert findings and all(f.tool == "osv" and f.rule_id.startswith("CVE-") for f in findings)
    assert "npm kilit dosyaları çevrimdışı atlandı" in reason_label(run.reason, "tr")
    # If the only lockfile belongs to an ecosystem without offline data, do not invoke the engine.
    only_npm = tmp_path / "only-npm"
    only_npm.mkdir()
    (only_npm / "package-lock.json").write_text((project / "package-lock.json").read_text(encoding="utf-8"), encoding="utf-8")
    profile2 = ProjectProfile(source="only-npm", workspace_path=str(only_npm), languages=["javascript"], has_lockfiles=True)
    run2, findings2 = adapter.run(profile2, raw)
    assert run2.status.value == "PARTIAL" and findings2 == []
    assert "npm lockfiles skipped offline" in run2.reason and "Engine exit 127" not in run2.reason


def test_quality_zizmor_context_notes_and_real_cve_context():
    def finding(tool, rule, severity="HIGH", **extra):
        return {"tool": tool, "rule_id": rule, "title": rule, "severity": severity,
                "file_path": "/ws/.github/workflows/ci.yml", "redacted_evidence": "x", **extra}

    notes = {}
    for rule in ("unpinned-uses", "template-injection", "excessive-permissions", "artipacked"):
        tr = context_assessment(finding("zizmor", rule), "ci", "tr")
        en = context_assessment(finding("zizmor", rule), "ci", "en")
        assert tr["context_assessment"] == "security_hardening"
        assert en["context_assessment"] == "security_hardening"
        assert tr["context_note"] and en["context_note"]
        notes[rule] = (tr["context_note"], en["context_note"])
    assert len({v[0] for v in notes.values()}) == 4
    assert len({v[1] for v in notes.values()}) == 4
    assert "token" in notes["excessive-permissions"][0].lower()
    assert "artifact" in notes["artipacked"][0].lower()
    assert "şablon" in notes["template-injection"][0].lower()
    # Unknown zizmor rule falls back to the neutral CI/CD note.
    neutral = context_assessment(finding("zizmor", "some-other-rule"), "ci", "tr")
    assert neutral["context_assessment"] == "ci_cd" and "CI/CD iş akışı" in neutral["context_note"]
    # Medium/low real advisories are vulnerabilities / real risk, not hardening.
    for sev in ("MEDIUM", "LOW"):
        for tool, rule in (("trivy", "CVE-2026-112943"), ("osv", "CVE-2026-110180"), ("trivy", "GHSA-xxxx-yyyy-zzzz")):
            f = {"tool": tool, "rule_id": rule, "title": "pkg: " + rule, "severity": sev,
                 "file_path": "/ws/package-lock.json", "redacted_evidence": "pkg==1.0"}
            c = context_assessment(f, "production_candidate", "tr")
            assert c["context_assessment"] == "real_security_risk", (tool, rule, sev, c)
            assert c["context_note"] == ""
            assert _REASON["advisory"][0] == "Bilinen güvenlik duyurusu; etkilenen bileşen sürümünü, kullanım bağlamını ve düzeltilmiş sürümü doğrulayın."
            assert _REASON["advisory"][0].count("doğrulayın") == 1
    ck = context_assessment({"tool": "checkov", "rule_id": "CKV2_GHA_1", "title": "permissions", "severity": "MEDIUM",
                             "file_path": "/ws/.github/workflows/ci.yml", "redacted_evidence": "permissions: write-all"}, "ci", "tr")
    assert ck["context_assessment"] == "ci_cd" and "CI/CD" in ck["context_note"]
    assert context_assessment({"tool": "zizmor", "rule_id": "x", "severity": "LOW"}, "production_candidate", "tr")["context_note"].startswith("Bağlamsal değerlendirme motor risk düzeyinden ayrıdır")
    assert "SSRF" in guidance({"rule_id": "CWE-918"}, "tr")["explanation"]


def test_quality_package_semver_and_table_column_order(tmp_path):
    assert sorted(["7.5.10", "7.5.3", "8.10.2", "8.5.0", "2.18.0", "2.3.1", "unknown"], key=_semver_key) == [
        "2.3.1", "2.18.0", "7.5.3", "7.5.10", "8.5.0", "8.10.2", "unknown"]
    findings = [
        Finding("trivy", f"CVE-2026-{2000 + idx}", f"samepkg: CVE-2026-{2000 + idx}", Severity.HIGH,
                file_path="/ws/package-lock.json", line=idx + 1, redacted_evidence="samepkg==1.0",
                remediation=f"Fixed in: {v}")
        for idx, v in enumerate(("7.5.10", "7.5.3", "8.10.2", "8.5.0", "2.18.0", "2.3.1", "unknown"))
    ]
    scan = _scan(findings)
    annotated = Reviews(tmp_path / "reviews.json").annotate(scan, "tr")
    ctx = present_report(scan, annotated, "tr")
    group = next(g for g in ctx["package_groups"] if g["component"] == "samepkg")
    assert group["fixed"] == ["2.3.1", "2.18.0", "7.5.3", "7.5.10", "8.5.0", "8.10.2"]
    html_tr = _render_report(tmp_path, findings, "tr")
    html_en = _render_report(tmp_path, findings, "en")
    tr_packages = html_tr.split('class="packages"', 1)[1].split("</table>", 1)[0]
    en_packages = html_en.split('class="packages"', 1)[1].split("</table>", 1)[0]
    assert tr_packages.index(">Önem</th>") < tr_packages.index(">Adet</th>")
    assert en_packages.index(">Severity</th>") < en_packages.index(">Count</th>")
    assert 'class="packages"' in html_tr and 'class="packages"' in html_en
    # Severity value precedes count value in each package row.
    row = html_tr.split('class="packages"', 1)[1].split("</tbody>", 1)[0]
    assert re.search(r"<td>YÜKSEK</td><td>7</td>", row)
    assert "2.18.0, 7.5.3, 7.5.10, 8.5.0, 8.10.2" in row


def test_quality_priority_group_locations_and_group_numbering(tmp_path):
    findings = [
        Finding("trivy", "CVE-2015-9235", "jsonwebtoken: CVE-2015-9235", Severity.HIGH,
                file_path="/ws/package-lock.json", line=12, redacted_evidence="jsonwebtoken==8.5.1"),
        Finding("trivy", "CVE-2015-9235", "jsonwebtoken: CVE-2015-9235", Severity.HIGH,
                file_path="/ws/package-lock.json", line=40, redacted_evidence="jsonwebtoken==8.5.1"),
        Finding("trivy", "CVE-2016-9999", "jsonwebtoken: CVE-2015-9235", Severity.HIGH,
                file_path="/ws/frontend/package-lock.json", line=5, redacted_evidence="other==1.0"),
        Finding("trivy", "CVE-2026-1000", "pkg-a: CVE-2026-1000", Severity.MEDIUM,
                file_path="/ws/package-lock.json", line=2, redacted_evidence="pkg-a==1.0"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_a.py", line=3,
                redacted_evidence="assert x"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_b.py", line=8,
                redacted_evidence="assert y"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_c.py", line=9,
                redacted_evidence="assert z"),
    ]
    scan = _scan(findings)
    annotated = Reviews(tmp_path / "reviews.json").annotate(scan, "tr")
    ctx = present_report(scan, annotated, "tr")
    jwt_item = next(item for item in ctx["priority_items"] if item["finding"]["rule_id"] == "CVE-2015-9235")
    assert jwt_item["count"] == 2
    assert jwt_item["locations"] == ["package-lock.json:12", "package-lock.json:40"]
    assert all("frontend" not in loc for loc in jwt_item["locations"])
    grouped = [entry for _risk, entries in ctx["detail_risk_groups"] for entry in entries if entry["grouped"]]
    assert grouped and [entry["group_no"] for entry in grouped] == list(range(1, len(grouped) + 1))
    html_text = _render_report(tmp_path, findings, "tr")
    assert "Grup 1 (2 bulgu)" in html_text
    assert not re.search(r">\d+–\d+\.\s", html_text)


def test_quality_gitleaks_single_redaction_and_empty_report_cards(tmp_path, monkeypatch):
    assert mask_secret("REDACTED") == "REDACTED"
    assert mask_secret("***REDACTED***") == "***REDACTED***"
    assert "RED***" not in redact_text(f"match={mask_secret('REDACTED')}")
    fake_bin = tmp_path / "gitleaks.exe"
    fake_bin.write_bytes(b"MZ")
    adapter = GitleaksAdapter()
    monkeypatch.setattr(gitleaks_adapter, "engine_path", lambda *_args, **_kwargs: fake_bin)

    def fake_run_cmd(cmd, **kwargs):
        out = Path(cmd[cmd.index("--report-path") + 1])
        out.write_text(json.dumps([{
            "RuleID": "generic-api-key", "Description": "Detected secret", "File": "config.txt",
            "StartLine": 2, "Secret": "REDACTED",
        }]), encoding="utf-8")
        return 0, "", "", False

    monkeypatch.setattr(gitleaks_adapter, "run_cmd", fake_run_cmd)
    raw = tmp_path / "raw"
    raw.mkdir()
    run, findings = adapter.run(ProjectProfile(source="demo", workspace_path=str(tmp_path)), raw)
    assert run.status.value == "PASS" and len(findings) == 1
    assert findings[0].redacted_evidence == "match=REDACTED"
    assert "RED***REDACTED***ED" not in findings[0].redacted_evidence

    empty_tr = _render_report(tmp_path, [], "tr", summary={"by_severity": {}, "total_findings": 0, "raw_findings": 0})
    empty_en = _render_report(tmp_path, [], "en", summary={"by_severity": {}, "total_findings": 0, "raw_findings": 0})
    assert 'En yüksek öncelik<strong>Yok</strong>' in empty_tr
    assert 'Highest priority<strong>None</strong>' in empty_en
    assert PRODUCT_RELEASE == "1.1.0-win-native" and report_product()["version"] == "1.1.0-win-native"
    assert "v1.1.0-win-native" in empty_tr and "v1.1.0-win-native" in empty_en
    packaging = Path(__file__).resolve().parents[2] / "packaging"
    assert '#define AppVersion "1.1.0-win-native"' in (packaging / "SecureOrNot.iss").read_text(encoding="utf-8")
    assert "VersionInfoVersion=1.1.0.0" in (packaging / "SecureOrNot.iss").read_text(encoding="utf-8")
    assert "StringStruct('ProductVersion', '1.1.0-win-native')" in (packaging / "version_info.txt").read_text(encoding="utf-8")
    assert 'name="SecureOrNot.Desktop"' in (packaging / "SecureOrNot.manifest").read_text(encoding="utf-8")


def test_quality_i18n_parity_percent_siz_and_layout(tmp_path):
    assert set(STATUS_LABELS["tr"]) == set(STATUS_LABELS["en"])
    assert set(SEVERITY_LABELS["tr"]) == set(SEVERITY_LABELS["en"])
    assert set(LABELS["tr"]) == set(LABELS["en"])
    assert all(len(v) == 2 for v in DATA_STATE_LABELS.values())
    assert all(len(v) == 2 for v in CONTEXT_ASSESSMENTS.values())
    assert all(len(v) == 2 for v in _REASON.values())
    assert all(len(v) == 4 and all(isinstance(x, str) and x for x in v) for v in _GUIDE.values())
    for key in ("CWE-918", "unpinned-uses", "template-injection", "artipacked", "excessive-permissions",
                "cache-poisoning", "adhoc-packages", "archived-uses", "superfluous-actions",
                "AWS-0001", "DS-0002", "CKV_AWS_18", "CKV2_GHA_1", "DL3008", "actionlint-expression"):
        assert key in _GUIDE, key
    # Turkish guidance uses the polite second-person plural, not singular imperatives.
    singular = re.compile(r"(?i)\b(doğrula|kullan|sınırla|kaçın|koru|işleme|belirle|tanımla|pinle|incele|düzelt|kaldır|aktar|kaydet|aç|kapat|seç|sil)\b")
    for key, pair in _GUIDE.items():
        for text in (pair[0], pair[2]):
            assert not singular.search(text), (key, text)
    for vals in _REASON.values():
        assert not singular.search(vals[0]), vals[0]
    findings = [
        Finding("trivy", "CVE-2026-112943", "vite: CVE-2026-112943", Severity.MEDIUM,
                file_path="/ws/package-lock.json", line=3, remediation="Fixed in: 7.5.10, 7.5.3"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_a.py", line=2,
                redacted_evidence="assert x"),
        Finding("bandit", "B101", "assert_used", Severity.LOW, file_path="/ws/tests/test_b.py", line=4,
                redacted_evidence="assert y"),
    ]
    tr = _render_report(tmp_path, findings, "tr")
    en = _render_report(tmp_path, findings, "en")
    assert "%0,0" in tr and "0,0%" not in tr
    assert "0.0%" in en
    assert re.search(r"%[0-9]+,[0-9]+", tr) and re.search(r"[0-9]+\.[0-9]+%", en)
    assert 'class="nowrap">Benzersiz</th>' in tr and 'class="nowrap">Unique</th>' in en
    assert 'class="nowrap">İnceleme</th>' in tr and 'class="nowrap">Review</th>' in en
    assert 'class="nowrap">Severity</th>' in en and 'class="nowrap">Confidence</th>' in en
    assert 'class="nowrap">Önem</th>' in tr and 'class="nowrap">Güven</th>' in tr
    assert '<td class="nowrap">İncelenmedi' in tr and '<td class="nowrap">Unreviewed' in en
    assert "white-space:nowrap" in tr and "overflow-wrap:normal" in tr
    assert "Benzersiz" in tr and "İnceleme" in tr and "İncelenmedi" in tr
    assert "dosya" not in en.lower() and "motor" not in en.lower() and "incelenmedi" not in en.lower()
    assert "dosya" in tr.lower() and "motor" in tr.lower()
    assert "En yüksek öncelik" in tr and "Highest priority" in en
    assert "Özgün motor başlığı" in tr and ">assert_used<" in tr
    assert "Original engine title" not in en and "Python assert statement used." in en
    assert "%" in tr


def test_quality_trivy_freshness_near_expiry_and_expired_never_auto_updates(tmp_path):
    start = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    near = (start + timedelta(seconds=21)).isoformat().replace("+00:00", "Z")
    findings = [Finding("trivy", "CVE-2020-1", "pkg: CVE-2020-1", Severity.MEDIUM, file_path="/ws/requirements.txt")]
    summary = {
        "engine_snapshot": {"trivy": {"version": "0.77.0", "data": {
            "db": {"Version": 2, "UpdatedAt": "2026-12-22T12:00:00Z", "NextUpdate": near},
            "java-db": {"status": "not_available"}, "policy": {"status": "not_available"}},
            "health": {"status": "current", "model": "official_db_expiry"}}},
    }
    runs = [ToolRun("trivy", ToolStatus.PASS, 1.0, 1)]
    scan = _scan(findings, summary=summary, runs=runs, started=start.isoformat())
    annotated = Reviews(tmp_path / "r-near.json").annotate(scan, "tr")
    ctx = present_report(scan, annotated, "tr")
    trivy = next(e for e in ctx["engine_rows"] if e["tool"] == "trivy")
    assert [d["state"] for d in trivy["datasets"]] == ["valid", "not_required", "not_required"]
    html_near = _render_report(tmp_path, findings, "tr", summary=summary, runs=runs, started=start.isoformat())
    assert "Geçerlilik sonu" in html_near and "23.12.2026" in html_near
    stale_summary = {
        "engine_snapshot": {"trivy": {"version": "0.77.0", "data": {
            "db": {"Version": 2, "UpdatedAt": "2026-12-20T12:00:00Z", "NextUpdate": "2026-12-21T12:00:00Z"},
            "java-db": {"status": "not_available"}, "policy": {"status": "not_available"}},
            "health": {"status": "stale", "model": "official_db_expiry"}}},
    }
    stale_scan = _scan(findings, summary=stale_summary, runs=runs, started=start.isoformat())
    stale_annot = Reviews(tmp_path / "r-stale.json").annotate(stale_scan, "tr")
    stale_ctx = present_report(stale_scan, stale_annot, "tr")
    trivy_stale = next(e for e in stale_ctx["engine_rows"] if e["tool"] == "trivy")
    assert trivy_stale["datasets"][0]["state"] == "expired" and stale_ctx["data_flags"]
    # The unrelated Java index / policy tiles stay "not required", not "expired".
    assert trivy_stale["datasets"][1]["state"] == "not_required" and trivy_stale["datasets"][2]["state"] == "not_required"
    stale_scan_with_warning = _scan(findings, summary={**stale_summary, "data_warnings": [
        {"engine": "trivy", "label_tr": "Eski", "label_en": "Stale", "detail_tr": "Trivy veritabanının resmî geçerlilik sonu geçti.",
         "detail_en": "Trivy database official validity end has passed."}]}, runs=runs, started=start.isoformat())
    stale_annot2 = Reviews(tmp_path / "r-stale2.json").annotate(stale_scan_with_warning, "tr")
    stale_ctx2 = present_report(stale_scan_with_warning, stale_annot2, "tr")
    assert stale_ctx2["data_warning_rows"] and not stale_ctx2["data_flags"]
    source = Path(__file__).resolve().parents[1] / "src" / "security_scanner" / "adapters" / "trivy_adapter.py"
    adapter_src = source.read_text(encoding="utf-8")
    assert "--offline-scan" in adapter_src and "--skip-db-update" in adapter_src
    assert "update_db" not in adapter_src and "download" not in adapter_src.lower()
