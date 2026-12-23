"""v1.1.0 TR/EN i18n parity: dictionaries, Foxguard context/guidance and rendered report labels."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from security_scanner import data_health, finding_view
from security_scanner.finding_view import (
    CONTEXT_ASSESSMENTS, _GUIDE, _REASON, Reviews, finding_counts,
)
from security_scanner.models import Finding, Severity, ToolRun, ToolStatus
from security_scanner.report_presentation import DATA_STATE_LABELS, present_report
from security_scanner.reporting import LABELS, SEVERITY_LABELS, STATUS_LABELS, reason_label, tool_label

ROOT = Path(__file__).resolve().parents[2]
PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}|%[sdif]")
REASON_TR = "Offline SAST only; SCA/secrets/PQC modes disabled"
REASON_TRANS = "Yalnız çevrimdışı SAST; SCA/gizli bilgi/PQC kipleri kapalı"


def _dictionary_pairs():
    pairs = []

    def add(name, tr, en):
        pairs.append((name, tr, en))

    for obj_name, obj in (("STATUS_LABELS", STATUS_LABELS), ("SEVERITY_LABELS", SEVERITY_LABELS)):
        assert set(obj["tr"]) == set(obj["en"]), obj_name
        for key in sorted(obj["tr"]):
            add(f"{obj_name}.{key}", obj["tr"][key], obj["en"][key])
    assert set(LABELS["tr"]) == set(LABELS["en"])
    for key in sorted(LABELS["tr"]):
        add(f"LABELS.{key}", LABELS["tr"][key], LABELS["en"][key])
    for key, value in DATA_STATE_LABELS.items():
        assert len(value) == 2
        add(f"DATA_STATE_LABELS.{key}", value[0], value[1])
    for obj_name, obj in (("CONTEXT_ASSESSMENTS", CONTEXT_ASSESSMENTS), ("_REASON", _REASON)):
        for key, value in obj.items():
            assert len(value) == 2
            add(f"{obj_name}.{key}", value[0], value[1])
    for key, value in _GUIDE.items():
        assert len(value) == 4, key
        add(f"_GUIDE.{key}.title", value[0], value[1])
        add(f"_GUIDE.{key}.action", value[2], value[3])
    return pairs


def test_modern_dictionary_parity_no_empty_no_placeholder_mismatch():
    pairs = _dictionary_pairs()
    assert len(pairs) >= 220
    empty = [name for name, tr, en in pairs if not str(tr).strip() or not str(en).strip()]
    mismatches = []
    for name, tr, en in pairs:
        if set(PLACEHOLDER.findall(str(tr))) != set(PLACEHOLDER.findall(str(en))):
            mismatches.append((name, sorted(set(PLACEHOLDER.findall(str(tr)))), sorted(set(PLACEHOLDER.findall(str(en))))))
    assert empty == []
    assert mismatches == []
    for key in ("CWE-95", "CWE-94", "CWE-502", "CWE-78", "CWE-798", "CWE-20"):
        assert key in _GUIDE
        assert all(str(part).strip() for part in _GUIDE[key]), key


def test_modern_foxguard_status_guidance_and_labels_are_bilingual():
    assert tool_label("foxguard") == "Foxguard"
    assert tool_label("foxguard, semgrep") == "Foxguard, semgrep"
    assert reason_label(REASON_TR, "en") == REASON_TR
    assert reason_label(REASON_TR, "tr") == REASON_TRANS
    assert "Foxguard çıkış kodu 2" == reason_label("Foxguard exit 2", "tr")
    assert "Foxguard sürüm bildirimi: 0.15.0" == reason_label("Foxguard reported version 0.15.0", "tr")
    assert "Uzun yol hedefi: Foxguard" in reason_label("Long-path target: Foxguard scanned via extended-length path", "tr")
    assert reason_label("Boş Foxguard çıktısı", "en") == "Empty Foxguard output"
    tr = finding_view.context_assessment({"tool": "foxguard", "rule_id": "py/no-eval", "severity": "CRITICAL",
                                          "file_path": "/ws/app.py", "description": "eval()"}, "production_candidate", "tr")
    en = finding_view.context_assessment({"tool": "foxguard", "rule_id": "py/no-eval", "severity": "CRITICAL",
                                          "file_path": "/ws/app.py", "description": "eval()"}, "production_candidate", "en")
    assert tr["context_assessment"] == en["context_assessment"] == "real_security_risk"
    assert "Foxguard" in tr["context_note"] and "Foxguard" in en["context_note"]
    low_tr = finding_view.context_assessment({"tool": "foxguard", "rule_id": "py/x", "severity": "LOW",
                                              "file_path": "/ws/app.py"}, "production_candidate", "tr")
    low_en = finding_view.context_assessment({"tool": "foxguard", "rule_id": "py/x", "severity": "LOW",
                                              "file_path": "/ws/app.py"}, "production_candidate", "en")
    assert low_tr["context_assessment"] == low_en["context_assessment"] == "security_hardening"
    # data_health labels for the new engine (TR + EN inline strings)
    home = Path(os.environ.get("SCANNER_HOME") or "")
    if home.is_dir() and (home / "managed" / "foxguard" / "active.json").is_file():
        h = data_health.engine_data_health("foxguard", home)
        assert h["status"] == "current" and h["model"] == "bundled_with_engine"
        assert "Foxguard" in h["detail_tr"] and "Foxguard" in h["detail_en"]
        assert h["source_tr"] != h["source_en"] and h["status_tr"] != h["status_en"]


def _scan(findings, lang, runs):
    return {
        "id": "scan-modern-i18n", "status": "COMPLETED", "project_source": "demo", "workspace_path": "/ws",
        "started_at": "2026-12-23T10:00:00+00:00", "duration_sec": 0.11,
        "summary": {"fingerprint_schema": 2, "raw_findings": len(findings), "total_findings": len(findings),
                    "scan_profile": "standard", "by_severity": {}, "coverage": {"files_count": 2, "bytes_total": 100},
                    "engine_snapshot": {"foxguard": {"version": "0.15.0", "data": {}, "health": {"status": "current", "model": "bundled_with_engine"}}}},
        "tool_runs": [r.to_dict() for r in runs],
        "findings": [f.to_dict() for f in findings],
    }


def test_modern_rendered_report_uses_translated_foxguard_text(tmp_path):
    from security_scanner import web
    findings = [Finding("foxguard", "go/taint-command-injection", "os.Args reaches exec.Command — untrusted input can inject OS commands",
                        Severity.CRITICAL, confidence="HIGH", cwe="CWE-78", file_path="/ws/go-app/main.go", line=12,
                        description="os.Args reaches exec.Command | Data flow: source: os.Args (line 12); sink: exec.Command (line 12)",
                        remediation="Pass arguments as separate elements.", redacted_evidence='cmd := exec.Command(os.Args[1], "-c", "echo python")')]
    runs = [ToolRun("foxguard", ToolStatus.PASS, 0.11, 1, reason=REASON_TR, version="0.15.0")]
    rendered = {}
    for lang in ("tr", "en"):
        scan = _scan(findings, lang, runs)
        annotated = Reviews(tmp_path / f"reviews-{lang}.json").annotate(scan, lang)
        if lang == "tr":
            assert annotated[0]["context_assessment"] == "real_security_risk"
            assert annotated[0]["explanation"] == "Olası işletim sistemi komut enjeksiyonu"
            assert annotated[0]["display_title"] == "Olası işletim sistemi komut enjeksiyonu"
        else:
            assert annotated[0]["explanation"] == "Potential OS command injection"
            assert annotated[0]["display_title"] == "os.Args reaches exec.Command — untrusted input can inject OS commands"
        scan["finding_counts"] = finding_counts(scan, annotated)
        ctx = present_report(scan, annotated, lang)
        rendered[lang] = web.templates.env.get_template("print_report.html").render(
            scan=scan, findings=annotated, diff={"new": [], "resolved": [], "persisting": [], "previous_scan_id": None},
            has_baseline=False, lang=lang, mode="detail", project_title="demo", standalone=True,
            counts=scan["finding_counts"], report_timezone="UTC", **{k: v for k, v in ctx.items() if k != "has_baseline"},
        )
    tr, en = rendered["tr"], rendered["en"]
    assert "Foxguard" in tr and "Foxguard" in en
    assert REASON_TRANS in tr and REASON_TR not in tr
    assert REASON_TR in en
    assert "Olası işletim sistemi komut enjeksiyonu" in tr
    assert "os.Args reaches exec.Command" in en
    assert re.search(r"%\d+,\d+", tr) and not re.search(r"\d+,\d+%", tr)
    assert re.search(r"\d+\.\d+%", en)
    # English scanner-authored labels must not leak into the Turkish render.
    for english in ("Engine results", "Severity", "Confidence", "Review", "Unreviewed", "Highest priority", "Details"):
        assert english not in tr, english
