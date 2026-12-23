"""Deterministic, offline PDF/HTML presentation without altering stored scan data."""
from __future__ import annotations

import re
from collections import Counter, OrderedDict, defaultdict
from .finding_view import category_label
from .redaction import redact_text
from .reporting import report_datetime, report_path, reason_label

RISK = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CONTEXT = {"production_candidate": 0, "deployment": 1, "ci": 2, "third_party": 3, "unknown": 4, "test": 5, "documentation": 6, "example": 7}
CONFIDENCE = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
DATA_NAMES = {
    "db": ("CVE veritabanı", "CVE database"),
    "java-db": ("Java paket dizini", "Java package index"),
    "policy": ("Yapılandırma kuralları", "Configuration rules"),
    "rules/semgrep": ("Semgrep kuralları", "Semgrep rules"),
    "db/pip-audit-pypi": ("Çevrimdışı PyPI duyuruları", "Offline PyPI advisories"),
    "db/retire": ("JavaScript bileşen verisi", "JavaScript component data"),
    "bundled policies": ("Motorla gelen kurallar", "Bundled policies"),
    "bundled cfg": ("Motorla gelen yapılandırma", "Bundled configuration"),
    "bundled CA stores": ("Paketlenmiş CA depoları", "Bundled CA stores"),
}
DEPENDENT = {"trivy", "semgrep", "pip_audit", "osv", "retire", "checkov", "cppcheck", "nuclei"}
DYNAMIC = {"nuclei", "zap", "sslyze", "wapiti"}

DATA_STATE_LABELS = {
    "valid": ("Geçerli", "Valid"),
    "expired": ("Süresi dolmuş", "Expired"),
    "missing": ("Eksik", "Missing"),
    "snapshot": ("Anlık görüntü — güncellik doğrulanamadı", "Snapshot — freshness unverified"),
    "not_required": ("Gerekli değil / kapsam dışı", "Not required / outside scope"),
    "unknown": ("Güncellik doğrulanamadı", "Freshness unverified"),
}


def clean(value):
    return redact_text(str(value or ""), max_len=None, preserve_whitespace=True)


def show_path(value, scan):
    return report_path(clean(value), scan)


def evidence_rows(f, scan):
    """Consolidate display-identical rows only; raw SQLite/JSON entries are kept."""
    primary = (str(f.get("rule_id") or ""), show_path(f.get("file_path"), scan),
               clean(f.get("url")), f.get("line") or 0, str(f.get("engine_severity") or ""),
               str(f.get("confidence") or ""), clean(f.get("redacted_evidence")).strip())
    seen = Counter()
    primary_repeat = 0
    engines = {t.strip() for t in str(f.get("tool") or "").split(",")}
    for row in f.get("engine_evidence", []):
        item = (clean(row.get("rule_id")), show_path(row.get("file_path"), scan), clean(row.get("url")),
                row.get("line") or 0, clean(row.get("severity")), clean(row.get("confidence")),
                clean(row.get("redacted_evidence")).strip())
        tool = clean(row.get("tool"))
        if len(engines) == 1 and tool in engines and item == primary:
            primary_repeat += 1
        else:
            seen[(tool, *item)] += 1
    return primary_repeat, [{"tool": k[0], "rule": k[1], "path": k[2] or k[3], "line": k[4],
                              "severity": k[5], "confidence": k[6], "text": k[7], "copies": n}
                             for k, n in seen.items()]


def evidence_row_for_json(row):
    return {k: clean(v) if isinstance(v, str) else v for k, v in row.items()}


def _dataset_state(tool, key, meta, languages, start, health):
    """Use engine-specific behaviour instead of one global TTL."""
    en_langs = {str(x).casefold() for x in (languages or [])}
    if str(meta.get("status") or "") == "not_available":
        if tool == "trivy" and key == "java-db" and not en_langs.intersection({"java", "kotlin", "scala", "groovy"}):
            return "not_required"
        if tool == "trivy" and key == "policy":
            return "not_required"
        return "missing"
    if health and health.get("status"):
        status = health["status"]
        if status == "current":
            return "valid"
        if status == "stale":
            return "expired"
        if status == "missing":
            return "missing"
        if status == "unverifiable":
            return "snapshot"
    if tool == "trivy" and key == "db":
        expiry = report_datetime(meta.get("NextUpdate"))
        if expiry and start:
            return "expired" if expiry < start else "valid"
        return "unknown"
    if tool == "semgrep" and key == "rules/semgrep":
        return "valid" if int(meta.get("files") or 0) >= 13 else "missing"
    if tool == "pip_audit" and key == "db/pip-audit-pypi":
        return "snapshot" if int(meta.get("entries") or 0) else "missing"
    if tool == "osv":
        return "snapshot" if meta else "missing"
    if tool == "retire" and key == "db/retire":
        return "snapshot" if meta and not str(meta.get("status") or "") == "not_available" else "missing"
    if tool in {"checkov", "cppcheck"}:
        return "valid" if meta else "missing"
    return "missing" if tool in DEPENDENT else "not_required"


def _semver_key(version):
    """Numeric semantic-version ordering; unparsable labels stay last in stable text order."""
    text = str(version or "").strip()
    if not text:
        return (1, (), "")
    core = []
    for token in text.split("-", 1)[0].split("+", 1)[0].split("."):
        if token.isdigit():
            core.append(int(token))
        else:
            match = re.match(r"^(\d+)", token)
            if not match:
                break
            core.append(int(match.group(1)))
            break
    if core:
        return (0, tuple(core), text.casefold())
    return (1, (), text.casefold())


def _package_groups(ordered, scan):
    """Group advisories of the same package with only engine-verified versions."""
    groups = {}
    for f in ordered:
        tools = {t.strip() for t in str(f.get("tool") or "").split(",")}
        rule = str(f.get("rule_id") or "")
        if not (tools & {"trivy", "osv", "pip_audit", "retire"}):
            continue
        if not re.match(r"^(CVE-|GHSA-|PYSEC-|OSV-)", rule, re.I):
            continue
        title = str(f.get("title") or "")
        component = title.split(":", 1)[0].strip() if ":" in title else ""
        if not re.fullmatch(r"[a-zA-Z0-9@_.+/-]{1,128}", component or ""):
            component = (show_path(f.get("file_path"), scan) or "Bağımlılık").split("/")[-1]
        key = (component.casefold(), show_path(f.get("file_path"), scan))
        item = groups.setdefault(key, {
            "component": component, "file": show_path(f.get("file_path"), scan),
            "cves": [], "severity": "INFO", "affected": set(), "fixed": set(),
            "cvss": "", "locations": set(), "unfixed": False,
        })
        sev = str(f.get("engine_severity") or f.get("severity") or "INFO")
        if sev in RISK and RISK.index(sev) < RISK.index(item["severity"]):
            item["severity"] = sev
        item["cves"].append(rule.upper())
        evidence = str(f.get("redacted_evidence") or "")
        match = re.search(r"==\s*([A-Za-z0-9_.+!-]+)", evidence)
        if match:
            item["affected"].add(match.group(1))
        remediation = str(f.get("remediation") or "")
        fixed = re.search(r"Fixed in:\s*([^\n]+)", remediation, re.I)
        if fixed:
            for version in re.split(r",\s*", fixed.group(1).strip()):
                if re.fullmatch(r"[A-Za-z0-9_.+!-]+", version) and version.lower() not in {"unknown", "n/a", "none"}:
                    item["fixed"].add(version)
        else:
            item["unfixed"] = True
        if f.get("location"):
            item["locations"].add(f["location"] + (f":{f['line']}" if f.get("line") else ""))
    result = []
    for item in groups.values():
        item["cves"] = sorted(set(item["cves"]))
        item["affected"] = sorted(item["affected"])
        item["fixed"] = sorted(item["fixed"], key=_semver_key)
        item["advisory_count"] = len(item["cves"])
        result.append(item)
    result.sort(key=lambda x: (RISK.index(x["severity"]), x["component"].casefold()))
    return result


def present_report(scan, findings, lang):
    en = lang == "en"
    start = report_datetime(scan.get("started_at"))

    def identity(f):
        return (show_path(f.get("file_path"), scan).casefold(), f.get("line") or 0,
                str(f.get("rule_id") or ""), str(f.get("tool") or ""), str(f.get("fingerprint") or ""),
                f.get("id") or 0)

    def copy(f):
        trimmed = dict(f)
        for k, v in f.items():
            if isinstance(v, str):
                trimmed[k] = clean(v)
        trimmed["short_block"] = sum(len(str(f.get(key) or "")) for key in
            ("description", "remediation", "redacted_evidence", "title")) < 550 and not f.get("engine_evidence")
        trimmed["location"] = show_path(f.get("file_path"), scan) or clean(f.get("url"))
        trimmed["primary_repeat"], trimmed["coalesced"] = evidence_rows(f, scan)
        return trimmed

    ordered = sorted((copy(f) for f in findings),
                     key=lambda f: (RISK.index(f["assessed_severity"]), *identity(f)))
    # Preserve numbering across severity sections, regardless of review state.
    groups = defaultdict(list)
    for pos, f in enumerate(ordered, 1):
        f["display_index"] = pos
        groups[f["assessed_severity"]].append(f)
    status_counts = Counter(clean(t.get("status")) for t in scan.get("tool_runs", []))
    active = [f for f in ordered if f["review"]["status"] != "false_positive"]
    priorities = sorted((f for f in active if f["assessed_severity"] in RISK[:3]),
        key=lambda f: (RISK.index(f["assessed_severity"]), CONTEXT.get(f["category"], 9), CONFIDENCE.get(f.get("confidence"), 9), *identity(f)))
    priority_groups = {}
    for f in priorities:
        codes = tuple(x["id"] for x in f["references"] if x["id"].startswith("CVE-"))
        key = (f["assessed_severity"], f["category"], f["context_assessment"], f["display_title"], codes)
        if key in priority_groups:
            priority_groups[key]["count"] += 1
        else:
            priority_groups[key] = {"finding": f, "count": 1, "category": category_label(f["category"], lang), "locations": []}
        location = f["location"] + (f":{f['line']}" if f.get("line") else "") if f.get("location") else ""
        if location and location not in priority_groups[key]["locations"]:
            priority_groups[key]["locations"].append(location)
    counts = Counter(f["assessed_severity"] for f in ordered)
    distro = Counter(t.strip() for f in ordered for t in str(f["tool"]).split(","))
    context = Counter(f["category"] for f in ordered)
    context_assessment = Counter(f.get("context_assessment_label") or f.get("context_assessment", "") for f in ordered)
    snapshots = scan.get("summary", {}).get("engine_snapshot", {})
    profile = scan.get("profile", {})
    languages = profile.get("languages") or []
    raw_by_tool = {str(t.get("tool")): int(t.get("findings_count") or 0) for t in scan.get("tool_runs", [])}
    engine_rows = []
    for raw in scan.get("tool_runs", []):
        tool = clean(raw["tool"])
        spec = snapshots.get(tool) or {}
        health = spec.get("health") or {}
        datasets = []
        for key, meta in (spec.get("data") or {}).items():
            if not isinstance(meta, dict):
                continue
            label = DATA_NAMES.get(key)
            if label:
                label = label[en]
            elif key.startswith("OSV "):
                label = key if en else f"OSV {key[4:]} anlık görüntüsü"
            else:
                label = clean(key)
            expiry = report_datetime(meta.get("NextUpdate"))
            published = next((d for k in ("UpdatedAt", "modified", "last_modified") if (d := report_datetime(meta.get(k)))), None)
            imported = report_datetime(meta.get("ImportedAt"))
            downloaded = report_datetime(meta.get("DownloadedAt"))
            state = _dataset_state(tool, key, meta, languages, start, health if spec.get("health") else None)
            revision = clean(meta.get("sha256") or meta.get("Version") or (meta.get("status") if meta.get("status") != "not_available" else ""))[:64]
            datasets.append({"label": label, "state": state, "state_label": DATA_STATE_LABELS[state][en],
                             "published": published, "expires": expiry, "imported": imported,
                             "downloaded": downloaded, "revision": revision})
        if not datasets:
            fallback = "missing" if tool in DEPENDENT else "not_required"
            datasets.append({"label": "", "state": fallback, "state_label": DATA_STATE_LABELS[fallback][en]})
        engine_rows.append({"tool": tool, "version": clean(raw.get("version") or spec.get("version")),
                            "status": clean(raw.get("status")), "reason": clean(raw.get("reason")),
                            "localized_reason": reason_label(clean(raw.get("reason")), lang),
                            "count": distro[tool], "raw_count": raw_by_tool.get(tool, 0),
                            "datasets": datasets})
    pip = next((r for r in engine_rows if r["tool"] == "pip_audit"), {})
    audit = re.fullmatch(r"Offline PyPI: (\d+) checked; (\d+) missing; (\d+) unsupported", pip.get("reason", ""))
    for item in priority_groups.values():
        f = item["finding"]
        advisory = any(x["id"].startswith("CVE-") for x in f["references"])
        if advisory and ":" in f.get("title", ""):
            component = f["title"].split(":", 1)[0].strip()
            if re.fullmatch(r"[a-zA-Z0-9@_.+/-]{1,128}", component):
                item["component"] = component
        item["locations"] = item["locations"][:2]

    # Detailed report: group identical rule/context findings, share explanation once,
    # and show every occurrence in compact evidence tables without dropping raw rows.
    detail_risk_groups = []
    for risk in RISK:
        if not groups[risk]:
            continue
        grouped = OrderedDict()
        for f in groups[risk]:
            key = (f["tool"], f["rule_id"], f.get("display_title", ""), f["category"],
                   f.get("context_assessment", ""), f.get("finding_kind", ""), f.get("explanation", ""),
                   f.get("suggestion", ""), f.get("risk_reason", ""))
            grouped.setdefault(key, []).append(f)
        entries = []
        for key, items in grouped.items():
            first = items[0]
            entries.append({"header": first, "items": items, "count": len(items),
                            "grouped": len(items) > 1})
        detail_risk_groups.append((risk, entries))

    group_number = 0
    for _risk, entries in detail_risk_groups:
        for entry in entries:
            if entry["grouped"]:
                group_number += 1
                entry["group_no"] = group_number

    data_warning_rows = []
    for warning in scan.get("summary", {}).get("data_warnings", []) or []:
        if not isinstance(warning, dict):
            continue
        data_warning_rows.append({
            "engine": clean(warning.get("engine")),
            "label": clean(warning.get("label_en" if en else "label_tr") or warning.get("label")),
            "detail": clean(warning.get("detail_en" if en else "detail_tr") or warning.get("detail")),
            "status": clean(warning.get("status")),
        })
    data_flags = []
    for row in engine_rows:
        if row["status"] not in {"PASS", "PARTIAL", "FAILED"}:
            continue
        bad = [d for d in row["datasets"] if d["state"] in {"expired", "missing"}]
        if bad:
            data_flags.append({
                "tool": row["tool"],
                "states": ", ".join(d["state_label"] for d in bad),
                "labels": ", ".join(d["label"] for d in bad if d.get("label")),
            })

    warned_tools = {row["engine"] for row in data_warning_rows if row.get("engine")}
    data_flags = [row for row in data_flags if row["tool"] not in warned_tools]

    raw_count = scan.get("summary", {}).get("raw_findings")
    if raw_count is None:
        raw_count = sum(int(t.get("findings_count") or 0) for t in scan.get("tool_runs", [])) or len(ordered)
    return {
        "candidate_priority": sum(f["assessed_severity"] in RISK[:2] for f in active),
        "unconfirmed": sum(f["review"]["status"] in {"unreviewed", "needs_review"} for f in ordered),
        "risk_blocks": [(risk, groups[risk]) for risk in RISK if groups[risk]],
        "detail_risk_groups": detail_risk_groups,
        "risk_metrics": [(risk, counts[risk], 100 * counts[risk] / max(1, len(ordered))) for risk in RISK],
        "priority_items": list(priority_groups.values())[:7],
        "package_groups": _package_groups(ordered, scan),
        "highest_risk": active[0]["assessed_severity"] if active else "",
        "engine_rows": engine_rows, "status_counts": status_counts,
        "contexts": [(category_label(k, lang), context[k]) for k in CONTEXT if context[k]],
        "context_assessments": list(context_assessment.items()),
        "data_warning_rows": data_warning_rows,
        "data_flags": data_flags,
        "raw_count": int(raw_count), "unique_count": len(ordered),
        "merged_count": max(0, int(raw_count) - len(ordered)),
        "has_baseline": bool(scan.get("_has_baseline", False)),
        "pip_zero": bool(audit and int(audit[1]) == 0),
        "safe_languages": [clean(x) for x in languages],
        "data_state_labels": {k: v[en] for k, v in DATA_STATE_LABELS.items()},
    }
