"""Conservative cross-engine finding correlation for the Foxguard native engine.

Foxguard overlaps Semgrep on taint/static analysis and Gitleaks on secret rules
(secrets mode is disabled, so no Gitleaks overlap is expected).  Two findings
from these engines are merged only when they point at the same normalized file
and line and carry the same explicit CWE.  Findings without a CWE are never
merged, and non-Foxguard engines keep their existing per-engine dedup rules.
"""
from __future__ import annotations

import re
from collections import OrderedDict

from . import platform_support
from .redaction import redact_text

SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
CONF_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
ALLOWED_OVERLAP_TOOLS = {"foxguard", "semgrep", "gitleaks"}
_EVIDENCE_KEYS = {"tool", "rule_id", "severity", "confidence", "file_path", "line", "url", "redacted_evidence"}
_RULE_FAMILIES = (
    ("command", re.compile(r"(?i)(command[-_ ]?injection|shell[-_ ]?injection|\bexec\b|os\.system|no-command)")),
    ("eval", re.compile(r"(?i)(\beval\b|code[-_ ]?injection|no-eval)")),
    ("deserialization", re.compile(r"(?i)(pickle|deserial|unsafe[-_ ]?load|yaml[-_ ]?load)")),
    ("xss", re.compile(r"(?i)(\bxss\b|cross[-_ ]?site[-_ ]?scripting|innerhtml)")),
    ("sql", re.compile(r"(?i)(sql[-_ ]?injection|\bsqli\b)")),
    ("path", re.compile(r"(?i)(path[-_ ]?traversal|directory[-_ ]?traversal|zip[-_ ]?slip)")),
    ("ssrf", re.compile(r"(?i)(\bssrf\b|server[-_ ]?side[-_ ]?request)")),
    ("secret", re.compile(r"(?i)(hardcoded[-_ ]?(secret|password|credential)|generic[-_ ]?api[-_ ]?key|secret[-_ ]?scan)")),
    ("crypto", re.compile(r"(?i)(weak[-_ ]?(crypto|cipher|hash)|insecure[-_ ]?(crypto|cipher|hash))")),
)


def _rule_family(finding):
    text = " ".join(str(x or "") for x in (finding.rule_id, finding.title, finding.description))
    for family, pattern in _RULE_FAMILIES:
        if pattern.search(text):
            return family
    return None


def _tools(finding) -> set[str]:
    return {part.strip() for part in str(finding.tool or "").split(",") if part.strip()}


def _ordered_tools(finding) -> list[str]:
    return [part.strip() for part in str(finding.tool or "").split(",") if part.strip()]


def _normalized_path(value) -> str:
    text = platform_support.strip_long_path(str(value or "")).replace("\\", "/")
    return text.casefold() if platform_support.IS_WINDOWS else text


def _correlation_keys(finding) -> set[tuple]:
    if not finding.file_path or not finding.line:
        return set()
    base = (_normalized_path(finding.file_path), int(finding.line))
    keys: set[tuple] = set()
    if finding.cwe:
        keys.add(base + ("cwe:" + str(finding.cwe).strip().upper(),))
    family = _rule_family(finding)
    if family:
        keys.add(base + ("family:" + family,))
    return keys


def coalesce_findings(findings):
    """Return (coalesced_findings, extra_evidence, removed_count)."""
    standalone: list = []
    items: list = []
    key_owner: dict[tuple, int] = {}
    parent: list[int] = []

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for finding in findings:
        keys = _correlation_keys(finding)
        if keys and _tools(finding) <= ALLOWED_OVERLAP_TOOLS:
            idx = len(items)
            items.append(finding)
            parent.append(idx)
            for key in sorted(keys):
                if key in key_owner:
                    union(idx, key_owner[key])
                else:
                    key_owner[key] = idx
        else:
            standalone.append(finding)

    grouped: "OrderedDict[int, list]" = OrderedDict()
    for idx, finding in enumerate(items):
        grouped.setdefault(find(idx), []).append(finding)

    kept = []
    evidence: dict[str, list[dict]] = {}
    removed = 0
    for members in grouped.values():
        if len(members) == 1 or not any("foxguard" in _tools(member) for member in members):
            kept.extend(members)
            continue
        snapshot_rows = []
        for member in members:
            row = {}
            for key, value in member.to_dict().items():
                if key in _EVIDENCE_KEYS:
                    row[key] = redact_text(value) if isinstance(value, str) else value
            snapshot_rows.append(row)
        winner = max(
            enumerate(members),
            key=lambda item: (
                SEV_RANK.get(item[1].severity.value, 0),
                CONF_RANK.get(str(item[1].confidence or "").upper(), 0),
                -item[0],
            ),
        )[1]
        tools: list[str] = []
        for member in members:
            for tool in _ordered_tools(member):
                if tool not in tools:
                    tools.append(tool)
        descriptions: list[str] = []
        remediations: list[str] = []
        for member in members:
            if member.description and member.description not in descriptions:
                descriptions.append(member.description)
            if member.remediation and member.remediation not in remediations:
                remediations.append(member.remediation)
        winner.tool = ",".join(tools)
        if descriptions:
            winner.description = " | ".join(descriptions)[:2000]
        if remediations:
            winner.remediation = " | ".join(remediations)[:1000]
        kept.append(winner)
        removed += len(members) - 1
        evidence.setdefault(winner.fingerprint, []).extend(snapshot_rows)
    kept.extend(standalone)
    return kept, evidence, removed
