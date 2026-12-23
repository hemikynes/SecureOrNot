from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ToolStatus(str, Enum):
    PASS = "PASS"
    PARTIAL = "PARTIAL"
    SKIPPED = "SKIPPED"
    UNSUPPORTED = "UNSUPPORTED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass(slots=True)
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: Severity
    confidence: str = "MEDIUM"
    cwe: str | None = None
    file_path: str | None = None
    line: int | None = None
    url: str | None = None
    description: str = ""
    remediation: str = ""
    redacted_evidence: str = ""
    unverified_raw_finding: bool = True
    is_lab_http: bool = False
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            component = f"|{self.title}|{self.redacted_evidence}" if self.tool in {"trivy","pip_audit","osv","retire"} else ""
            raw = f"{self.rule_id}|{self.file_path or ''}|{self.line or 0}|{self.url or ''}{component}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "cwe": self.cwe,
            "file_path": self.file_path,
            "line": self.line,
            "url": self.url,
            "description": self.description,
            "remediation": self.remediation,
            "redacted_evidence": self.redacted_evidence,
            "unverified_raw_finding": self.unverified_raw_finding,
            "is_lab_http": self.is_lab_http,
            "fingerprint": self.fingerprint,
        }


@dataclass(slots=True)
class ToolRun:
    tool: str
    status: ToolStatus
    duration_sec: float = 0.0
    findings_count: int = 0
    reason: str = ""
    version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status.value,
            "duration_sec": round(self.duration_sec, 2),
            "findings_count": self.findings_count,
            "reason": self.reason,
            "version": self.version,
        }


@dataclass(slots=True)
class ProjectProfile:
    source: str
    workspace_path: str
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    has_docker: bool = False
    has_lockfiles: bool = False
    target_url: str | None = None
    selected_tools: list[str] = field(default_factory=list)
    skipped_tools: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "workspace_path": self.workspace_path,
            "languages": self.languages,
            "frameworks": self.frameworks,
            "has_docker": self.has_docker,
            "has_lockfiles": self.has_lockfiles,
            "target_url": self.target_url,
            "selected_tools": self.selected_tools,
            "skipped_tools": self.skipped_tools,
        }
