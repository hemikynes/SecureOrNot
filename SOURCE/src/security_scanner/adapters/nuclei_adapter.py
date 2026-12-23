from __future__ import annotations

from urllib.parse import urlsplit

import json
import threading
import time
from pathlib import Path

from ..registry import engine_path, engine_version, data_path
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import redact_text
from .base import SCANNER_HOME, BaseAdapter, dast_effective_url, dast_namespace_prefix, run_cmd, shred_or_unlink

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class NucleiAdapter(BaseAdapter):
    name = "nuclei"
    timeout_sec = 240

    @property
    def _bin(self) -> Path:
        return engine_path("nuclei",SCANNER_HOME)

    @property
    def _templates(self) -> Path:
        return data_path("nuclei","nuclei-templates-safe",SCANNER_HOME)

    def is_available(self) -> tuple[bool, str]:
        if not self._bin.exists():
            return False, f"Nuclei binary not found at {self._bin}"
        if not self._templates.exists():
            return False, f"Safe templates not found at {self._templates}"
        return True, engine_version("nuclei",SCANNER_HOME)

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0) -> tuple[ToolRun, list[Finding]]:
        if not profile.target_url:
            return ToolRun(self.name, ToolStatus.SKIPPED, reason="No target URL"), []
        ok, ver = self.is_available()
        if not ok:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ver), []
        namespace, ns_error = dast_namespace_prefix(profile.target_url)
        if ns_error:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ns_error, version=ver), []
        try:
            scan_url = dast_effective_url(profile.target_url, namespace)
        except ValueError as exc:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=str(exc), version=ver), []
        raw_out = raw_dir / "nuclei-raw.jsonl"
        is_http = profile.target_url.startswith("http://")
        t0 = time.monotonic()
        rc, _, err, cancelled = run_cmd(
            namespace + [str(self._bin), "-u", scan_url, "-t", str(self._templates), "-jsonl", "-o", str(raw_out), "-nc", "-silent", "-duc", "-ni"],
            timeout_sec=max(1, int(self.timeout_sec * timeout_scale)),
            cancel_event=cancel_event,
        )
        dur = time.monotonic() - t0
        if cancelled:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.CANCELLED, dur, reason="Cancelled", version=ver), []
        if not raw_out.exists():
            return ToolRun(self.name, ToolStatus.PARTIAL, dur, reason="No output or partial template coverage", version=ver), []
        findings: list[Finding] = []
        parse_errors = 0
        try:
            for line in raw_out.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    r = json.loads(line)
                    if not isinstance(r, dict):
                        parse_errors += 1
                        continue
                except (ValueError, json.JSONDecodeError):
                    parse_errors += 1
                    continue
                info = r.get("info", {}) if isinstance(r.get("info"), dict) else {}
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=r.get("template-id", "nuclei"),
                        title=info.get("name", "Nuclei finding"),
                        severity=_SEV.get(str(info.get("severity", "info")).lower(), Severity.INFO),
                        confidence="MEDIUM",
                        url=(r.get("matched-at") or scan_url).replace("127.0.0.1", urlsplit(profile.target_url).hostname or "127.0.0.1") if namespace else (r.get("matched-at") or profile.target_url),
                        description=redact_text(info.get("description", "")),
                        is_lab_http=is_http,
                    )
                )
        finally:
            shred_or_unlink(raw_out)
        reason = "Invalid JSONL line(s) in Nuclei output" if parse_errors else "Safe local template subset"
        return ToolRun(self.name, ToolStatus.PARTIAL, dur, len(findings), reason=reason, version=ver), findings
