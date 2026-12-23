from __future__ import annotations

from urllib.parse import urlsplit

import json
import threading
import time
from pathlib import Path

from ..registry import engine_path, engine_version
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import redact_text
from .base import SCANNER_HOME, BaseAdapter, dast_effective_url, dast_namespace_prefix, run_cmd, shred_or_unlink

_SEV = {4: Severity.CRITICAL, 3: Severity.HIGH, 2: Severity.MEDIUM, 1: Severity.LOW, 0: Severity.INFO}


class WapitiAdapter(BaseAdapter):
    name = "wapiti"
    timeout_sec = 300

    @property
    def _bin(self) -> Path:
        return engine_path("wapiti",SCANNER_HOME)

    def is_available(self) -> tuple[bool, str]:
        if not self._bin.exists():
            return False, f"Wapiti binary not found at {self._bin}"
        return True, engine_version("wapiti",SCANNER_HOME)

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
        raw_out = raw_dir / "wapiti-raw.json"
        is_http = profile.target_url.startswith("http://")
        t0 = time.monotonic()
        rc, _, err, cancelled = run_cmd(
            namespace + [str(self._bin), "-u", scan_url, "-m", "passive", "--scope", "folder", "-f", "json", "-o", str(raw_out)],
            timeout_sec=max(1, int(self.timeout_sec * timeout_scale)),
            cancel_event=cancel_event,
        )
        dur = time.monotonic() - t0
        if cancelled:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.CANCELLED, dur, reason="Cancelled", version=ver), []
        if not raw_out.exists():
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason=err[:200], version=ver), []
        try:
            data = json.loads(raw_out.read_text(encoding="utf-8"))
            vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
            if not isinstance(vulnerabilities, dict) or any(
                not isinstance(items, list) or any(not isinstance(item, dict) for item in items)
                for items in vulnerabilities.values()
            ):
                raise ValueError("Invalid vulnerabilities collection")
        except (OSError, ValueError):
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason="Invalid passive scan output", version=ver), []
        finally:
            shred_or_unlink(raw_out)
        findings: list[Finding] = []
        for cat, items in vulnerabilities.items():
            for item in items:
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=cat,
                        title=cat,
                        severity=_SEV.get(item["level"], Severity.LOW) if type(item.get("level")) is int else Severity.LOW,
                        confidence="MEDIUM",
                        url=(str(item.get("path") or scan_url)).replace("127.0.0.1", urlsplit(profile.target_url).hostname or "127.0.0.1") if namespace else str(item.get("path") or profile.target_url),
                        description=str(item.get("info") or ""),
                        redacted_evidence=redact_text(str(item.get("http_request", ""))),
                        is_lab_http=is_http,
                    )
                )
        status = (ToolStatus.PARTIAL if findings else ToolStatus.FAILED) if rc else ToolStatus.PASS
        reason = "Incomplete passive scan" if rc else "Passive scan mode"
        return ToolRun(self.name, status, dur, len(findings), reason=reason, version=ver), findings
