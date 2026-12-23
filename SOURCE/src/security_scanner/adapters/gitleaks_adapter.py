from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from ..registry import engine_path, engine_version
from .. import platform_support
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import mask_secret, redact_text
from .base import SCANNER_HOME, BaseAdapter, run_cmd, shred_or_unlink


class GitleaksAdapter(BaseAdapter):
    name = "gitleaks"
    timeout_sec = 120

    @property
    def _bin(self) -> Path:
        return engine_path("gitleaks",SCANNER_HOME)

    def is_available(self) -> tuple[bool, str]:
        if not self._bin.exists():
            return False, f"Gitleaks binary not found at {self._bin}"
        return True, engine_version("gitleaks",SCANNER_HOME)

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0) -> tuple[ToolRun, list[Finding]]:
        ok, ver = self.is_available()
        if not ok:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ver), []
        raw_out = raw_dir / "gitleaks-raw.json"
        t0 = time.monotonic()
        rc, _, err, cancelled = run_cmd(
            [str(self._bin), "detect", "--source", platform_support.fs_dir_path(profile.workspace_path), "--no-git", "--redact", "--report-format", "json", "--report-path", str(raw_out)],
            timeout_sec=max(1, int(self.timeout_sec * timeout_scale)),
            cancel_event=cancel_event,
        )
        dur = time.monotonic() - t0
        if cancelled:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.CANCELLED, dur, reason="Cancelled", version=ver), []
        if not raw_out.exists():
            if rc == 0:
                return ToolRun(self.name, ToolStatus.PASS, dur, 0, version=ver), []
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason=err[:200], version=ver), []
        data = json.loads(raw_out.read_text(encoding="utf-8"))
        shred_or_unlink(raw_out)
        findings: list[Finding] = []
        for r in data or []:
            secret = r.get("Secret", "")
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=r.get("RuleID", "gitleaks-secret"),
                    title=r.get("Description", "Hardcoded secret"),
                    severity=Severity.HIGH,
                    confidence="HIGH",
                    cwe="CWE-798",
                    file_path=platform_support.strip_long_path(r.get("File")) if r.get("File") else None,
                    line=r.get("StartLine"),
                    description=f"Potential secret detected ({r.get('RuleID', '')}).",
                    redacted_evidence=redact_text(f"match={mask_secret(secret)}"),
                )
            )
        return ToolRun(self.name, ToolStatus.PASS if rc in (0,1) else ToolStatus.PARTIAL, dur, len(findings), reason="" if rc in (0,1) else "Engine exited with non-success status", version=ver), findings
