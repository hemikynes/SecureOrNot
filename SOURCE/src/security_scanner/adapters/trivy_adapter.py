from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from ..registry import engine_path, engine_version, data_path
from ..sca_identity import fingerprint
from .. import platform_support
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import redact_text
from .base import SCANNER_HOME, BaseAdapter, run_cmd, shred_or_unlink

_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


class TrivyAdapter(BaseAdapter):
    name = "trivy"
    timeout_sec = 240

    @property
    def _bin(self) -> Path:
        return engine_path("trivy",SCANNER_HOME)

    @property
    def _cache_dir(self) -> Path:
        return data_path("trivy","db/trivy",SCANNER_HOME)

    def is_available(self) -> tuple[bool, str]:
        if not self._bin.exists():
            return False, f"Trivy binary not found at {self._bin}"
        if not (self._cache_dir / "db" / "trivy.db").is_file() or not (self._cache_dir / "db" / "metadata.json").is_file():
            return False, "Trivy offline DB not installed"
        return True, engine_version("trivy",SCANNER_HOME)

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0) -> tuple[ToolRun, list[Finding]]:
        ok, ver = self.is_available()
        if not ok:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ver), []
        raw_out = raw_dir / "trivy-raw.json"
        cmd = [
            str(self._bin), "fs", "--scanners", "vuln,misconfig", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
            "--format", "json", "--output", str(raw_out),
        ]
        if self._cache_dir.exists():
            cmd.extend(["--cache-dir", str(self._cache_dir)])
        cmd.append(platform_support.fs_dir_path(profile.workspace_path))
        t0 = time.monotonic()
        rc, _, err, cancelled = run_cmd(
            cmd,
            timeout_sec=max(1, int(self.timeout_sec * timeout_scale)),
            env={"TRIVY_DISABLE_TELEMETRY": "true"},
            cancel_event=cancel_event,
        )
        dur = time.monotonic() - t0
        if cancelled:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.CANCELLED, dur, reason="Cancelled", version=ver), []
        if not raw_out.exists():
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason=err[:200], version=ver), []
        data = json.loads(raw_out.read_text(encoding="utf-8"))
        shred_or_unlink(raw_out)
        findings: list[Finding] = []
        for res in data.get("Results", []):
            target = platform_support.strip_long_path(res.get("Target") or "")
            for v in res.get("Vulnerabilities", []) or []:
                cwe_ids = v.get("CweIDs") or []
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=v.get("VulnerabilityID", "TRIVY-VULN"),
                        title=f"{v.get('PkgName', '')}: {v.get('VulnerabilityID', '')}",
                        severity=_SEV.get(v.get("Severity", "MEDIUM").upper(), Severity.MEDIUM),
                        confidence="HIGH",
                        cwe=cwe_ids[0] if cwe_ids else None,
                        file_path=target,
                        description=v.get("Title", "") or v.get("Description", "")[:300],
                        remediation=f"Fixed in: {v.get('FixedVersion')}" if v.get("FixedVersion") else "",
                        redacted_evidence=redact_text(f"{v.get('PkgName')}=={v.get('InstalledVersion')}"),
                        fingerprint=fingerprint((v.get("PkgIdentifier") or {}).get("PURL",""),v.get("VulnerabilityID",""),target,profile.workspace_path),
                    )
                )
            for m in res.get("Misconfigurations", []) or []:
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=m.get("ID", "TRIVY-MISCONFIG"),
                        title=m.get("Title", "IaC Misconfiguration"),
                        severity=Severity.MEDIUM if m.get("ID") == "DS-0029" else _SEV.get(m.get("Severity", "MEDIUM").upper(), Severity.MEDIUM),
                        confidence="MEDIUM",
                        file_path=target,
                        description=m.get("Message", ""),
                        remediation=m.get("Resolution", ""),
                    )
                )
        return ToolRun(self.name, ToolStatus.PASS if rc in (0,1) else ToolStatus.PARTIAL, dur, len(findings), reason="" if rc in (0,1) else "Engine exited with non-success status", version=ver), findings
