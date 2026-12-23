from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from ..registry import engine_path, engine_version, data_path, rule_pack_names
from .. import platform_support
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import redact_text
from .base import SCANNER_HOME, BaseAdapter, run_cmd, shred_or_unlink

_SEV = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


class SemgrepAdapter(BaseAdapter):
    name = "semgrep"
    timeout_sec = 300

    @property
    def _bin(self) -> Path:
        return engine_path("semgrep",SCANNER_HOME)

    @property
    def _rules_dir(self) -> Path:
        return data_path("semgrep","rules/semgrep",SCANNER_HOME)

    def is_available(self) -> tuple[bool, str]:
        if not self._bin.exists():
            return False, f"Semgrep binary not found at {self._bin}"
        if not self._rules_dir.exists():
            return False, f"Semgrep offline rules not found at {self._rules_dir}"
        return True, engine_version("semgrep",SCANNER_HOME)

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0, *, jobs: int | None = None) -> tuple[ToolRun, list[Finding]]:
        ok, ver = self.is_available()
        if not ok:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ver), []
        raw_out = raw_dir / "semgrep-raw.json"
        cmd = [str(self._bin), "scan", "--metrics=off", "--disable-version-check", "--json", "-o", str(raw_out)]
        if jobs is not None:
            cmd.extend(["--jobs", str(jobs)])
        packs=rule_pack_names(profile.languages,profile.frameworks)
        rules=[p for p in sorted(self._rules_dir.glob("*.yaml")) if p.stem in packs]
        if not rules:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No applicable approved rule pack",version=ver), []
        for rule_file in rules:
            cmd.extend(["--config", str(rule_file)])
        cmd.append(platform_support.fs_dir_path(profile.workspace_path))
        t0 = time.monotonic()
        rc, _, err, cancelled = run_cmd(
            cmd,
            timeout_sec=max(1, int(self.timeout_sec * timeout_scale)),
            env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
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
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            cwe_list = meta.get("cwe") or []
            cwe = str(cwe_list[0]).split(":")[0] if cwe_list else None
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=r.get("check_id", "SEMGREP").split(".")[-1],
                    title=r.get("check_id", "Semgrep finding").split(".")[-1],
                    severity=_SEV.get(extra.get("severity", "WARNING").upper(), Severity.MEDIUM),
                    confidence=str(meta.get("confidence", "MEDIUM")).upper(),
                    cwe=cwe,
                    file_path=platform_support.strip_long_path(r.get("path", "")) or None,
                    line=r.get("start", {}).get("line"),
                    description=extra.get("message", ""),
                    redacted_evidence=redact_text(extra.get("lines", "")),
                )
            )
        partial=rc not in (0,1) or any(str(x.get("level","")).lower()=="error" for x in data.get("errors",[]))
        reasons=[]
        if rc not in (0,1): reasons.append("Incomplete rule analysis")
        elif partial: reasons.append("Incomplete rule analysis")
        if platform_support.tree_needs_long_path(profile.workspace_path):
            partial=True
            reasons.append("Long-path target: Semgrep may skip files beyond Windows MAX_PATH")
        return ToolRun(self.name, ToolStatus.PARTIAL if partial else ToolStatus.PASS, dur, len(findings), reason="; ".join(reasons), version=ver), findings
