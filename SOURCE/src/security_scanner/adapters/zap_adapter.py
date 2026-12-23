from __future__ import annotations

import json
import shutil
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from ..registry import active_generation,engine_path,engine_version
from .. import platform_support
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from ..redaction import redact_text
from .base import SCANNER_HOME, BaseAdapter, dast_effective_url, dast_namespace_prefix, run_cmd, shred_or_unlink

_RISK = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}


class ZapAdapter(BaseAdapter):
    name = "zap"
    timeout_sec = 1500

    @property
    def _installations(self) -> tuple[Path, Path] | None:
        wheel_root = SCANNER_HOME / "wheels" / "zap"
        generation = active_generation("zap",SCANNER_HOME)
        if platform_support.IS_WINDOWS:
            jre = platform_support.runtime_dir("jre")
            return (generation, jre) if generation and (jre / "bin" / "java.exe").is_file() else None
        zaps = [engine_path("zap",SCANNER_HOME)] if generation else sorted(path for path in wheel_root.glob("ZAP_*") if (path / "zap.sh").is_file())
        jres = sorted(path for path in (wheel_root / "jre").glob("*") if (path / "bin" / "java").is_file())
        return (zaps[-1], jres[-1]) if zaps and jres else None

    def is_available(self) -> tuple[bool, str]:
        installation = self._installations
        if not installation:
            return False, "Local ZAP and Java installation not found under SCANNER_HOME/wheels/zap"
        return True, engine_version("zap",SCANNER_HOME) if active_generation("zap",SCANNER_HOME) else installation[0].name.removeprefix("ZAP_").replace("_", ".")

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0) -> tuple[ToolRun, list[Finding]]:
        if not profile.target_url:
            return ToolRun(self.name, ToolStatus.SKIPPED, reason="No target URL"), []
        ok, ver = self.is_available()
        if not ok:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ver), []
        installation = self._installations
        assert installation is not None
        namespace, ns_error = dast_namespace_prefix(profile.target_url)
        if ns_error:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=ns_error, version=ver), []
        try:
            target = dast_effective_url(profile.target_url, namespace)
        except ValueError as exc:
            return ToolRun(self.name, ToolStatus.UNSUPPORTED, reason=str(exc), version=ver), []
        raw_out = raw_dir / "zap-raw.json"
        t0 = time.monotonic()
        runner = Path(__file__).with_name("zap_runner.py")
        runner_python = sys.executable
        runner_env = None
        if platform_support.is_frozen_app():
            runner = platform_support.app_root() / "pyhelpers" / "zap_runner.py"
            runner_python = str(platform_support.runtime_dir("python314") / "python.exe")
            runner_env = {"SECUREORNOT_APP_ROOT": str(platform_support.app_root())}
        cmd = namespace + [
            runner_python, str(runner),
            target, str(installation[0]), str(installation[1]), str(raw_out), str(raw_dir),
        ]
        rc, out, err, cancelled = run_cmd(cmd, timeout_sec=max(1, int(self.timeout_sec * timeout_scale)), cancel_event=cancel_event, env=runner_env)
        dur = time.monotonic() - t0
        shutil.rmtree(raw_dir / "zap-home", ignore_errors=True)
        try:
            (raw_dir / "zap-daemon.log").unlink(missing_ok=True)
        except OSError:
            pass
        if cancelled:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.CANCELLED, dur, reason="Cancelled", version=ver), []
        try:
            meta = json.loads(out.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            meta = {"error": err[:200] or "ZAP did not produce scan status"}
        if not raw_out.exists():
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason=redact_text(str(meta.get("error", "No ZAP report")))[:200], version=ver), []
        try:
            data = json.loads(raw_out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            shred_or_unlink(raw_out)
            return ToolRun(self.name, ToolStatus.FAILED, dur, reason=f"Invalid ZAP JSON: {exc}"[:200], version=ver), []
        shred_or_unlink(raw_out)
        findings: list[Finding] = []
        for site in data.get("site", []) or []:
            for alert in site.get("alerts", []) or []:
                cwe_id = alert.get("cweid")
                findings.append(Finding(
                    tool=self.name, rule_id=f"ZAP-{alert.get('pluginid', '0')}", title=alert.get("name", "ZAP Alert"),
                    severity=_RISK.get(str(alert.get("riskcode", "1")), Severity.LOW), confidence="MEDIUM",
                    cwe=f"CWE-{cwe_id}" if cwe_id and str(cwe_id) != "-1" else None,
                    url=profile.target_url, description=redact_text(alert.get("desc", "")),
                    remediation=redact_text(alert.get("solution", "")), is_lab_http=profile.target_url.startswith("http://"),
                ))
        complete = rc == 0 and meta.get("complete") is True
        passive_only = meta.get("passive_only") is True
        status = ToolStatus.PASS if complete else ToolStatus.PARTIAL
        if rc != 0:
            reason = (f"Runner exited {rc}; results are unverified (passive-only mode)" if passive_only
                      else f"Runner exited {rc}; results are unverified (active status {meta.get('active_status', 'unknown')}%)")
        elif passive_only:
            reason = ("Full passive scan completed (active scan not run)" if complete
                      else f"Passive scan incomplete (records to scan {meta.get('passive_records_to_scan', 'unknown')})")
        else:
            reason = "Full active scan completed" if complete else f"Active scan incomplete (status {meta.get('active_status', 'unknown')}%)"
        return ToolRun(self.name, status, dur, len(findings), reason=reason, version=ver), findings
