from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path

from ..registry import data_path, engine_path, engine_version
from .. import platform_support
from ..models import Finding, ProjectProfile, Severity, ToolRun, ToolStatus
from .base import SCANNER_HOME, BaseAdapter, run_cmd

class PipAuditAdapter(BaseAdapter):
    name = "pip_audit"
    timeout_sec = 45

    @property
    def _bin(self):
        return engine_path(self.name,SCANNER_HOME)

    def is_available(self):
        version=engine_version(self.name,SCANNER_HOME)
        python_exe=self._bin.with_name("python.exe" if os.name=="nt" else "python")
        return ((True,version) if self._bin.is_file() and python_exe.is_file()
                else (False,"pip-audit runtime not installed"))

    @staticmethod
    def _requirements_path(profile: ProjectProfile) -> Path:
        ws = Path(profile.workspace_path)
        ext_ws = Path(platform_support.fs_dir_path(ws))
        direct = ext_ws / "requirements.txt"
        if direct.is_file() and not direct.is_symlink():
            return direct
        # Folder uploads are stored under one validated wrapper directory
        # (e.g. workspaces/upload-.../project/requirements.txt). Resolve only an
        # unambiguous project root; never guess among multiple nested manifests.
        try:
            children = [p for p in ext_ws.iterdir() if p.is_dir() and not p.is_symlink()]
        except OSError:
            children = []
        wrappers = []
        source = str(profile.source or "")
        if source and "/" not in source and "\\" not in source:
            named = ext_ws / source
            if named.is_dir() and not named.is_symlink():
                wrappers.append(named)
        if not wrappers and len(children) == 1:
            wrappers.append(children[0])
        for wrapper in wrappers:
            candidate = wrapper / "requirements.txt"
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
        return direct

    def run(self, profile: ProjectProfile, raw_dir: Path, cancel_event: threading.Event | None = None, timeout_scale: float = 1.0):
        ok,ver=self.is_available()
        if not ok:return ToolRun(self.name,ToolStatus.UNSUPPORTED,reason=ver),[]
        req=self._requirements_path(profile)
        if not req.is_file() or req.is_symlink():
            return ToolRun(self.name,ToolStatus.SKIPPED,reason="Offline pip-audit requires a regular requirements.txt",version=ver),[]
        cache=data_path(self.name, "db/pip-audit-pypi", SCANNER_HOME)
        if not (cache/"manifest.json").is_file():
            return ToolRun(self.name,ToolStatus.PARTIAL,reason="No verified offline PyPI snapshot",version=ver),[]
        t0=time.monotonic()
        with tempfile.TemporaryDirectory(prefix="pip-audit-",dir=raw_dir) as work:
            rc,out,_err,cancelled=run_cmd(
                [str(self._bin.with_name("python.exe" if os.name=="nt" else "python")),"-I","-X","utf8",str(Path(__file__).with_name("pip_audit_offline.py")),str(req),str(cache),work],
                timeout_sec=max(1,int(self.timeout_sec*timeout_scale)),cancel_event=cancel_event)
        elapsed=time.monotonic()-t0
        if cancelled:return ToolRun(self.name,ToolStatus.CANCELLED,elapsed,reason="Cancelled",version=ver),[]
        if rc!=0:
            reason="Offline pip-audit timed out" if rc==-2 else "Offline PyPI data or pip-audit did not validate"
            return ToolRun(self.name,ToolStatus.FAILED,elapsed,reason=reason,version=ver),[]
        data=json.loads(out)
        findings=[]
        for dep in data["dependencies"]:
            for v in dep.get("vulns",[]):
                id=v["id"]
                findings.append(Finding(tool=self.name,rule_id=id,title=f"{dep['name']}=={dep['version']}: {id}",
                    severity=Severity.HIGH,confidence="HIGH",file_path=platform_support.strip_long_path(str(req)),
                    description=str(v.get("description",""))[:300],
                    remediation="Fix versions: "+", ".join(v.get("fix_versions",[]))))
        reason=f"Offline PyPI: {data['covered']} checked; {data['missing']} missing; {data['unsupported']} unsupported"
        state=ToolStatus.PASS if data["covered"] and not data["missing"] and not data["unsupported"] else ToolStatus.PARTIAL
        return ToolRun(self.name,state,elapsed,len(findings),reason=reason,version=ver),findings
