from __future__ import annotations

import threading
import os
from concurrent.futures import ThreadPoolExecutor
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import ADAPTERS
from .db import ScannerDB, deduplicate_findings
from .detector import detect_project, prepare_workspace
from .models import Finding, ToolRun, ToolStatus
from .reporting import write_html_report, write_json_report
from .project_identity import repo_slug, scan_name
from .registry import choose_tools
from .updates import operation_lock, data_snapshot, Busy
from . import platform_support


@dataclass
class ActiveScanState:
    scan_id: str
    status: str = "RUNNING"
    current_tool: str = ""
    stage: str = "detecting"
    completed_tools: int = 0
    total_tools: int = 0
    project_source: str = ""
    started_monotonic: float = field(default_factory=time.monotonic)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scan_started: bool = False
    tool_statuses: dict[str, str] = field(default_factory=dict)
    cancel_event: threading.Event = field(default_factory=threading.Event)


def scan_outcome(tool_runs,selected_tools,cancelled=False):
    if cancelled:
        return "CANCELLED"
    selected={name for name in selected_tools}
    results={run.tool:run.status for run in tool_runs if run.tool in selected}
    if selected and all(results.get(name)==ToolStatus.PASS for name in selected):
        return "COMPLETED"
    if selected and all(results.get(name)==ToolStatus.FAILED for name in selected):
        return "FAILED"
    return "PARTIAL"


def static_pair_available(profile) -> bool:
    # Only the reviewed, read-only local source analyzers can overlap.
    # Never overlap a scan that has a target. Missing resource evidence means serial.
    if profile.target_url:
        return False
    return platform_support.can_overlap_static_scans()


def engine_batches(tools, eligible):
    i = 0
    overlap_safe = {"osv", "syft", "zizmor", "hadolint", "shellcheck", "retire", "actionlint"}
    while i < len(tools):
        detached_start = eligible and tools[i:i+2] == ["bandit", "semgrep"]
        if not detached_start:
            yield (tools[i],)
            i += 1
            continue
        end = i + 2
        while end < len(tools) and tools[end] in overlap_safe:
            end += 1
        yield tuple(tools[i:end])
        i = end


class ScanOrchestrator:
    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.db = ScannerDB(base_dir / "data" / "scanner.db")
        self.workspaces_dir = base_dir / "workspaces"
        self.reports_dir = base_dir / "reports"
        self.active: dict[str, ActiveScanState] = {}
        self._adapter_lock = threading.Lock()

    def run_scan(self,*args,**kwargs):
        # Web/CLI use a shared host lock; no scanner and updater overlap.
        try:
            with operation_lock():
                return self._run_scan(*args,**kwargs)
        except Busy:
            sid=kwargs.get("scan_id")
            if sid and sid in self.active:
                self.active[sid].status="FAILED";self.active[sid].stage="done"
            raise

    def _run_scan(
        self,
        source: str,
        target_url: str | None = None,
        enable_optional: bool = False,
        tools_override: list[str] | None = None,
        lang: str = "tr",
        scan_id: str | None = None,
        scan_profile: str = "standard",
        timeout_scale: float = 1.0,
        project_display_name: str | None = None,
        data_warnings: list[dict] | None = None,
    ) -> dict[str, Any]:
        sid = scan_id or f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        from .models import ProjectProfile
        state = self.active.setdefault(sid, ActiveScanState(scan_id=sid))
        state.scan_started = True
        state.stage = "analyzing"
        started_at = state.started_at
        t0 = state.started_monotonic
        display_name = project_display_name or state.project_source or scan_name({"project_source": source, "workspace_path": source}) or source
        state.project_source = display_name
        try:
            ws = prepare_workspace(source, self.workspaces_dir)
            profile = detect_project(source, ws, target_url=target_url, enable_optional=enable_optional)
        except Exception as exc:
            fail_profile = ProjectProfile(source=display_name, workspace_path='', target_url=target_url)
            self.db.create_scan(sid, fail_profile, started_at)
            self.db.finish_scan(sid, 'FAILED', datetime.now(timezone.utc).isoformat(), time.monotonic() - t0, [ToolRun('orchestrator', ToolStatus.FAILED, reason=str(exc)[:300])], [], {'total_findings': 0, 'raw_findings': 0, 'by_severity': {}})
            state.status = 'FAILED'
            state.stage = 'done'
            return self.db.get_scan(sid) or {}
        profile.selected_tools,profile.skipped_tools=choose_tools(profile.languages,profile.frameworks,profile.has_lockfiles,target_url,enable_optional,scan_profile,tools_override)
        snapshot=data_snapshot()

        state.total_tools = len(profile.selected_tools)
        state.project_source = display_name
        profile.source = display_name
        state.stage = "analyzing"
        ws_files_count, ws_bytes_total = platform_support.directory_file_stats(ws)
        coverage = {"files_count": ws_files_count, "bytes_total": ws_bytes_total}
        if coverage["files_count"] == 0 and not target_url:
            self.db.create_scan(sid, profile, started_at)
            self.db.finish_scan(sid, "FAILED", datetime.now(timezone.utc).isoformat(), 0.0, [ToolRun("orchestrator", ToolStatus.FAILED, reason="Workspace is empty (0 files transferred)")], [], {"total_findings": 0, "raw_findings": 0, "by_severity": {}, "coverage": coverage, "scan_profile": scan_profile, "timeout_scale": timeout_scale})
            state.status = "FAILED"
            state.stage = "done"
            return self.db.get_scan(sid) or {}
        state.stage = "scanning"
        self.db.create_scan(sid, profile, started_at)

        raw_dir = self.workspaces_dir / f"raw-{sid}"
        raw_dir.mkdir(parents=True, exist_ok=True)

        tool_runs: list[ToolRun] = []
        all_findings: list[Finding] = []

        for tool_name, reason in profile.skipped_tools.items():
            if tool_name not in profile.selected_tools:
                tool_runs.append(ToolRun(tool_name, ToolStatus.SKIPPED, reason=reason))

        def run_engine(tool_name, *, overlapping_semgrep=False):
            if state.cancel_event.is_set():
                return ToolRun(tool_name, ToolStatus.CANCELLED, reason="Cancelled by user"), []
            try:
                options = {"jobs": 2} if overlapping_semgrep else {}
                return ADAPTERS[tool_name].run(profile, raw_dir, cancel_event=state.cancel_event,
                                               timeout_scale=timeout_scale, **options)
            except Exception as exc:
                return ToolRun(tool_name, ToolStatus.FAILED, reason=type(exc).__name__ +
                               ": engine did not return valid results"), []

        for batch in engine_batches(profile.selected_tools, static_pair_available(profile)):
            state.current_tool = " + ".join(batch)
            if len(batch) == 1:
                state.tool_statuses[batch[0]] = "RUNNING"
                results = [run_engine(batch[0])]
            else:
                # Isolate the long Semgrep job; the main worker runs one other job
                # at a time. Keep result order identical regardless of completion.
                with ThreadPoolExecutor(max_workers=1, thread_name_prefix="local-static") as pool:
                    state.tool_statuses["semgrep"] = "RUNNING"
                    semgrep = pool.submit(run_engine, "semgrep", overlapping_semgrep=True)
                    completed = {}
                    for name in batch:
                        if name == "semgrep":
                            continue
                        state.current_tool = "semgrep + " + name if not semgrep.done() else name
                        state.tool_statuses[name] = "RUNNING"
                        completed[name] = run_engine(name)
                        state.tool_statuses[name] = completed[name][0].status.value
                    state.current_tool = "semgrep"
                    completed["semgrep"] = semgrep.result()
                    results = [completed[name] for name in batch]
            for name, (tr, findings) in zip(batch, results):
                state.tool_statuses[name] = tr.status.value
                tool_runs.append(tr)
                for finding in findings:
                    if finding.file_path and str(finding.file_path).startswith("\\\\?\\"):
                        finding.file_path = platform_support.strip_long_path(finding.file_path)
                all_findings.extend(findings)
                state.completed_tools += 1

        state.stage = "deduplicating"
        from .redaction import redact_text
        from .correlation import coalesce_findings
        raw_total = len(all_findings)
        all_findings, correlated_evidence, correlated_removed = coalesce_findings(all_findings)
        evidence = {}
        grouped = {}
        for finding in all_findings:
            grouped.setdefault(finding.fingerprint, []).append(finding)
        for key, items in correlated_evidence.items():
            grouped.setdefault(key, []).extend(items)
        for key, group in grouped.items():
            if len(group)<2:continue
            items=[]
            for finding in group:
                if isinstance(finding, dict):
                    item={k:redact_text(v) if isinstance(v,str) else v for k,v in finding.items()}
                else:
                    item={k:v for k,v in finding.to_dict().items() if k in {"tool","rule_id","severity","confidence","file_path","line","url","redacted_evidence"}}
                    item={k:redact_text(v) if isinstance(v,str) else v for k,v in item.items()}
                items.append(item)
            evidence[key]=items
        deduped = deduplicate_findings(all_findings)
        dur = time.monotonic() - t0
        final_status = scan_outcome(tool_runs,profile.selected_tools,state.cancel_event.is_set())
        state.current_tool = ""

        sev_counts: dict[str, int] = {}
        for f in deduped:
            sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        summary = {"fingerprint_schema":2,"engine_snapshot":snapshot,"total_findings": len(deduped), "raw_findings": raw_total, "by_severity": sev_counts, "coverage": coverage, "scan_profile": scan_profile, "timeout_scale": timeout_scale}
        if correlated_removed:
            summary["correlated_duplicates_removed"] = correlated_removed
        if data_warnings:
            summary["data_warnings"] = data_warnings
            summary["data_warning_at"] = datetime.now(timezone.utc).isoformat()

        if evidence:summary["merged_evidence"]=evidence
        state.stage = "reporting"
        if (raw_dir/"sbom.json").is_file():
            import shutil
            self.reports_dir.mkdir(parents=True,exist_ok=True)
            shutil.move(raw_dir/"sbom.json",self.reports_dir/f"{sid}.sbom.json")
            summary["sbom_available"]=True
        self.db.finish_scan(sid, final_status, datetime.now(timezone.utc).isoformat(), dur, tool_runs, deduped, summary)
        scan_data = self.db.get_scan(sid) or {}
        diff_data = self.db.compare_with_previous(sid)
        write_json_report(scan_data, diff_data, self.reports_dir / f"{sid}.json")
        write_html_report(scan_data, diff_data, self.reports_dir / f"{sid}.html", lang=lang)
        state.status=final_status
        state.stage = "done"
        return scan_data

    def cancel_scan(self, scan_id: str) -> bool:
        st = self.active.get(scan_id)
        if not st:
            return False
        st.cancel_event.set()
        return True
