from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from typing import Iterator
from pathlib import Path
from typing import Any

from .models import Finding, ProjectProfile, ToolRun
from .project_identity import project_key, finding_key, workspace_kind, uploaded_tree_digest
from .finding_view import exact_key

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_source TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_sec REAL DEFAULT 0,
    profile_json TEXT NOT NULL,
    summary_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_sec REAL DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    reason TEXT DEFAULT '',
    version TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    tool TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    cwe TEXT,
    file_path TEXT,
    line INTEGER,
    url TEXT,
    description TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    redacted_evidence TEXT DEFAULT '',
    unverified_raw_finding INTEGER DEFAULT 1,
    is_lab_http INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
"""


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    sev_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    for f in findings:
        existing = seen.get(f.fingerprint)
        if existing is None:
            seen[f.fingerprint] = f
        else:
            tools = ",".join(dict.fromkeys((existing.tool+","+f.tool).split(",")))
            preferred,other=(f,existing) if sev_rank.get(f.severity.value,0)>sev_rank.get(existing.severity.value,0) else (existing,f)
            preferred.tool=tools
            if other.description and other.description not in preferred.description:preferred.description=(preferred.description+" | "+other.description)[:2000]
            if other.remediation and other.remediation not in preferred.remediation:preferred.remediation=(preferred.remediation+" | "+other.remediation)[:1000]
            seen[f.fingerprint]=preferred
    return list(seen.values())


class ScannerDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            with conn:
                yield conn
        finally:
            conn.close()

    def create_scan(self, scan_id: str, profile: ProjectProfile, started_at: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO scans (id, project_source, workspace_path, status, started_at, profile_json) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, profile.source, profile.workspace_path, "RUNNING", started_at, json.dumps(profile.to_dict())),
            )

    def finish_scan(
        self,
        scan_id: str,
        status: str,
        finished_at: str,
        duration_sec: float,
        tool_runs: list[ToolRun],
        findings: list[Finding],
        summary: dict[str, Any],
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE scans SET status = ?, finished_at = ?, duration_sec = ?, summary_json = ? WHERE id = ?",
                (status, finished_at, duration_sec, json.dumps(summary), scan_id),
            )
            conn.executemany(
                "INSERT INTO tool_runs (scan_id, tool, status, duration_sec, findings_count, reason, version) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(scan_id, t.tool, t.status.value, t.duration_sec, t.findings_count, t.reason, t.version) for t in tool_runs],
            )
            conn.executemany(
                """INSERT INTO findings (
                    scan_id, fingerprint, tool, rule_id, title, severity, confidence,
                    cwe, file_path, line, url, description, remediation,
                    redacted_evidence, unverified_raw_finding, is_lab_http
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        scan_id, f.fingerprint, f.tool, f.rule_id, f.title, f.severity.value, f.confidence,
                        f.cwe, f.file_path, f.line, f.url, f.description, f.remediation,
                        f.redacted_evidence, int(f.unverified_raw_finding), int(f.is_lab_http),
                    )
                    for f in findings
                ],
            )

    def recover_interrupted(self, finished_at: str) -> int:
        """The caller must own the host operation lock."""
        with self._conn() as conn:
            cursor = conn.execute(
                "UPDATE scans SET status='CANCELLED', finished_at=? WHERE status='RUNNING' RETURNING id",
                (finished_at,),
            )
            scan_ids = [row[0] for row in cursor]
            conn.executemany(
                "INSERT INTO tool_runs (scan_id, tool, status, reason) VALUES (?, 'orchestrator', 'CANCELLED', ?)",
                [(sid, "Interrupted before service restart") for sid in scan_ids],
            )
            return len(scan_ids)

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, project_source, workspace_path, status, started_at, finished_at, duration_sec, summary_json FROM scans ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) | {"summary": json.loads(r["summary_json"] or "{}")} for r in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            tools = [dict(r) for r in conn.execute("SELECT * FROM tool_runs WHERE scan_id = ?", (scan_id,)).fetchall()]
            findings = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()]
            return {
                **dict(row),
                "profile": json.loads(row["profile_json"]),
                "summary": json.loads(row["summary_json"] or "{}"),
                "tool_runs": tools,
                "findings": findings,
            }

    def compare_with_previous(self, scan_id: str) -> dict[str, Any]:
        current = self.get_scan(scan_id)
        if not current:
            return {"new": [], "resolved": [], "persisting": [], "unassessed": [], "previous_scan_id": None}
        # Use the most recent comparable completed/partial scan of the same logical
        # project, profile, target and (for uploads) exact directory contents.
        key = project_key(current)
        summary = current["summary"]
        profile = current["profile"]
        is_upload = workspace_kind(current["workspace_path"]) == "upload"
        scope = summary.get("scan_profile")
        prev = None
        prev_row = None
        if current["status"] in {"COMPLETED", "PARTIAL"} and scope:
            with self._conn() as conn:
                candidates = conn.execute(
                    "SELECT id, project_source, workspace_path, profile_json, summary_json "
                    "FROM scans WHERE status IN ('COMPLETED','PARTIAL') AND id != ? "
                    "AND started_at < ? ORDER BY started_at DESC, id DESC",
                    (scan_id, current["started_at"]),
                ).fetchall()
            current_tree = None
            for row in candidates:
                r = dict(row)
                if project_key(r) != key:
                    continue
                s, p = json.loads(r["summary_json"] or "{}"), json.loads(r["profile_json"] or "{}")
                if s.get("scan_profile") != scope or p.get("target_url") != profile.get("target_url"):
                    continue
                if sorted(p.get("selected_tools", [])) != sorted(profile.get("selected_tools", [])):
                    continue
                if is_upload:
                    # Folder names alone are not identities across unrelated uploads.
                    current_tree = current_tree or uploaded_tree_digest(current["workspace_path"])
                    if not current_tree:
                        break
                    other_tree = uploaded_tree_digest(r["workspace_path"])
                    if not other_tree or other_tree != current_tree:
                        continue
                candidate = self.get_scan(r["id"])
                if candidate:
                    prev, prev_row = candidate, r
                    break
        if not prev:
            return {
                "previous_scan_id": None,
                "new": current["findings"],
                "resolved": [],
                "persisting": [],
                "unassessed": [],
            }
        prev = self.get_scan(prev_row["id"])
        key_fn=exact_key if current.get("summary",{}).get("fingerprint_schema")==2 or prev.get("summary",{}).get("fingerprint_schema")==2 else finding_key
        curr_map = {key_fn(f, current): f for f in current["findings"]}
        prev_map = {key_fn(f, prev): f for f in (prev["findings"] if prev else [])}
        new = [f for fp, f in curr_map.items() if fp not in prev_map]
        persisting = [f for fp, f in curr_map.items() if fp in prev_map]
        missing = [f for fp, f in prev_map.items() if fp not in curr_map]
        # Missing is not resolved without evidence of comparable, successful coverage.
        curr_summary, prev_summary = current["summary"], prev["summary"]
        same_scope = (
            current["profile"].get("target_url") == prev["profile"].get("target_url")
            and curr_summary.get("scan_profile") is not None
            and curr_summary.get("scan_profile") == prev_summary.get("scan_profile")
            and current["status"] in {"COMPLETED", "PARTIAL"}
        )
        curr_engines = curr_summary.get("engine_snapshot") or {}
        prev_engines = prev_summary.get("engine_snapshot") or {}
        passed_now = {t["tool"] for t in current["tool_runs"] if t["status"] == "PASS"}
        passed_before = {t["tool"] for t in prev["tool_runs"] if t["status"] == "PASS"}
        comparable = {
            tool for tool in passed_now & passed_before
            if curr_engines.get(tool) and curr_engines[tool] == prev_engines.get(tool)
        } if same_scope else set()
        resolved, unassessed = [], []
        for finding in missing:
            tools = {tool.strip() for tool in finding["tool"].split(",") if tool.strip()}
            (resolved if tools and tools <= comparable else unassessed).append(finding)
        return {
            "previous_scan_id": prev_row["id"],
            "new": new,
            "resolved": resolved,
            "unassessed": unassessed,
            "persisting": persisting,
        }

    def delete_scan(self, scan_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0
