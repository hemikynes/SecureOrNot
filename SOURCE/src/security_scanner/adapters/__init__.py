from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .bandit_adapter import BanditAdapter
from .base import BaseAdapter
from .gitleaks_adapter import GitleaksAdapter
from .nuclei_adapter import NucleiAdapter
from .pip_audit_adapter import PipAuditAdapter
from .semgrep_adapter import SemgrepAdapter
from .trivy_adapter import TrivyAdapter
from .wapiti_adapter import WapitiAdapter
from .zap_adapter import ZapAdapter

from ..registry import REGISTRY
from .p1 import P1Adapter
_IMPLEMENTATIONS={"bandit":BanditAdapter,"semgrep":SemgrepAdapter,"gitleaks":GitleaksAdapter,"trivy":TrivyAdapter,"wapiti":WapitiAdapter,"zap":ZapAdapter,"pip_audit":PipAuditAdapter,"nuclei":NucleiAdapter}
ADAPTERS:dict[str,BaseAdapter]={name:_IMPLEMENTATIONS[name]() if name in _IMPLEMENTATIONS else P1Adapter(name) for name in REGISTRY}


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _newest_mtime_iso(path: Path) -> str | None:
    files = [p for p in path.rglob("*") if p.is_file()]
    if not files:
        return None
    ts = max(p.stat().st_mtime for p in files)
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _freshness(updated_at: str | None, next_update: str | None = None) -> dict[str, object]:
    now = datetime.now(timezone.utc)
    updated = _parse_ts(updated_at)
    next_ts = _parse_ts(next_update)
    age_hours = round((now - updated).total_seconds() / 3600, 1) if updated else None
    stale = bool((next_ts and now > next_ts) or (age_hours is not None and age_hours > 48))
    return {
        "updated_at": updated_at,
        "next_update": next_update,
        "age_hours": age_hours,
        "stale": stale,
        "detail": "güncel" if not stale and updated_at else ("ESKİ" if stale else "bilinmiyor"),
    }


def get_db_status() -> dict[str, dict[str, object]]:
    """Legacy status shape backed by per-engine official freshness models."""
    from . import base
    from .. import data_health
    from ..registry import data_path

    home = base.SCANNER_HOME
    trivy_db = data_path("trivy", "db/trivy", home)
    semgrep_rules = data_path("semgrep", "rules/semgrep", home)
    nuclei_tpl = data_path("nuclei", "nuclei-templates-safe", home)

    trivy_meta = trivy_db / "db" / "metadata.json"
    trivy_updated = trivy_next = None
    if trivy_meta.exists():
        try:
            meta = json.loads(trivy_meta.read_text(encoding="utf-8"))
            trivy_updated = meta.get("UpdatedAt")
            trivy_next = meta.get("NextUpdate")
        except (json.JSONDecodeError, OSError):
            pass

    trivy = data_health.engine_data_health("trivy", home)
    semgrep = data_health.engine_data_health("semgrep", home)
    nuclei = data_health.engine_data_health("nuclei", home)
    now = datetime.now(timezone.utc)

    def age_hours(value):
        parsed = data_health._parse(value)
        return round((now - parsed).total_seconds() / 3600, 1) if parsed else None

    return {
        "trivy_db": {
            "present": trivy_db.exists(),
            "path": str(trivy_db),
            "updated_at": trivy_updated,
            "next_update": trivy_next,
            "age_hours": age_hours(trivy_updated),
            "stale": trivy["status"] == "stale",
            "status": trivy["status"],
            "detail": trivy["status_tr"],
            "health": trivy,
        },
        "semgrep_rules": {
            "present": semgrep_rules.exists(),
            "path": str(semgrep_rules),
            "updated_at": semgrep["data_date"],
            "next_update": None,
            "age_hours": None,
            "stale": semgrep["status"] == "stale",
            "status": semgrep["status"],
            "detail": semgrep["status_tr"],
            "health": semgrep,
        },
        "nuclei_templates": {
            "present": nuclei["status"] != "missing",
            "path": str(nuclei_tpl),
            "updated_at": nuclei["data_date"],
            "next_update": None,
            "age_hours": None,
            "stale": nuclei["status"] == "stale",
            "status": nuclei["status"],
            "detail": nuclei["status_tr"],
            "health": nuclei,
        },
    }
