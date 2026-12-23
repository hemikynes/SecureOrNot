"""Persistent, validated user-visible application settings.

Settings are stored next to (never inside) scan history so a reset or validation
failure cannot touch scanner.db or existing reports. Mandatory safety warnings
are enforced in the scan path regardless of user preferences.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULTS: dict[str, Any] = {
    "default_language": "tr",
    "default_theme": "light",
    "default_profile": "standard",
    "optional_engines_default": False,
    "auto_update_check": False,
    "stale_data_warnings": True,
    "default_report_language": "tr",
    "timezone": "Europe/Istanbul",
}

_LOCK = threading.RLock()

_CHOICES = {
    "default_language": {"tr", "en"},
    "default_theme": {"light", "dark", "system"},
    "default_profile": {"quick", "standard", "deep"},
    "default_report_language": {"tr", "en"},
}
_BOOLS = {"optional_engines_default", "auto_update_check", "stale_data_warnings"}


def _path(base_dir: str | Path) -> Path:
    return Path(base_dir) / "data" / "settings.json"


def _validate(key: str, value: Any) -> Any:
    if key not in DEFAULTS:
        raise ValueError(f"Unknown setting: {key}")
    if key in _CHOICES:
        if not isinstance(value, str) or value not in _CHOICES[key]:
            raise ValueError(f"Invalid value for {key}")
        return value
    if key in _BOOLS:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in {"true", "false", "1", "0", "on", "off"}:
            return value.lower() in {"true", "1", "on"}
        raise ValueError(f"Invalid boolean for {key}")
    if key == "timezone":
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 80 or value.strip() != value:
            raise ValueError("Invalid timezone")
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            raise ValueError("Invalid timezone") from None
        return value
    raise ValueError(f"Unsupported setting: {key}")


def load(base_dir: str | Path) -> dict[str, Any]:
    """Load stored settings, falling back per-key to safe defaults."""
    with _LOCK:
        result = dict(DEFAULTS)
        try:
            raw = json.loads(_path(base_dir).read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, ValueError):
            return result
        if not isinstance(raw, dict):
            return result
        for key, value in raw.items():
            try:
                result[key] = _validate(key, value)
            except ValueError:
                continue
        return result


def update(base_dir: str | Path, changes: dict[str, Any]) -> dict[str, Any]:
    """Validate all supplied changes first, then atomically persist."""
    if not isinstance(changes, dict) or not changes:
        raise ValueError("No settings supplied")
    validated = {key: _validate(key, value) for key, value in changes.items()}
    with _LOCK:
        current = load(base_dir)
        current.update(validated)
        path = _path(base_dir)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="settings-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(current, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)
        return current


def reset(base_dir: str | Path) -> dict[str, Any]:
    with _LOCK:
        path = _path(base_dir)
        if path.exists():
            path.unlink()
        return dict(DEFAULTS)
