"""Per-engine data freshness models based on each engine's own data behaviour.

No single artificial TTL is applied to every engine.  The four statuses shown to
users are: current, stale, missing and unverifiable.  Engines without an external
rule/database feed are reported as not applicable for data freshness.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .registry import REGISTRY, data_path, engine_path, active_generation

STATUS_LABELS = {
    "current": ("Güncel", "Current"),
    "stale": ("Eski", "Stale"),
    "missing": ("Eksik", "Missing"),
    "unverifiable": ("Doğrulanamadı", "Unverifiable"),
    "not_applicable": ("Veri gerektirmez", "No external data"),
}

SEMGREP_RULE_NAMES = {
    "python", "django", "javascript", "typescript", "golang", "java", "php",
    "ruby", "csharp", "dockerfile", "terraform", "kotlin", "rust",
}


def status_label(status: str, lang: str = "tr") -> str:
    labels = STATUS_LABELS.get(status, STATUS_LABELS["unverifiable"])
    return labels[1] if lang == "en" else labels[0]


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _parse(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed.year < 1971:
        return None
    return parsed


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if value else None


def _last_success(engine_id: str, home: Path) -> str | None:
    gen = active_generation(engine_id, home)
    if not gen:
        return None
    manifest = _read_json(gen / "manifest.json", {})
    return manifest.get("verified_at")


def _result(engine: str, model: str, status: str, source_tr: str, source_en: str,
            detail_tr: str, detail_en: str, *, data_date: str | None = None,
            valid_until: str | None = None, last_success: str | None = None,
            checked_at: str | None = None) -> dict[str, Any]:
    return {
        "engine": engine,
        "model": model,
        "status": status,
        "status_tr": status_label(status, "tr"),
        "status_en": status_label(status, "en"),
        "data_date": data_date,
        "last_success": last_success,
        "valid_until": valid_until,
        "last_checked": checked_at or datetime.now(timezone.utc).isoformat(),
        "source_tr": source_tr,
        "source_en": source_en,
        "detail_tr": detail_tr,
        "detail_en": detail_en,
    }


def engine_data_health(engine_id: str, home: Path, now: datetime | None = None) -> dict[str, Any]:
    home = Path(home)
    now = now or datetime.now(timezone.utc)
    checked = now.isoformat()
    last = _last_success(engine_id, home)

    if engine_id == "trivy":
        root = data_path("trivy", "db/trivy", home)
        meta = _read_json(root / "db" / "metadata.json", {})
        if not meta:
            return _result(engine_id, "official_db_expiry",
                           "missing",
                           "Resmî Trivy CVE veritabanı (db/metadata.json)",
                           "Official Trivy CVE database (db/metadata.json)",
                           "Trivy CVE veritabanı veya metadata dosyası bulunamadı.",
                           "Trivy CVE database or metadata file is missing.",
                           last_success=last, checked_at=checked)
        updated = _parse(meta.get("UpdatedAt"))
        expires = _parse(meta.get("NextUpdate"))
        base = dict(data_date=_iso(updated), valid_until=_iso(expires), last_success=last, checked_at=checked)
        if not updated or not expires:
            return _result(engine_id, "official_db_expiry", "unverifiable",
                           "Resmî Trivy CVE veritabanı", "Official Trivy CVE database",
                           "Veritabanı meta verisinde tarih alanları geçersiz; güncellik doğrulanamadı.",
                           "Database metadata dates are invalid; freshness could not be verified.", **base)
        if now > expires:
            return _result(engine_id, "official_db_expiry", "stale",
                           "Resmî Trivy CVE veritabanı", "Official Trivy CVE database",
                           f"Trivy veritabanının resmî geçerlilik sonu ({expires.date().isoformat()}) geçti.",
                           f"Trivy database official validity end ({expires.date().isoformat()}) has passed.", **base)
        if updated > now:
            return _result(engine_id, "official_db_expiry", "unverifiable",
                           "Resmî Trivy CVE veritabanı", "Official Trivy CVE database",
                           "Veritabanı tarihi gelecekte görünüyor; güncellik doğrulanamadı.",
                           "Database date appears to be in the future; freshness could not be verified.", **base)
        return _result(engine_id, "official_db_expiry", "current",
                       "Resmî Trivy CVE veritabanı", "Official Trivy CVE database",
                       "Trivy veritabanı resmî geçerlilik penceresi içinde.",
                       "Trivy database is within its official validity window.", **base)

    if engine_id == "semgrep":
        root = data_path("semgrep", "rules/semgrep", home)
        present = {p.stem for p in root.glob("*.yaml") if p.is_file()} if root.is_dir() else set()
        if not root.is_dir() or present != SEMGREP_RULE_NAMES:
            return _result(engine_id, "bundled_rules_no_expiry", "missing",
                           "Ürünle gelen 13 dahili Semgrep kural paketi",
                           "13 bundled internal Semgrep rule packs",
                           f"Semgrep kural paketleri eksik veya eksik kapsamlı ({len(present)}/13).",
                           f"Semgrep rule packs are missing or incomplete ({len(present)}/13).",
                           last_success=last, checked_at=checked)
        return _result(engine_id, "bundled_rules_no_expiry", "current",
                       "Ürünle gelen 13 dahili Semgrep kural paketi",
                       "13 bundled internal Semgrep rule packs",
                       "13/13 kural paketi mevcut; dahili paket olduğu için resmî bir son kullanma tarihi yoktur.",
                       "13/13 rule packs present; bundled rules have no official expiry date.",
                       data_date=last, last_success=last, checked_at=checked)

    if engine_id == "nuclei":
        root = data_path("nuclei", "nuclei-templates-safe", home)
        count = len(list(root.glob("*.yaml"))) if root.is_dir() else 0
        installed = engine_path("nuclei", home).is_file()
        if count == 0:
            extra_tr = "" if installed else " Ayrıca Nuclei motoru bu kurulumda kurulu değil."
            extra_en = "" if installed else " The Nuclei engine is also not installed in this setup."
            return _result(engine_id, "reviewed_template_subset_no_expiry", "missing",
                           "İncelenmiş güvenli Nuclei şablon alt kümesi",
                           "Reviewed safe Nuclei template subset",
                           "Onaylı Nuclei şablonları bulunamadı." + extra_tr,
                           "Approved Nuclei templates were not found." + extra_en,
                           last_success=last, checked_at=checked)
        return _result(engine_id, "reviewed_template_subset_no_expiry", "current",
                       "İncelenmiş güvenli Nuclei şablon alt kümesi",
                       "Reviewed safe Nuclei template subset",
                       f"{count} onaylı şablon mevcut; resmî bir son kullanma tarihi yoktur.",
                       f"{count} approved templates present; no official expiry date.",
                       data_date=last, last_success=last, checked_at=checked)

    if engine_id == "osv":
        root = data_path("osv", "db/osv", home)
        manifest = _read_json(root / "manifest.json", [])
        if not isinstance(manifest, list) or not manifest:
            return _result(engine_id, "offline_snapshot_no_expiry", "missing",
                           "OSV çevrimdışı ekosistem anlık görüntüsü",
                           "OSV offline ecosystem snapshot",
                           "OSV çevrimdışı anlık görüntüsü bulunamadı.",
                           "OSV offline snapshot was not found.",
                           last_success=last, checked_at=checked)
        dates = [d for row in manifest if isinstance(row, dict) and (d := _parse(row.get("modified")))]
        newest = max(dates) if dates else None
        return _result(engine_id, "offline_snapshot_no_expiry", "unverifiable",
                       "OSV çevrimdışı ekosistem anlık görüntüsü (resmî --offline modu)",
                       "OSV offline ecosystem snapshot (official --offline mode)",
                       f"Anlık görüntü tarihi {newest.date().isoformat() if newest else 'bilinmiyor'}; ağ kapalı olduğundan daha yeni resmî veri olup olmadığı doğrulanamaz. Resmî son kullanma tarihi yoktur.",
                       f"Snapshot date {newest.date().isoformat() if newest else 'unknown'}; with the network closed, newer official data cannot be checked. There is no official expiry date.",
                       data_date=_iso(newest), last_success=last, checked_at=checked)

    if engine_id == "pip_audit":
        root = data_path("pip_audit", "db/pip-audit-pypi", home)
        manifest = _read_json(root / "manifest.json", {})
        entries = manifest.get("entries") if isinstance(manifest, dict) else None
        if not isinstance(entries, dict) or not entries:
            return _result(engine_id, "verified_offline_snapshot", "missing",
                           "Doğrulanmış çevrimdışı PyPI anlık görüntüsü",
                           "Verified offline PyPI snapshot",
                           "Doğrulanmış çevrimdışı PyPI anlık görüntüsü bulunamadı.",
                           "Verified offline PyPI snapshot was not found.",
                           last_success=last, checked_at=checked)
        return _result(engine_id, "verified_offline_snapshot", "unverifiable",
                       "Doğrulanmış çevrimdışı PyPI anlık görüntüsü",
                       "Verified offline PyPI snapshot",
                       f"Yalnızca {len(entries)} sabitlenmiş paket sürümü için doğrulanmış kayıt var; kapsam sınırlıdır ve güncellik upstream'e göre doğrulanamaz. Resmî son kullanma tarihi yoktur.",
                       f"Verified records exist for only {len(entries)} pinned package versions; coverage is limited and freshness cannot be verified against upstream. There is no official expiry date.",
                       data_date=last, last_success=last, checked_at=checked)

    if engine_id == "retire":
        # Retire.js ships its database inside the prepared engine generation.
        gen = active_generation("retire", home)
        root = gen if gen else data_path("retire", "db/retire", home)
        manifest_path = root / "database-manifest.json"
        meta = _read_json(manifest_path, {})
        has_data = (root / "jsrepository.json").is_file() or manifest_path.is_file()
        if not has_data:
            return _result(engine_id, "snapshot_no_published_expiry", "missing",
                           "Retire.js JavaScript bileşen verisi",
                           "Retire.js JavaScript component data",
                           "Retire.js bileşen verisi bulunamadı.",
                           "Retire.js component data was not found.",
                           last_success=last, checked_at=checked)
        modified = _parse(meta.get("last_modified"))
        return _result(engine_id, "snapshot_no_published_expiry",
                       "current" if modified else "unverifiable",
                       "Retire.js JavaScript bileşen verisi",
                       "Retire.js JavaScript component data",
                       "Retire.js verisi mevcut; yayıncı son değişiklik tarihi yok, bu nedenle yaş tabanlı eskilik uygulanmaz." if not modified else "Retire.js verisi yayıncı tarihiyle mevcut.",
                       "Retire.js data is present; no publisher modification date is available, so no age-based expiry is applied." if not modified else "Retire.js data is present with a publisher date.",
                       data_date=_iso(modified), last_success=last, checked_at=checked)

    if engine_id == "checkov":
        installed = engine_path("checkov", home).is_file()
        return _result(engine_id, "bundled_with_engine", "current" if installed else "missing",
                       "Checkov ile gelen politikalar", "Policies bundled with Checkov",
                       "Kurallar Checkov motor sürümüyle gelir; ayrı bir veri geçerlilik süresi yoktur." if installed else "Checkov kurulu değil; paketli politikalar yok.",
                       "Policies ship with the installed Checkov version and have no separate data expiry." if installed else "Checkov is not installed; bundled policies are unavailable.",
                       data_date=last, last_success=last, checked_at=checked)

    if engine_id == "foxguard":
        installed = engine_path("foxguard", home).is_file()
        return _result(engine_id, "bundled_with_engine", "current" if installed else "missing",
                       "Foxguard ile gelen yerleşik kurallar",
                       "Built-in rules bundled with Foxguard",
                       "Kurallar Foxguard motor sürümüyle gelir; ayrı bir veri geçerlilik süresi yoktur." if installed else "Foxguard kurulu değil; paketli kurallar yok.",
                       "Rules ship with the installed Foxguard version and have no separate data expiry." if installed else "Foxguard is not installed; bundled rules are unavailable.",
                       data_date=last, last_success=last, checked_at=checked)

    if engine_id == "cppcheck":
        installed = engine_path("cppcheck", home).is_file()
        return _result(engine_id, "bundled_with_engine", "current" if installed else "missing",
                       "Cppcheck ile gelen standart yapılandırmalar",
                       "Standard configurations bundled with Cppcheck",
                       "Yapılandırmalar Cppcheck sürümüyle gelir; ayrı bir veri geçerlilik süresi yoktur." if installed else "Cppcheck kurulu değil.",
                       "Configurations ship with the Cppcheck version and have no separate data expiry." if installed else "Cppcheck is not installed.",
                       data_date=last, last_success=last, checked_at=checked)

    return _result(engine_id, "no_external_data", "not_applicable",
                   "Harici kural/veri akışı yok", "No external rules/data feed",
                   "Bu motor için ayrı bir güncellenebilir veri kaynağı tanımlı değildir.",
                   "No separately updatable data source is defined for this engine.",
                   checked_at=checked)


def all_data_health(home: Path, now: datetime | None = None) -> dict[str, dict[str, Any]]:
    return {engine_id: engine_data_health(engine_id, home, now) for engine_id in REGISTRY}


def warnings_for_tools(tools: list[str] | set[str], home: Path, lang: str = "tr") -> list[dict[str, Any]]:
    """User-visible pre-scan warnings for engines whose data is stale or missing."""
    warnings = []
    for engine_id in tools:
        if engine_id not in REGISTRY:
            continue
        health = engine_data_health(engine_id, home)
        if health["status"] not in {"stale", "missing"}:
            continue
        if not engine_path(engine_id, home).is_file():
            # An engine that is not installed is reported as unavailable, not as
            # a database warning for the current scan.
            continue
        warnings.append({
            "engine": engine_id,
            "status": health["status"],
            "label": status_label(health["status"], lang),
            "label_tr": status_label(health["status"], "tr"),
            "label_en": status_label(health["status"], "en"),
            "detail": health["detail_en"] if lang == "en" else health["detail_tr"],
            "detail_tr": health["detail_tr"],
            "detail_en": health["detail_en"],
            "data_date": health["data_date"],
            "valid_until": health["valid_until"],
        })
    return warnings
