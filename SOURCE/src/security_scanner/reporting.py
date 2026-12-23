from __future__ import annotations

import html
import re
from . import PRODUCT_NAME, report_product, platform_support
from .project_identity import scan_name
from .finding_view import category,guidance,references
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from zoneinfo import ZoneInfo

    LOCAL_TZ = ZoneInfo("Europe/Istanbul")
except Exception:  # pragma: no cover - tzdata missing fallback
    LOCAL_TZ = timezone(timedelta(hours=3))

STATUS_LABELS = {
    "tr": {
        "COMPLETED": "Tamamlandı",
        "RUNNING": "Çalışıyor",
        "CANCELLED": "İptal edildi",
        "PASS": "Başarılı",
        "PARTIAL": "Kısmi",
        "SKIPPED": "Atlandı",
        "UNSUPPORTED": "Desteklenmiyor",
        "TARGET_INCOMPATIBLE": "Hedef uyumsuz",
        "NOT_INSTALLED": "Kurulu değil",
        "DATA_MISSING": "Veri eksik",
        "TIMEOUT": "Süre aşımı",
        "FAILED": "Başarısız",
    },
    "en": {
        "COMPLETED": "Completed",
        "RUNNING": "Running",
        "CANCELLED": "Cancelled",
        "PASS": "Pass",
        "PARTIAL": "Partial",
        "SKIPPED": "Skipped",
        "UNSUPPORTED": "Unsupported",
        "TARGET_INCOMPATIBLE": "Incompatible target",
        "NOT_INSTALLED": "Not installed",
        "DATA_MISSING": "Missing data",
        "TIMEOUT": "Timed out",
        "FAILED": "Failed",
    },
}

SEVERITY_LABELS = {
    "tr": {"CRITICAL": "KRİTİK", "HIGH": "YÜKSEK", "MEDIUM": "ORTA", "LOW": "DÜŞÜK", "INFO": "BİLGİ"},
    "en": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"},
}

LABELS = {
    "tr": {
        "title": f"{PRODUCT_NAME} — Güvenlik Denetim Raporu",
        "project": "Proje",
        "status": "Durum",
        "duration": "Süre",
        "disclaimer_raw": "Not: Bulgular ham tarama çıktılarıdır; doğrulanmış güvenlik açığı olarak sunulmaz.",
        "disclaimer_http": "Uyarı: HTTP laboratuvar bulguları doğrudan canlı HTTPS ortamına atfedilmemelidir.",
        "tools": "Araç Çalıştırmaları",
        "findings": "Birleştirilmiş Bulgular",
        "diff": "Önceki Taramayla Karşılaştırma",
        "new": "Yeni",
        "resolved": "Giderilen",
        "persisting": "Devam Eden",
        "severity": "Önem",
        "tool": "Araç",
        "location": "Konum",
        "evidence": "Redakte Kanıt",
        "note": "Not",
    },
    "en": {
        "title": f"{PRODUCT_NAME} — Security Audit Report",
        "project": "Project",
        "status": "Status",
        "duration": "Duration",
        "disclaimer_raw": "Note: Findings are raw scanner outputs and are not presented as verified vulnerabilities.",
        "disclaimer_http": "Warning: HTTP lab findings must not be directly attributed to live HTTPS environments.",
        "tools": "Tool Runs",
        "findings": "Deduplicated Findings",
        "diff": "Comparison with Previous Scan",
        "new": "New",
        "resolved": "Resolved",
        "persisting": "Persisting",
        "severity": "Severity",
        "tool": "Tool",
        "location": "Location",
        "evidence": "Redacted Evidence",
        "note": "Note",
    },
}


def local_time(value: str | datetime | None) -> str:
    """Convert a UTC ISO timestamp to local time (UTC) for display."""
    if not value:
        return ""
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    else:
        parsed = value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")


def project_name(source: str | None) -> str:
    """Return a safe display name, preferring verified bridge repository metadata."""
    if not source:
        return ""
    s = source.strip().rstrip("/\\")
    if "://" in s or s.startswith("git@"):
        return s.split("/")[-1].removesuffix(".git")
    path = Path(s)
    marker = path / ".repo_name"
    try:
        if marker.is_file() and not platform_support.is_link_like(marker):
            value = marker.read_text(encoding="utf-8").strip()
            parts = value.split("/")
            if len(parts) == 2 and all(part not in {".", ".."} and len(part) <= 100 and all(c.isalnum() or c in "._-" for c in part) for part in parts):
                return value
    except (OSError, UnicodeError):
        pass
    return path.name or s


def status_label(value: str | None, lang: str = "tr") -> str:
    return STATUS_LABELS.get(lang, STATUS_LABELS["tr"]).get(str(value or ""), str(value or ""))


# Translate known scanner-owned messages at presentation time; retain raw tool output.
_REASON_EN = {
    "Python kaynak dosyası tespit edilmedi": "No Python source files detected",
    "Desteklenen SAST dili (Python/JS) tespit edilmedi": "No supported SAST language (Python/JS) detected",
    "İsteğe bağlı araç (varsayılan olarak kapalı)": "Optional engine (disabled by default)",
    "İsteğe bağlı motor (varsayılan olarak kapalı)": "Optional engine (disabled by default)",
    "İsteğe bağlı araç": "Optional engine",
    "No applicable language": "No applicable language",
    "Hedef URL verilmedi (yalnızca statik tarama)": "No target URL provided (static scan only)",
    "Python bağımlılık dosyası bulunamadı": "No Python dependency file found",
    "Hedef URL verilmedi": "No target URL provided",
    "İsteğe bağlı araç (çevrimiçi OSV sorgusu gerektirir)": "Optional engine (requires an online OSV query)",
    "İsteğe bağlı araç (varsayılan olarak kapalı)": "Optional engine (disabled by default)",
    "Yalnız çevrimdışı SAST; SCA/gizli bilgi/PQC kipleri kapalı": "Offline SAST only; SCA/secrets/PQC modes disabled",
    "Boş Foxguard çıktısı": "Empty Foxguard output",
    "Geçersiz Foxguard çıktısı": "Invalid Foxguard output",
    "Uzun yol hedefi: Foxguard genişletilmiş uzun yol üzerinden taradı": "Long-path target: Foxguard scanned via extended-length path",
}

def reason_label(value: str | None, lang: str = "tr") -> str:
    reason = str(value or "")
    if lang == "en":
        if reason in _REASON_EN:
            return _REASON_EN[reason]
        result = reason
        result = re.sub(r"Foxguard çıkış kodu (-?\d+)", r"Foxguard exit \1", result)
        result = re.sub(r"Foxguard sürüm bildirimi: (\S+)", r"Foxguard reported version \1", result)
        result = re.sub(r"Motor çıkış kodu (-?\d+)", r"Engine exit \1", result)
        return result
    exact = {
        "Not selected": "Seçilmedi",
        "Not selected in quick profile": "Hızlı profilde seçilmedi",
        "No applicable language": "Uygun dil bulunamadı",
        "No applicable approved rule pack": "Uygun onaylı kural paketi yok",
        "No dependency manifest or lockfile": "Bağımlılık manifesti/kilit dosyası bulunamadı",
        "No GitHub Actions workflow": "GitHub Actions workflow bulunamadı",
        "No applicable IaC files": "Uygun IaC dosyası bulunamadı",
        "Optional engine (disabled by default)": "İsteğe bağlı motor (varsayılan olarak kapalı)",
        "Offline audits only; online audits not covered": "Yalnız çevrimdışı denetimler; çevrimiçi denetimler kapsanmıyor",
        "npm manifest without pinned lockfile; no dependency resolution": "Sabitlenmiş npm kilidi yok; bağımlılık çözümleme kapalı",
        "Lexical heuristic only; review actual use and reachability": "Yalnız sözcüksel sezgi; gerçek kullanımı ve erişilebilirliği inceleyin",
        "Protocol, weak cipher and trust checks only; no external target or online trust update": "Yalnız protokol, zayıf şifre ve güven denetimi; dış hedef veya çevrimiçi güven güncellemesi yok",
        "Requires a web or TLS target; this build only scans source code": "Web veya TLS hedefi gerekir; bu sürüm yalnızca kaynak kodunu tarar",
        "Engine timed out": "Motorun çalışma süresi doldu",
        "Offline pip-audit timed out": "Çevrimdışı pip-audit süresi doldu",
        "No verified offline PyPI snapshot": "Doğrulanmış çevrimdışı PyPI verisi yok",
        "Offline pip-audit requires a regular requirements.txt": "Çevrimdışı pip-audit için standart bir requirements.txt dosyası gerekir",
        "Multiple nested requirements.txt files; use a project root with a single manifest": "Birden fazla alt dizinde requirements.txt var; tek manifest içeren proje kökünü seçin",
        "Project could not be prepared": "Proje taramaya hazırlanamadı",
        "Limited offline PyPI snapshot; select explicitly in Custom": "Sınırlı çevrimdışı PyPI anlık görüntüsü; bu motor yalnızca Özel profilde açıkça seçildiğinde değerlendirilir",
        "Approved engine binary missing": "Onaylı motor çalıştırılabilir dosyası yok",
        "Verified Go runtime missing": "Doğrulanmış Go çalışma ortamı yok",
        "pip-audit runtime not installed": "pip-audit çalışma ortamı kurulu değil",
        "Interrupted before service restart": "Hizmet yeniden başlamadan önce yarıda kesildi",
        "Cancelled by user": "Kullanıcı tarafından iptal edildi",
        "Invalid engine output": "Geçersiz motor çıktısı",
        "No parsed dependency results": "Ayrıştırılmış bağımlılık sonucu yok",
        "Offline advisory data covers PyPI/npm only; other ecosystems unassessed": "Çevrimdışı danışma verisi yalnız PyPI/npm kapsıyor; diğer ekosistemler değerlendirilmedi",
        "No supported pinned PyPI/npm lockfiles; source resolution disabled": "Desteklenen sabitlenmiş PyPI/npm kilit dosyası yok; kaynak çözümleme kapalı",
        "Offline OSV advisory data covers PyPI only; npm lockfiles skipped offline": "Çevrimdışı OSV danışma verisi yalnız PyPI kapsıyor; npm kilit dosyaları çevrimdışı atlandı",
        "Offline OSV advisory data for PyPI is unavailable; PyPI lockfiles skipped offline": "PyPI için çevrimdışı OSV danışma verisi yok; PyPI kilit dosyaları çevrimdışı atlandı",
        "Offline OSV local database unavailable for requested ecosystem; results incomplete": "İstenen ekosistem için çevrimdışı OSV yerel veritabanı yok; sonuçlar eksik",
        "Long-path target: Semgrep may skip files beyond Windows MAX_PATH": "Uzun yol hedefi: Semgrep Windows MAX_PATH ötesindeki dosyaları atlayabilir",
        "Long-path target: Syft may skip files beyond Windows MAX_PATH; SBOM may be incomplete": "Uzun yol hedefi: Syft Windows MAX_PATH ötesindeki dosyaları atlayabilir; SBOM eksik olabilir",
        "Long-path target: ShellCheck may skip files beyond Windows MAX_PATH": "Uzun yol hedefi: ShellCheck Windows MAX_PATH ötesindeki dosyaları atlayabilir",
        "Offline advisory data unavailable; no network request was made": "Çevrimdışı danışma verisi yok; ağ isteği yapılmadı",
        "No supported pinned PyPI lockfile; source resolution disabled": "Desteklenen sabitlenmiş PyPI kilit dosyası yok; kaynak çözümleme kapalı",
        "Go module is required for offline type analysis": "Çevrimdışı tip analizi için Go modülü gerekir",
        "Local Go replacement excluded": "Yerel Go değiştirmesi kapsam dışı bırakıldı",
        "Go source size limit": "Go kaynak boyutu sınırı aşıldı",
        "Go scan budget reached": "Go tarama bütçesi doldu",
        "Go module count limit": "Go modül sayısı sınırı aşıldı",
        "Go package errors; external modules not downloaded": "Go paket hataları var; harici modüller indirilmedi",
        "Source-suppressed policies": "Kaynakta bastırılan politikalar",
        "IaC parsing errors": "IaC ayrıştırma hataları",
        "Time budget exhausted": "Süre bütçesi doldu",
        "TLS scan incomplete": "TLS taraması tamamlanmadı",
        "Invalid TLS scan output": "Geçersiz TLS tarama çıktısı",
        "Shell source directives may affect coverage; no external sources enabled": "Shell 'source' direktifleri kapsamı etkileyebilir; harici dosya takibi kapalı",
        "Incomplete rule analysis": "Kural analizi tamamlanmadı",
        "Engine exited with non-success status": "Motor başarı dışı durum koduyla çıktı",
        "Offline SAST only; SCA/secrets/PQC modes disabled": "Yalnız çevrimdışı SAST; SCA/gizli bilgi/PQC kipleri kapalı",
        "Empty Foxguard output": "Boş Foxguard çıktısı",
        "Invalid Foxguard output": "Geçersiz Foxguard çıktısı",
        "Long-path target: Foxguard scanned via extended-length path": "Uzun yol hedefi: Foxguard genişletilmiş uzun yol üzerinden taradı",
        "Engine did not provide evidence.": "Motor kanıt sağlamadı.",
    }
    mapping = {
        "No dependency manifest or lockfile": "Bağımlılık manifesti/kilit dosyası bulunamadı",
        "No GitHub Actions workflow": "GitHub Actions workflow bulunamadı",
        "No applicable IaC files": "Uygun IaC dosyası bulunamadı",
        "Optional engine (disabled by default)": "İsteğe bağlı motor (varsayılan olarak kapalı)",
        "Offline audits only; online audits not covered": "Yalnız çevrimdışı denetimler; çevrimiçi denetimler kapsanmıyor",
        "Shell source directives may affect coverage; no external sources enabled": "Shell 'source' direktifleri kapsamı etkileyebilir; harici dosya takibi kapalı",
        "npm manifest without pinned lockfile; no dependency resolution": "Sabitlenmiş npm kilidi yok; bağımlılık çözümleme kapalı",
        "Lexical heuristic only; review actual use and reachability": "Yalnız sözcüksel sezgi; gerçek kullanımı ve erişilebilirliği inceleyin",
        "Protocol, weak cipher and trust checks only; no external target or online trust update": "Yalnız protokol, zayıf şifre ve güven denetimi; dış hedef veya çevrimiçi güven güncellemesi yok",
        "Requires a web or TLS target; this build only scans source code": "Web veya TLS hedefi gerekir; bu sürüm yalnızca kaynak kodunu tarar",
        "Engine timed out": "Motorun çalışma süresi doldu",
        "Offline pip-audit timed out": "Çevrimdışı pip-audit süresi doldu",
        "No verified offline PyPI snapshot": "Doğrulanmış çevrimdışı PyPI verisi yok",
        "Offline pip-audit requires a regular requirements.txt": "Çevrimdışı pip-audit için standart bir requirements.txt dosyası gerekir",
        "Multiple nested requirements.txt files; use a project root with a single manifest": "Birden fazla alt dizinde requirements.txt var; tek manifest içeren proje kökünü seçin",
        "Project could not be prepared": "Proje taramaya hazırlanamadı",
        "Limited offline PyPI snapshot; select explicitly in Custom": "Sınırlı çevrimdışı PyPI anlık görüntüsü; bu motor yalnızca Özel profilde açıkça seçildiğinde değerlendirilir",
        "Approved engine binary missing": "Onaylı motor çalıştırılabilir dosyası yok",
        "Verified Go runtime missing": "Doğrulanmış Go çalışma ortamı yok",
        "pip-audit runtime not installed": "pip-audit çalışma ortamı kurulu değil",
    }
    if reason in exact:
        return exact[reason]
    result = reason
    # Replace known phrases first (longest first) so compound engine reasons keep translating.
    for key in sorted(exact, key=len, reverse=True):
        if key in result:
            result = result.replace(key, exact[key])
    patterns = (
        (r"Offline PyPI: (\d+) checked; (\d+) missing; (\d+) unsupported",
         lambda m: f"Çevrimdışı PyPI: {m.group(1)} denetlendi; {m.group(2)} için veri eksik; {m.group(3)} desteklenmiyor"),
        (r"Explicit local lockfile inputs: (\d+)", lambda m: f"Doğrudan yerel kilit dosyası girdileri: {m.group(1)}"),
        (r"SBOM components: (\d+)", lambda m: f"SBOM bileşenleri: {m.group(1)}"),
        (r"Source-suppressed policies: (\d+)", lambda m: f"Kaynakta bastırılan politikalar: {m.group(1)}"),
        (r"Engine exit (-?\d+)", lambda m: f"Motor çıkış kodu {m.group(1)}"),
        (r"Foxguard exit (-?\d+)", lambda m: f"Foxguard çıkış kodu {m.group(1)}"),
        (r"Foxguard reported version (\S+)", lambda m: f"Foxguard sürüm bildirimi: {m.group(1)}"),
    )
    for pattern, replacement in patterns:
        result = re.sub(pattern, replacement, result)
    if "Engine did not return valid results" in result:
        result = result.replace("Engine did not return valid results", "Motor geçerli sonuç döndürmedi")
    return result


def tool_label(value: str | None) -> str:
    """Stable visible engine names without changing API/registry keys."""
    text = str(value or "")
    names = {"pip_audit": "pip-audit", "pip audit": "pip-audit", "osv": "OSV", "foxguard": "Foxguard"}
    return re.sub(r"(?i)(?<![A-Za-z0-9_])(pip[ _]audit|osv|foxguard)(?![A-Za-z0-9_])",
                  lambda m: names.get(m.group(1).lower(), m.group(0)), text)

def tool_status_color(value: str | None) -> str:
    return {"PASS": "green", "COMPLETED": "green", "FAILED": "red",
            "PARTIAL": "yellow", "SKIPPED": "secondary", "UNSUPPORTED": "orange",
            "CANCELLED": "purple", "RUNNING": "blue", "TIMEOUT": "red",
            "TARGET_INCOMPATIBLE": "orange", "DATA_MISSING": "yellow", "NOT_INSTALLED": "orange"}.get(str(value or ""), "secondary")


def severity_label(value: str | None, lang: str = "tr") -> str:
    return SEVERITY_LABELS.get(lang, SEVERITY_LABELS["tr"]).get(str(value or "").upper(), str(value or ""))


def _rel_path(fp: str | None) -> str:
    if not fp:
        return ""
    if "/workspaces/" in fp:
        tail = fp.split("/workspaces/", 1)[1]
        if "/" in tail:
            return tail.split("/", 1)[1]
    return fp


def write_json_report(scan_data: dict[str, Any], diff_data: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"product": report_product(), "scan": scan_data, "comparison": diff_data}
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path


def render_html_report(scan_data: dict[str, Any], diff_data: dict[str, Any], lang: str = "tr") -> str:
    """Render a standalone printable report using the locally hosted Tabler UI."""
    t = LABELS.get(lang, LABELS["tr"])
    has_http = any(f.get("is_lab_http") for f in scan_data.get("findings", []))
    severities = scan_data.get("summary", {}).get("by_severity", {})
    colors = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue", "INFO": "secondary"}
    cards = "".join(
        f'<div class="col-6 col-md"><div class="card"><div class="card-status-top bg-{colors.get(key, "secondary")}"></div><div class="card-body p-3"><div class="text-secondary">{html.escape(severity_label(key, lang))}</div><div class="h1 mb-0">{int(severities.get(key, 0) or 0)}</div></div></div></div>'
        for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )
    tool_rows = "".join(
        f'<tr><td>{html.escape(str(tool_label(row.get("tool", ""))))}</td><td><span class="badge bg-{tool_status_color(row.get("status"))}-lt text-{tool_status_color(row.get("status"))}">{html.escape(status_label(row.get("status", ""), lang))}</span></td>'
        f'<td>{float(row.get("duration_sec", 0) or 0):.2f}s</td><td>{int(row.get("findings_count", 0) or 0)}</td>'
        f'<td>{html.escape(reason_label(row.get("reason"), lang))}</td></tr>'
        for row in scan_data.get("tool_runs", [])
    )
    finding_rows = "".join(
        '<details class="list-group-item"><summary class="d-flex flex-wrap align-items-center gap-2">'
        f'<span class="badge bg-{colors.get(str(f.get("severity", "INFO")).upper(), "secondary")}-lt">{html.escape(severity_label(f.get("severity", ""), lang))}</span>'
        f'<strong>{html.escape(str(f.get("title", "")))}</strong>'
        f'{f' <span class="badge bg-info-lt">{html.escape(str(f.get("cwe", "")))}</span>' if f.get("cwe") else ""}'
        f'<span class="text-secondary ms-auto">{html.escape(str(tool_label(f.get("tool", ""))))}</span></summary>'
        f'<div class="pt-3"><div class="text-secondary small">{html.escape(t["location"])}</div><code>{html.escape(str(f.get("file_path") or f.get("url") or ""))}:{html.escape(str(f.get("line") or ""))}</code>'
        f'<div class="text-secondary small mt-2">{html.escape(t["evidence"])}</div><pre><code>{html.escape(str(f.get("redacted_evidence", "")))}</code></pre></div></details>'
        for f in scan_data.get("findings", [])
    )
    snapshot = html.escape(json.dumps(scan_data.get("summary",{}).get("engine_snapshot",{}),ensure_ascii=False))
    snapshot_html = f'<div class="card mb-3"><div class="card-body"><h2>{"Engine/data versions" if lang=="en" else "Motor/veri sürümleri"}</h2><pre style="white-space:pre-wrap;overflow-wrap:anywhere">{snapshot}</pre></div></div>' if scan_data.get("summary",{}).get("engine_snapshot") else ""
    http_banner = f'<div class="alert alert-warning">{html.escape(t["disclaimer_http"])}</div>' if has_http else ""
    raw_disclaimer = html.escape(t["disclaimer_raw"])
    name = html.escape(scan_name(scan_data))
    status = html.escape(status_label(scan_data.get("status", ""), lang))
    status_color=tool_status_color(scan_data.get("status"))
    started = html.escape(local_time(scan_data.get("started_at")))
    html_lang = "en" if lang == "en" else "tr"
    theme_label = "Toggle theme" if lang == "en" else "Temayı değiştirin"
    theme_controls = f'<button class="btn btn-outline-secondary btn-sm no-print me-2" type="button" onclick="toggleReportTheme()" aria-label="{html.escape(theme_label)}"><i id="report-theme-icon" class="ti ti-moon"></i></button>'
    theme_script = "<script>(function(){const e=document.documentElement,s=localStorage.getItem('theme');if(s)e.setAttribute('data-bs-theme',s);const i=document.getElementById('report-theme-icon');if(i&&e.getAttribute('data-bs-theme')==='dark'){i.classList.replace('ti-moon','ti-sun');}})();function toggleReportTheme(){const e=document.documentElement,n=e.getAttribute('data-bs-theme')==='dark'?'light':'dark';e.setAttribute('data-bs-theme',n);localStorage.setItem('theme',n);const i=document.getElementById('report-theme-icon');i.classList.toggle('ti-moon',n==='light');i.classList.toggle('ti-sun',n==='dark');}</script>"
    return f"""<!doctype html><html lang="{html_lang}" data-bs-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(t['title'])} — {name}</title><link rel="stylesheet" href="/static/vendor/tabler/tabler.min.css"><link rel="stylesheet" href="/static/vendor/tabler-icons/tabler-icons.min.css"><link rel="stylesheet" href="/static/app.css"><style>@media print{{.container-fluid{{padding:0!important}}.card{{break-inside:avoid}}details{{break-inside:avoid}}}}</style></head><body><header class="navbar border-bottom d-print-none"><div class="container-fluid px-3 px-lg-4"><span class="navbar-brand"><i class="ti ti-shield-check me-2 text-primary"></i>Security Scanner</span>{theme_controls}<button class="btn btn-primary btn-sm no-print" onclick="window.print()"><i class="ti ti-printer me-1"></i>{'Print / PDF' if lang == 'en' else 'Yazdır / PDF'}</button></div></header><main class="container-fluid px-3 px-lg-4 py-4"><div class="d-flex flex-wrap align-items-center gap-2 mb-3"><div><div class="text-secondary small">{html.escape(t['title'])}</div><h1 class="h2 mb-0">{name}</h1></div><span class="badge bg-{status_color}-lt text-{status_color}">{status}</span><span class="text-secondary small">{float(scan_data.get('duration_sec', 0) or 0):.2f}s · {started}</span></div><div class="alert alert-info">{raw_disclaimer}</div>{http_banner}{snapshot_html}<div class="row row-cards mb-3">{cards}</div><div class="card mb-3"><div class="card-header"><h2 class="card-title">{html.escape(t['diff'])}</h2></div><div class="card-body"><div class="d-flex gap-4 flex-wrap">{html.escape(t['new'])}: <strong>{len(diff_data.get('new', []))}</strong>{html.escape(t['resolved'])}: <strong>{len(diff_data.get('resolved', []))}</strong>{html.escape(t['persisting'])}: <strong>{len(diff_data.get('persisting', []))}</strong></div></div></div><div class="card mb-3"><div class="card-header"><h2 class="card-title">{html.escape(t['tools'])}</h2></div><div class="table-responsive"><table class="table table-vcenter card-table"><thead><tr><th>{html.escape(t['tool'])}</th><th>{html.escape(t['status'])}</th><th>{html.escape(t['duration'])}</th><th>#</th><th>{html.escape(t['note'])}</th></tr></thead><tbody>{tool_rows}</tbody></table></div></div><div class="card"><div class="card-header"><h2 class="card-title">{html.escape(t['findings'])} ({len(scan_data.get('findings', []))})</h2></div>{'<div class="list-group list-group-flush">'+finding_rows+'</div>' if finding_rows else '<div class="card-body"><div class="alert alert-info mb-0">'+raw_disclaimer+'</div></div>'}</div><p class="text-secondary small mt-3">{('Zero findings does not guarantee zero vulnerabilities. A first scan has no previous comparison.' if lang == 'en' else 'Sıfır bulgu, sıfır güvenlik açığı anlamına gelmez. İlk taramada önceki tarama karşılaştırması bulunmaz.')}</p></main>{theme_script}<script>window.addEventListener('beforeprint',()=>document.querySelectorAll('details').forEach(d=>{{d.dataset.wasOpen=d.open?'1':'0';d.open=true}}));window.addEventListener('afterprint',()=>document.querySelectorAll('details').forEach(d=>{{d.open=d.dataset.wasOpen==='1'}}));</script></body></html>"""

def write_html_report(scan_data: dict[str, Any], diff_data: dict[str, Any], out_path: Path, lang: str = "tr") -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_report(scan_data, diff_data, lang=lang), encoding="utf-8")
    return out_path


def report_path(value, scan):
    """Presentation only: keep stored/JSON source evidence and fingerprints unchanged."""
    from pathlib import PurePosixPath
    if not value:
        return ""
    raw = str(value).replace(chr(92), "/")
    root = str(scan.get("workspace_path") or scan.get("profile", {}).get("workspace_path") or "").replace(chr(92), "/").rstrip("/")
    if root and raw.startswith(root + "/"):
        raw = raw[len(root) + 1:]
    elif raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        return PurePosixPath(raw).name
    parts = PurePosixPath(raw).parts
    name = str(scan.get("project_source") or "")
    if root.rsplit("/", 1)[-1].startswith("upload-") and len(parts) > 1 and parts[0] == name:
        parts = parts[1:]
    return "/".join(p for p in parts if p not in ("", ".", ".."))


def report_datetime(value):
    """Reject missing, invalid and sentinel dates before any timezone conversion."""
    from email.utils import parsedate_to_datetime
    if isinstance(value, datetime):
        stamp = value
    elif isinstance(value, str) and 8 <= len(value.strip()) <= 80:
        raw = value.strip()
        try:
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            try:
                stamp = parsedate_to_datetime(raw)
            except (ValueError, TypeError, OverflowError):
                return None
    else:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    if stamp.year < 1971:
        return None
    return stamp


def report_time(value, zone="UTC", lang="tr"):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    stamp = report_datetime(value)
    if stamp is None:
        return ""
    try:
        tz = ZoneInfo(zone) if isinstance(zone, str) and 0 < len(zone) <= 100 and not zone.startswith("/") else timezone.utc
    except (ValueError, ZoneInfoNotFoundError, TypeError):
        tz = timezone.utc
    try:
        local = stamp.astimezone(tz)
    except (ValueError, OverflowError):
        return ""
    off = local.strftime("%z")
    zone_label = "UTC" if off == "+0000" else f"UTC{off[:3]}:{off[3:]}"
    return local.strftime(("%d/%m/%Y" if lang == "en" else "%d.%m.%Y") + " %H:%M:%S ") + zone_label
