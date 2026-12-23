from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit
import signal
import threading
from contextlib import asynccontextmanager
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import PRODUCT_NAME, PRODUCT_RELEASE, PRODUCT_TAGLINES
from .adapters import ADAPTERS, get_db_status
from .orchestrator import ActiveScanState, ScanOrchestrator
from .detector import is_github_url
from .github_native import GithubFetchCancelled, GithubUrlError, clone_github_repo, parse_github_url
from .project_identity import repo_slug, scan_name, rescan_source
from .registry import ENGINES, engine_path
from .updates import Manager,Busy,is_busy,read_json,digest,operation_lock,atomic_json,HOME as ENGINE_HOME
from .finding_view import Reviews,category_label,review_label,kind_label,review_scope,finding_counts
from . import settings_store, data_health, platform_support
import re, tempfile, shutil, subprocess, tarfile, zipfile
from .branding import brand_data
from .redaction import redact_text
from .reporting import local_time, project_name, severity_label, status_label, reason_label, tool_label, tool_status_color, report_time

BASE_DIR = platform_support.data_root()
PKG_DIR = Path(__file__).resolve().parent

@asynccontextmanager
async def lifespan(_app: FastAPI):
    platform_support.ensure_layout(BASE_DIR)
    Path(ENGINE_HOME).mkdir(parents=True, exist_ok=True)
    try:
        with operation_lock():
            orchestrator.db.recover_interrupted(datetime.now(timezone.utc).isoformat())
    except Busy:
        # Another process may still own a legitimate active scan.
        pass
    yield


app = FastAPI(title="Security Scanner", version="1.1.0-win-native", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(PKG_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(PKG_DIR / "templates"))
templates.env.globals.update(product_name=PRODUCT_NAME, product_release=PRODUCT_RELEASE, product_taglines=PRODUCT_TAGLINES)
templates.env.filters["local_time"] = local_time
templates.env.filters["project_name"] = project_name
templates.env.filters["scan_name"] = scan_name
templates.env.filters["category_label"] = category_label
templates.env.filters["review_label"] = review_label
templates.env.filters["kind_label"] = kind_label
templates.env.filters["rescan_source"] = rescan_source
templates.env.filters["status_label"] = status_label
templates.env.filters["severity_label"] = severity_label
templates.env.filters["reason_label"] = reason_label
templates.env.filters["tool_label"] = tool_label
templates.env.filters["tool_status_color"] = tool_status_color
templates.env.filters["report_time"] = report_time
templates.env.filters["report_clean"] = lambda v: redact_text(str(v or ""), max_len=None, preserve_whitespace=True)
templates.env.globals["brand_data"] = brand_data

MAX_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_UPLOAD_FILES = 10000
MAX_UPLOAD_REQUEST_BYTES = MAX_UPLOAD_BYTES + 16 * 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024
orchestrator = ScanOrchestrator(BASE_DIR)
manager=Manager()

def app_settings():
    return settings_store.load(BASE_DIR)

def _warning_tools(profile, custom_tools, enable_optional, target_url):
    profile = profile if profile in {"quick", "standard", "deep", "custom"} else "standard"
    custom = set(custom_tools or [])
    selected = []
    quick_ids = {"gitleaks", "bandit", "semgrep", "zizmor", "hadolint", "shellcheck"}
    for e in ENGINES:
        if profile == "custom" and e.id not in custom:
            continue
        if profile == "quick" and e.id not in quick_ids:
            continue
        if e.target and not target_url:
            continue
        if e.optional and e.id == "pip_audit":
            if not (profile == "deep" or enable_optional or (profile == "custom" and e.id in custom)):
                continue
        elif e.optional and not enable_optional and not (profile == "custom" and e.id in custom):
            continue
        selected.append(e.id)
    return selected

def scan_data_warnings(profile, custom_tools, enable_optional, target_url, lang="tr"):
    tools = _warning_tools(profile, custom_tools, enable_optional, target_url)
    return data_health.warnings_for_tools(tools, ENGINE_HOME, lang)

reviews=Reviews(BASE_DIR/"data"/"finding-reviews.json")
update_guard=threading.RLock()
update_pending=False
reservation={}

def expire_reservation():
    import time
    if reservation and time.monotonic()>reservation["until"]:
        release_reservation()
def release_reservation():
    if reservation:
        reservation["lock"].__exit__(None,None,None);reservation.clear()
        (ENGINE_HOME/"managed"/"reservation.json").unlink(missing_ok=True)

def scan_active():
    return any(st.status=="RUNNING" and st.stage!="done" for st in orchestrator.active.values())
def update_allowed():
    expire_reservation()
    if update_pending or scan_active() or is_busy():raise HTTPException(409,"Active scan or update")
def scan_allowed():
    expire_reservation()
    if update_pending or is_busy():raise HTTPException(409,"Engine update or scan in progress")
ALLOWED_ORIGIN = os.environ.get("SECURITY_SCANNER_ALLOWED_ORIGIN", "http://127.0.0.1:8090").rstrip("/")
ALLOWED_HOST = urlsplit(ALLOWED_ORIGIN).netloc


@app.middleware("http")
async def protect_mutating_requests(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        try:
            loopback = request.client is not None and ipaddress.ip_address(request.client.host).is_loopback
        except ValueError:
            loopback = False
        if not loopback or request.headers.get("host", "").lower() != ALLOWED_HOST.lower():
            return JSONResponse({"error": "Local access required"}, status_code=403)
        if request.headers.get("origin", "").rstrip("/") != ALLOWED_ORIGIN:
            return JSONResponse({"error": "Invalid or missing Origin"}, status_code=403)
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site and fetch_site not in {"same-origin", "none"}:
            return JSONResponse({"error": "Cross-site request rejected"}, status_code=403)
    if request.url.path in {"/scan-upload","/api/engines/import"} and request.method == "POST":
        content_length_header = request.headers.get("content-length")
        if content_length_header is None:
            return JSONResponse({"error": "Content-Length required for uploads"}, status_code=411)
        try:
            content_length = int(content_length_header)
        except ValueError:
            return JSONResponse({"error": "Invalid Content-Length"}, status_code=400)
        if content_length < 0:
            return JSONResponse({"error": "Invalid Content-Length"}, status_code=400)
        if content_length > (MAX_UPLOAD_REQUEST_BYTES if request.url.path=="/scan-upload" else 3*1024**3):
            return JSONResponse({"error": "Upload request exceeds configured limit"}, status_code=413)
    return await call_next(request)


@app.get("/", response_class=HTMLResponse)
def index(request: Request, lang: str | None = None) -> HTMLResponse:
    settings = app_settings()
    if lang not in {"tr", "en"}:
        lang = settings["default_language"]
    scans = orchestrator.db.list_scans(25)
    tools_status = {name: adapter.is_available() for name, adapter in ADAPTERS.items()}
    db_status = get_db_status()
    health_map = data_health.all_data_health(ENGINE_HOME)
    mandatory = [
        {"engine": eid, "status": h["status"], "label_tr": h["status_tr"], "label_en": h["status_en"],
         "detail_tr": h["detail_tr"], "detail_en": h["detail_en"]}
        for eid, h in health_map.items()
        if h["status"] in {"stale", "missing"} and eid in {"trivy", "semgrep", "nuclei", "osv", "pip_audit", "retire"}
        and not (h["status"] == "missing" and not engine_path(eid, ENGINE_HOME).is_file())
    ]
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "scans": scans,
            "tools_status": tools_status,
            "db_status": db_status,
            "lang": lang,
            "settings": settings,
            "data_health": health_map,
            "mandatory_warnings": mandatory,
            "active": orchestrator.active,
            "engine_state": manager.state(),
        },
    )


@app.post("/scan-init")
def init_github_scan(source: str = Form(...), lang: str = Form("tr")) -> JSONResponse:
    scan_allowed()
    try:
        repo = parse_github_url(source)
    except GithubUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    sid = f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
    orchestrator.active[sid] = ActiveScanState(scan_id=sid, project_source=repo.slug, stage="checking")
    return JSONResponse({"scan_id": sid, "project": repo.slug, "lang": lang})


github_fetches: dict[str, dict] = {}
github_fetch_guard = threading.Lock()


def _run_github_fetch(repo, scan_id: str, state: ActiveScanState, record: dict) -> None:
    try:
        record["stage"] = "downloading"
        state.stage = "downloading"
        result = clone_github_repo(repo, orchestrator.workspaces_dir, cancel_event=state.cancel_event)
        if state.cancel_event.is_set():
            raise GithubFetchCancelled("GitHub clone cancelled")
        record["stage"] = "verifying"
        state.stage = "verifying"
        record.update({
            "status": "done", "stage": "complete", "workspace": result["workspace"],
            "files": result["files"], "bytes": result["bytes"], "commit": result["commit"],
            "repo": result["repo"], "verified": True, "error": None,
        })
        state.stage = "verifying"
    except GithubFetchCancelled:
        record.update({"status": "cancelled", "stage": "cancelled", "error": "Cancelled by user"})
        state.status = "CANCELLED"
        state.stage = "cancelled"
    except Exception as exc:  # validation already happened; clone/transfer failure
        record.update({"status": "failed", "stage": "failed", "error": str(exc)[:300]})
        state.status = "FAILED"
        state.stage = "failed"


@app.post("/api/github/fetch")
async def start_github_fetch(request: Request) -> JSONResponse:
    scan_allowed()
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    raw_url = body.get("url")
    scan_id = body.get("scan_id")
    try:
        repo = parse_github_url(raw_url)
    except GithubUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not isinstance(scan_id, str) or not re.fullmatch(r"scan-[0-9]{14}-[0-9a-f]{6}", scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan_id")
    state = orchestrator.active.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Prepared scan not found")
    if state.scan_started:
        raise HTTPException(status_code=409, detail="Scan already started")
    if state.cancel_event.is_set():
        raise HTTPException(status_code=409, detail="Scan was cancelled")
    with github_fetch_guard:
        existing = github_fetches.get(scan_id)
        if existing and existing.get("status") == "running":
            raise HTTPException(status_code=409, detail="GitHub fetch already running")
        record = {
            "scan_id": scan_id, "repo": repo.slug, "status": "running", "stage": "checking",
            "files": 0, "bytes": 0, "error": None, "workspace": None, "verified": False, "commit": None,
        }
        github_fetches[scan_id] = record
    state.project_source = repo.slug
    state.stage = "checking"
    threading.Thread(target=_run_github_fetch, args=(repo, scan_id, state, record), daemon=True).start()
    return JSONResponse(record, status_code=202)


@app.get("/api/github/fetch/status")
def github_fetch_status(scan_id: str) -> JSONResponse:
    if not re.fullmatch(r"scan-[0-9]{14}-[0-9a-f]{6}", scan_id or ""):
        raise HTTPException(status_code=400, detail="Invalid scan_id")
    record = github_fetches.get(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail="GitHub fetch not found")
    return JSONResponse(record)


@app.post("/scans/{scan_id}/progress")
def update_scan_progress(scan_id: str, stage: str = Form(...)) -> JSONResponse:
    allowed = {"checking", "downloading", "transferring", "verifying"}
    state = orchestrator.active.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Scan progress not found")
    if state.scan_started:
        raise HTTPException(status_code=409, detail="Scan already started")
    if state.cancel_event.is_set():
        return JSONResponse({"updated": False, "cancelled": True})
    if stage not in allowed:
        raise HTTPException(status_code=400, detail="Invalid progress stage")
    state.stage = stage
    return JSONResponse({"updated": True, "stage": stage})


@app.post("/scan")
def start_scan(
    source: str = Form(...),
    target_url: str = Form(""),
    profile: str = Form("full"),
    custom_tools: list[str] = Form(default=[]),
    enable_optional: bool = Form(False),
    lang: str = Form("tr"),
    scan_id: str = Form(""),
    accept_data_risk: bool = Form(False),
) -> RedirectResponse:
    scan_allowed()
    if profile == "custom" and not custom_tools:
        raise HTTPException(422, detail=("Select at least one engine for Custom" if lang == "en" else "Özel profil için en az bir motor seçin"))
    warnings = scan_data_warnings(profile, custom_tools, enable_optional or profile == "deep", target_url.strip() or None, lang)
    if warnings and not accept_data_risk:
        raise HTTPException(409, detail={"error": "data_warnings", "message": ("Confirmation is required to scan with stale or missing security data." if lang == "en" else "Eski veya eksik güvenlik verisiyle tarama onayı gerekli."), "warnings": warnings})
    sid = scan_id.strip()
    state = orchestrator.active.get(sid) if sid else None
    if sid and not state:
        raise HTTPException(status_code=404, detail="Prepared scan not found")
    if not sid:
        sid = f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        state = ActiveScanState(scan_id=sid)
        orchestrator.active[sid] = state
    if state.cancel_event.is_set():
        state.status = "CANCELLED"
        state.stage = "cancelled"
        return RedirectResponse(url=f"/scans/{sid}?lang={lang}", status_code=303)
    display_name = state.project_source or (repo_slug(source.strip()) if is_github_url(source.strip()) else "")
    display_name = display_name or scan_name({"project_source": source.strip(), "workspace_path": source.strip()}) or project_name(source.strip())
    state.project_source = display_name
    state.stage = "analyzing"
    tools_override = None
    timeout_scale = 1.0
    if profile == "quick":
        timeout_scale = 0.5
    elif profile == "deep":
        enable_optional = True
        timeout_scale = 2.0
    elif profile == "custom" and custom_tools:
        tools_override = custom_tools

    state.project_source = display_name
    state.stage = "analyzing"
    t = threading.Thread(
        target=orchestrator.run_scan,
        kwargs={
            "source": source.strip(),
            "target_url": target_url.strip() or None,
            "enable_optional": enable_optional,
            "tools_override": tools_override,
            "lang": lang,
            "scan_id": sid,
            "scan_profile": profile,
            "timeout_scale": timeout_scale,
            "project_display_name": display_name,
            "data_warnings": warnings,
        },
        daemon=True,
    )
    t.start()
    return RedirectResponse(url=f"/scans/{sid}?lang={lang}", status_code=303)




@app.post("/scan-upload")
async def scan_upload(
    files: list[UploadFile] = File(...),
    source: str = Form(""),
    target_url: str = Form(""),
    profile: str = Form("standard"),
    custom_tools: list[str] = Form(default=[]),
    enable_optional: bool = Form(False),
    lang: str = Form("tr"),
    accept_data_risk: bool = Form(False),
) -> RedirectResponse:
    scan_allowed()
    if profile == "custom" and not custom_tools:
        raise HTTPException(422, detail=("Select at least one engine for Custom" if lang == "en" else "Özel profil için en az bir motor seçin"))
    sid = f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
    if not files or len(files) > MAX_UPLOAD_FILES:
        raise HTTPException(status_code=413, detail=f"Upload must contain 1 to {MAX_UPLOAD_FILES} files")
    dest = orchestrator.workspaces_dir / f"upload-{sid}"
    validated = []
    seen_paths = set()
    known_size = 0
    for uf in files:
        raw_name = (uf.filename or "file").replace("\\", "/")
        rel = Path(raw_name)
        if rel.is_absolute() or not rel.parts or any(part in {"", ".", ".."} for part in rel.parts):
            raise HTTPException(status_code=400, detail="Invalid uploaded filename")
        if any(len(os.fsencode(part)) > 255 for part in rel.parts) or len(os.fsencode(dest / rel)) >= 4096:
            raise HTTPException(status_code=400, detail="Uploaded path is too long")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name):
            raise HTTPException(status_code=400, detail="Invalid uploaded filename")
        if platform_support.IS_WINDOWS and any(platform_support.windows_part_is_unsafe(part) for part in rel.parts):
            raise HTTPException(status_code=400, detail="Invalid uploaded filename")
        if rel in seen_paths:
            raise HTTPException(status_code=400, detail="Duplicate uploaded filename")
        seen_paths.add(rel)
        if isinstance(getattr(uf, "size", None), int):
            known_size += int(uf.size)
        validated.append((uf, rel))
    if known_size > MAX_UPLOAD_BYTES:
        for uf in files:
            await uf.close()
        raise HTTPException(status_code=413, detail=f"Upload exceeds {MAX_UPLOAD_BYTES} bytes")
    warnings = scan_data_warnings(profile, custom_tools, enable_optional or profile == "deep", target_url.strip() or None, lang)
    if warnings and not accept_data_risk:
        for uf in files:
            await uf.close()
        raise HTTPException(409, detail={"error": "data_warnings", "message": ("Confirmation is required to scan with stale or missing security data." if lang == "en" else "Eski veya eksik güvenlik verisiyle tarama onayı gerekli."), "warnings": warnings})
    dest.mkdir(parents=True, exist_ok=False)
    uploaded = 0
    try:
        for uf, rel in validated:
            out_f = dest.joinpath(*rel.parts)
            try:
                out_f.parent.mkdir(parents=True, exist_ok=True)
                output_file = out_f.open("xb")
            except (FileExistsError, NotADirectoryError, IsADirectoryError):
                raise HTTPException(status_code=400, detail="Conflicting uploaded filename") from None
            with output_file as output:
                while chunk := await uf.read(UPLOAD_CHUNK_BYTES):
                    uploaded += len(chunk)
                    if uploaded > MAX_UPLOAD_BYTES:
                        raise HTTPException(status_code=413, detail=f"Upload exceeds {MAX_UPLOAD_BYTES} bytes")
                    output.write(chunk)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    finally:
        for uf in files:
            await uf.close()
    tools_override = custom_tools if profile == "custom" else None
    if profile == "deep":
        enable_optional = True
    timeout_scale = 0.5 if profile == "quick" else (2.0 if profile == "deep" else 1.0)
    display_name = Path(files[0].filename.replace("\\", "/")).parts[0] if files[0].filename else dest.name
    orchestrator.active[sid] = ActiveScanState(scan_id=sid, project_source=display_name, stage="analyzing")
    t = threading.Thread(
        target=orchestrator.run_scan,
        kwargs={
            "source": str(dest),
            "target_url": target_url.strip() or None,
            "enable_optional": enable_optional,
            "tools_override": tools_override,
            "lang": lang,
            "scan_id": sid,
            "scan_profile": profile,
            "timeout_scale": timeout_scale,
            "project_display_name": display_name,
            "data_warnings": warnings,
        },
        daemon=True,
    )
    t.start()
    return RedirectResponse(url=f"/scans/{sid}?lang={lang}", status_code=303)

@app.get("/scans/{scan_id}/status", response_class=HTMLResponse)
def scan_status_partial(request: Request, scan_id: str, lang: str = "tr") -> Response:
    import time as _t
    scan = orchestrator.db.get_scan(scan_id)
    active_state = orchestrator.active.get(scan_id)
    if (scan and scan["status"] != "RUNNING") or (active_state and active_state.status!="RUNNING"):
        resp = Response(content="", status_code=200)
        resp.headers["HX-Refresh"] = "true"
        return resp
    elapsed_sec = (_t.monotonic() - active_state.started_monotonic) if active_state else 0.0
    return templates.TemplateResponse(request, "_scan_status.html", {"scan_id": scan_id, "active_state": active_state, "is_running": True, "elapsed_sec": elapsed_sec, "lang": lang})


@app.post("/scans/{scan_id}/delete")
def delete_scan(scan_id: str) -> JSONResponse:
    ok = orchestrator.db.delete_scan(scan_id)
    for ext in ("json", "html"):
        (orchestrator.reports_dir / f"{scan_id}.{ext}").unlink(missing_ok=True)
    return JSONResponse({"deleted": ok})


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: str, lang: str | None = None) -> HTMLResponse:
    settings = app_settings()
    if lang not in {"tr", "en"}:
        lang = settings["default_language"]
    scan = orchestrator.db.get_scan(scan_id)
    diff = orchestrator.db.compare_with_previous(scan_id) if scan else {"new": [], "resolved": [], "persisting": [], "unassessed": [], "previous_scan_id": None}
    active_state = orchestrator.active.get(scan_id)
    display_name = scan_name(scan) if scan else (active_state.project_source if active_state else "")
    if scan:
        scan=dict(scan);scan["findings"]=reviews.annotate(scan,lang)
        scan["finding_counts"]=finding_counts(scan,scan["findings"])
        report_ctx=pdf_context(scan,scan["findings"],lang)
        unique_by_tool={e["tool"]:e["count"] for e in report_ctx["engine_rows"]}
        scan["tool_runs"]=[dict(t,unique_count=unique_by_tool.get(t["tool"],0)) for t in scan.get("tool_runs",[])]
    else:
        report_ctx={"data_flags":[],"data_warning_rows":[],"context_assessments":[],"engine_rows":[]}
    return templates.TemplateResponse(
        request,
        "scan_detail.html",
        {"scan": scan, "project_title": display_name, "diff": diff, "has_baseline": bool(diff.get("previous_scan_id")), "report_ctx": report_ctx, "active_state": active_state, "is_running": (scan["status"]=="RUNNING" if scan else (active_state.status=="RUNNING" if active_state else False)), "elapsed_sec": (0.0 if not active_state else __import__("time").monotonic() - active_state.started_monotonic), "scan_id": scan_id, "lang": lang, "settings": settings},
    )


pdf_lock = threading.Lock()
PDF_PYTHON = os.environ.get("SECURITY_SCANNER_PDF_PYTHON")


def _report_lang(lang: str | None) -> str:
    if lang in {"tr", "en"}:
        return lang
    return app_settings()["default_report_language"]


def _report_timezone(tz: str | None) -> str:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    preferred = tz or app_settings()["timezone"]
    try:
        ZoneInfo(preferred)
        return preferred
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        try:
            ZoneInfo(app_settings()["timezone"])
            return app_settings()["timezone"]
        except (ZoneInfoNotFoundError, ValueError, TypeError):
            return "UTC"


def pdf_context(scan, findings, lang):
    from .report_presentation import present_report
    return present_report(scan, findings, lang)


@app.get("/reports/{scan_id}/pdf")
def download_pdf(request: Request, scan_id: str, lang: str | None = None, mode: str = "detail", tz: str | None = None):
    lang = _report_lang(lang)
    tz = _report_timezone(tz)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", scan_id) or lang not in ("tr", "en") or mode not in ("summary", "detail"):
        raise HTTPException(400, "Invalid report")
    if request.headers.get("host", "").lower() != ALLOWED_HOST.lower() or request.headers.get("sec-fetch-site") not in (None, "none", "same-origin"):
        raise HTTPException(403, "Local report access required")
    candidate = Path(PDF_PYTHON) if PDF_PYTHON else None
    if not candidate or not candidate.is_absolute() or not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise HTTPException(503, "Local PDF renderer is not configured")
    if not pdf_lock.acquire(blocking=False):
        raise HTTPException(409, "Another PDF is being prepared")
    try:
        scan = orchestrator.db.get_scan(scan_id)
        if not scan or scan["status"] == "RUNNING":
            raise HTTPException(404, "Report not found")
        findings = reviews.annotate(scan, lang)
        report = templates.TemplateResponse(request, "print_report.html", {
            "scan": scan, "findings": findings, "diff": orchestrator.db.compare_with_previous(scan_id),
            "lang": lang, "mode": mode, "project_title": scan_name(scan),
            "counts": finding_counts(scan, findings), "standalone": True, "report_timezone": tz,
            **pdf_context(scan, findings, lang),
        }).body
        if len(report) > 24 * 1024**2:
            raise HTTPException(413, "Report exceeds the PDF size limit")
        pdf_temp = platform_support.data_root() / "temp"
        try:
            pdf_temp.mkdir(parents=True, exist_ok=True)
        except OSError:
            pdf_temp = None
        with tempfile.TemporaryDirectory(prefix="security-scanner-pdf-", dir=pdf_temp) as td:
            result = Path(td) / "report.pdf"
            try:
                subprocess.run(
                    [str(candidate), "-I", "-B", str(PKG_DIR / "pdf_render.py"), str(result)],
                    input=report, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=True, timeout=75, cwd=td,
                )
                if not 1024 < result.stat().st_size <= 32 * 1024**2:
                    raise ValueError("Invalid PDF size")
                data = result.read_bytes()
                if not data.startswith(b"%PDF-") or not data.rstrip().endswith(b"%%EOF"):
                    raise ValueError("Invalid PDF")
            except (OSError, subprocess.SubprocessError, ValueError):
                raise HTTPException(502, "Could not generate a valid PDF") from None
        return Response(data, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="SecureOrNot-{scan_id}-{mode}-{lang}.pdf"',
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })
    finally:
        pdf_lock.release()


@app.get("/reports/{scan_id}.{ext}")
def download_report(request:Request, scan_id:str, ext:str, lang:str|None=None, mode:str="detail"):
    lang = _report_lang(lang)
    if ext not in {"json","html"} or mode not in {"summary","detail"}:
        raise HTTPException(400,"Invalid report format")
    if not re.fullmatch(r"[A-Za-z0-9_-]+",scan_id):
        raise HTTPException(404,"Report not found")
    scan=orchestrator.db.get_scan(scan_id)
    if not scan or scan["status"]=="RUNNING":
        raise HTTPException(404,"Report not found")
    diff=orchestrator.db.compare_with_previous(scan_id)
    findings=reviews.annotate(scan,lang)
    counts=finding_counts(scan,findings)
    headers={"Content-Disposition":f'attachment; filename="{scan_id}-{mode}.{ext}"',"Cache-Control":"no-store"}
    if ext=="html":
        return templates.TemplateResponse(request,"print_report.html",{"scan":scan,"findings":findings,"diff":diff,"lang":lang,"mode":mode,"project_title":scan_name(scan),"counts":counts,"standalone":True,"settings":app_settings(),"report_timezone":_report_timezone(None),"has_baseline":bool(diff.get("previous_scan_id")),**pdf_context(scan,findings,lang)},headers=headers)
    result=dict(scan)
    result["summary"]={k:v for k,v in scan["summary"].items() if k!="merged_evidence"}
    result["summary_json"]=__import__("json").dumps(result["summary"],ensure_ascii=False)
    result["findings"]=findings if mode=="detail" else []
    # Compare using annotated copies so historical raw evidence cannot bypass the view mask.
    if mode == "detail":
        prior = orchestrator.db.get_scan(diff["previous_scan_id"]) if diff.get("previous_scan_id") else None
        safe_diff = {
            key: reviews.annotate({**(prior if prior and key in {"resolved", "unassessed"} else scan), "findings": rows}, lang)
            for key, rows in diff.items() if isinstance(rows, list)
        }
    else:
        safe_diff = {key: len(rows) for key, rows in diff.items() if isinstance(rows, list)}
    safe_diff["previous_scan_id"]=diff.get("previous_scan_id")
    safe_diff["baseline_available"]=bool(diff.get("previous_scan_id"))
    safe_diff["note"]="No comparable previous scan; findings are not classified as new." if not diff.get("previous_scan_id") else "Compared with previous scan of the same project/profile/scope."
    return JSONResponse({"scan":result,"comparison":safe_diff,"finding_counts":counts,"mode":mode,"lang":lang},headers=headers)


@app.get("/reports/{scan_id}/sbom")
def download_sbom(scan_id:str):
    if not orchestrator.db.get_scan(scan_id):raise HTTPException(404,"Scan not found")
    p=orchestrator.reports_dir/f"{scan_id}.sbom.json"
    if not p.is_file():raise HTTPException(404,"SBOM not available")
    return FileResponse(p,media_type="application/json")

@app.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str) -> JSONResponse:
    ok = orchestrator.cancel_scan(scan_id)
    state = orchestrator.active.get(scan_id)
    if ok and state and not state.scan_started:
        state.status = "CANCELLED"
        state.stage = "cancelled"
    return JSONResponse({"cancelled": ok})


@app.get("/api/scans/{scan_id}")
def api_scan(scan_id: str) -> JSONResponse:
    scan = orchestrator.db.get_scan(scan_id)
    if not scan:
        st = orchestrator.active.get(scan_id)
        if st:
            return JSONResponse({"id": scan_id, "status": st.status, "current_tool": st.current_tool})
        return JSONResponse({"error": "Not found"}, status_code=404)
    return JSONResponse(scan)


@app.get("/api/tools")
def api_tools() -> JSONResponse:
    return JSONResponse({name: {"available": ok, "version_or_reason": msg} for name, (ok, msg) in ((n, a.is_available()) for n, a in ADAPTERS.items())})


@app.get("/api/update-db")
def api_update_db() -> JSONResponse:
    return JSONResponse(get_db_status())


@app.get("/api/engines")
def engines_state():
    return manager.state()

@app.post("/api/engines/auto")
def engines_auto(enabled:bool=Form(...)):
    update_allowed()
    manager.set_auto(enabled)
    settings_store.update(BASE_DIR,{"auto_update_check":bool(enabled)})
    return {"enabled":enabled}

@app.post("/api/engines/check")
def engines_check():
    """Offline-safe update check status.

    A verified catalog can only come from a trusted local bridge; this build does
    not invent one.  "No update" and "check could not be performed" are distinct.
    """
    catalog=read_json(ENGINE_HOME/"managed"/"catalog.json",{})
    if isinstance(catalog,dict) and catalog.get("checked_at") and isinstance(catalog.get("engines"),dict):
        state=manager.state()
        result=manager.record_check("checked","Doğrulanmış yerel katalog okundu",state.get("available",0))
        return {"status":"checked","check":result}
    result=manager.record_check("unavailable","Güncelleme kontrolü yapılamadı: çevrimdışı izolasyon etkin ve doğrulanmış yerel motor kataloğu yok")
    return {"status":"unavailable","check":result,"message":result["detail"]}

@app.get("/api/settings")
def api_settings_get():
    return JSONResponse({"settings":app_settings(),"defaults":settings_store.DEFAULTS})

@app.post("/api/settings")
async def api_settings_post(request:Request):
    form=await request.form()
    changes={k:form.get(k) for k in settings_store.DEFAULTS if k in form}
    if not changes:
        raise HTTPException(422,"No valid settings supplied")
    try:
        saved=settings_store.update(BASE_DIR,changes)
    except ValueError as exc:
        raise HTTPException(422,str(exc)) from None
    manager.set_auto(saved["auto_update_check"])
    return JSONResponse({"settings":saved})

@app.post("/api/settings/reset")
def api_settings_reset():
    saved=settings_store.reset(BASE_DIR)
    manager.set_auto(saved["auto_update_check"])
    return JSONResponse({"settings":saved})

@app.get("/api/data-health")
def api_data_health(lang:str="tr"):
    return JSONResponse({"engines":data_health.all_data_health(ENGINE_HOME),"lang":lang})

@app.post("/api/data-warnings")
def api_data_warnings(profile:str=Form("standard"),custom_tools:list[str]=Form(default=[]),enable_optional:bool=Form(False),target_url:str=Form(""),lang:str=Form("tr")):
    warnings=scan_data_warnings(profile,custom_tools,enable_optional or profile=="deep",target_url.strip() or None,lang)
    return JSONResponse({"warnings":warnings})

@app.post("/api/engines/preflight")
def engines_preflight():
    update_allowed()
    return {"ready":True}

@app.post("/api/engines/begin")
def engines_begin():
    import time
    with update_guard:
        update_allowed()
        cm=operation_lock();cm.__enter__()
        token=uuid.uuid4().hex
        reservation.update(token=token,lock=cm,until=time.monotonic()+900)
        atomic_json(ENGINE_HOME/"managed"/"reservation.json",{"token":token,"expires":time.time()+900})
        return {"token":token}

@app.post("/api/engines/end")
def engines_end(token:str=Form(...)):
    with update_guard:
        if reservation.get("token")==token:release_reservation()
        return {"ready":True}

@app.post("/api/engines/apply")
def engines_apply(id:str=Form(...),receipt:str=Form(...),token:str=Form(...)):
    with update_guard:
        if not re.fullmatch(r"[a-f0-9]{32}",receipt):raise HTTPException(400,"Invalid receipt")
        expire_reservation()
        if reservation.get("token")!=token:raise HTTPException(409,"Update reservation missing")
        folder=ENGINE_HOME/"managed"/"incoming";mf=folder/(receipt+".json");path=folder/(receipt+".archive")
        if not mf.is_file() or not path.is_file():raise HTTPException(404,"Verified package missing")
        info=read_json(mf,{})
        if info.get("id")!=id:raise HTTPException(400,"Receipt engine mismatch")
        try:
            result=manager.install_native(id,path,info["version"],info["sha256"],reserved=True)
            path.unlink();mf.unlink();return result
        except (ValueError,Busy,OSError,subprocess.SubprocessError) as exc:raise HTTPException(409,str(exc))

@app.post("/api/engines/import")
async def engines_import(id:str=Form(...),kind:str=Form(...),version:str=Form(""),sha256:str=Form(...),file:UploadFile=File(...)):
    update_allowed()
    global update_pending
    with update_guard:
        if update_pending:raise HTTPException(409,"Another import pending")
        update_pending=True
    try:
        incoming=ENGINE_HOME/"managed"/"incoming";incoming.mkdir(parents=True,exist_ok=True)
        fd,path=tempfile.mkstemp(dir=incoming,suffix=".archive")
        import asyncio
        with os.fdopen(fd,"wb") as out:
            size=0
            while chunk:=await file.read(1024*1024):
                size+=len(chunk)
                if size>3*1024**3:raise HTTPException(413,"Package too large")
                out.write(chunk)
        if kind=="native":result=await asyncio.to_thread(manager.install_native,id,Path(path),version,sha256)
        elif kind in {"python","node","java","prepared"}:result=await asyncio.to_thread(manager.import_prepared,id,Path(path),sha256)
        elif kind=="data":result=await asyncio.to_thread(manager.import_data,id,Path(path),sha256)
        else:raise HTTPException(400,"Unsupported package type")
        return result
    except HTTPException:
        raise
    except (zipfile.BadZipFile, tarfile.TarError, EOFError):
        raise HTTPException(409,"Invalid or incomplete offline archive") from None
    except (ValueError,Busy,OSError,subprocess.SubprocessError) as exc:raise HTTPException(409,str(exc))
    finally:
        try:
            if "path" in locals():Path(path).unlink(missing_ok=True)
        finally:
            try:
                await file.close()
            finally:
                with update_guard:
                    update_pending=False

@app.post("/api/engines/rollback")
def engines_rollback(id:str=Form(...),kind:str=Form("engine")):
    update_allowed()
    try:return manager.rollback_data(id) if kind=="data" else manager.rollback(id)
    except (ValueError,Busy,OSError,subprocess.SubprocessError) as exc:raise HTTPException(409,str(exc))

@app.post("/api/engines/refresh-data")
def engines_refresh_data(id:str=Form("trivy")):
    """Explicit user-triggered online Trivy DB refresh (never automatic)."""
    update_allowed()
    if id!="trivy":raise HTTPException(400,"Only Trivy DB online refresh is supported")
    try:return manager.refresh_trivy_db()
    except (ValueError,Busy,OSError,subprocess.SubprocessError) as exc:raise HTTPException(409,str(exc))

@app.post("/scans/{scan_id}/review")
def finding_review(scan_id:str,finding_id:int=Form(...),status:str=Form(...),reason:str=Form("")):
    scan=orchestrator.db.get_scan(scan_id)
    finding=next((f for f in scan["findings"] if f["id"]==finding_id),None) if scan else None
    if finding is None:raise HTTPException(404,"Finding not found")
    try:reviews.set(scan_id,finding_id,status,reason,review_scope(finding,scan))
    except ValueError as exc:raise HTTPException(400,str(exc))
    return {"status":status}

@app.get("/reports/{scan_id}/view",response_class=HTMLResponse)
def printable_report(request:Request,scan_id:str,lang:str|None=None,mode:str="detail"):
    if mode not in {"detail","summary"}:raise HTTPException(400,"Invalid report mode")
    lang=_report_lang(lang)
    scan=orchestrator.db.get_scan(scan_id)
    if not scan:raise HTTPException(404,"Scan not found")
    diff=orchestrator.db.compare_with_previous(scan_id)
    findings=reviews.annotate(scan,lang)
    from .report_presentation import present_report
    return templates.TemplateResponse(request,"print_report.html",{"scan":scan,"findings":findings,"diff":diff,"lang":lang,"mode":mode,"project_title":scan_name(scan),"counts":finding_counts(scan,findings),"settings":app_settings(),"report_timezone":_report_timezone(None),"has_baseline":bool(diff.get("previous_scan_id")),**present_report(scan,findings,lang)})

@app.get("/favicon.ico")
def favicon() -> Response:
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path fill="#0f172a" d="M32 4L8 14v18c0 15 10.2 28.4 24 32 13.8-3.6 24-17 24-32V14L32 4z"/><path fill="#3b82f6" d="M28 42l-8-8 3.5-3.5L28 35l12.5-12.5L44 26z"/></svg>'
    return Response(content=svg, media_type="image/svg+xml")


def request_shutdown() -> None:
    """Ask the owning server to stop gracefully; never kills unrelated processes."""
    callback = getattr(app.state, "shutdown_callback", None)
    if callable(callback):
        threading.Timer(0.3, callback).start()
    elif os.name == "nt":
        # No embedded server handle was supplied (direct ASGI embedding only).
        threading.Timer(0.3, lambda: os._exit(0)).start()
    else:
        threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()


@app.post("/api/shutdown")
def shutdown() -> JSONResponse:
    request_shutdown()
    return JSONResponse({"shutting_down": True})
