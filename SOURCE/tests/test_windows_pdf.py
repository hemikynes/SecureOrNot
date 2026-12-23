"""PDF isolated WeasyPrint PDF runtime regressions."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime" / "pdf"
PDF_PY = pathlib.Path(os.environ.get("SECURITY_SCANNER_PDF_PYTHON") or (RUNTIME / "Scripts" / "python.exe"))
RENDER_PY = str(ROOT / "SOURCE" / "src" / "security_scanner" / "pdf_render.py")


def _require_runtime():
    if not PDF_PY.is_file() or not (RUNTIME / "dlls").is_dir() or not (RUNTIME / "fonts" / "DejaVuSans.ttf").is_file():
        pytest.skip("PDF PDF runtime not installed")
    return PDF_PY


def _clean_env():
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("WEASYPRINT_", "FONTCONFIG_")):
            env.pop(key, None)
    return env


def test_pdf_pdf_runtime_is_isolated_and_pinned():
    pdf_py = _require_runtime()
    assert pdf_py.resolve() != pathlib.Path(sys.executable).resolve()
    cfg = (RUNTIME / "pyvenv.cfg").read_text(encoding="utf-8")
    assert "python314" in cfg and "3.14" in cfg, cfg[:200]
    r = subprocess.run(
        [str(pdf_py), "-c", "import sys, importlib.metadata as m; print(sys.version.split()[0]); print(m.version('weasyprint')); print(m.version('pydyf')); print(m.version('fonttools'))"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=_clean_env(),
    )
    assert r.returncode == 0, r.stderr[-500:]
    lines = r.stdout.strip().splitlines()
    assert lines[0].startswith("3.14."), lines
    assert lines[1] == "70.0", lines
    assert (RUNTIME / "dlls" / "libpango-1.0-0.dll").is_file()
    assert (RUNTIME / "dlls" / "libgobject-2.0-0.dll").is_file()
    assert (RUNTIME / "dlls" / "libharfbuzz-0.dll").is_file()
    assert (RUNTIME / "dlls" / "libfontconfig-1.dll").is_file()
    assert (RUNTIME / "fonts" / "DejaVuSans-Bold.ttf").is_file()
    conf = (RUNTIME / "fonts" / "fonts.conf").read_text(encoding="utf-8")
    assert str((RUNTIME / "fonts").as_posix()) in conf
    # Core .venv must not contain WeasyPrint; the PDF runtime is separate.
    core = subprocess.run([sys.executable, "-c", "import importlib.util; print(importlib.util.find_spec('weasyprint') is not None)"],
                          capture_output=True, text=True, timeout=30)
    assert core.returncode == 0 and core.stdout.strip() == "False", core.stdout + core.stderr


def test_pdf_pdf_render_unicode_path_and_turkish_chars(tmp_path):
    pdf_py = _require_runtime()
    out = tmp_path / "PDF Türkçe ığüşöç" / "rapor çıktısı.pdf"
    out.parent.mkdir(parents=True, exist_ok=True)
    html = (
        "<!doctype html><html lang='tr'><head><meta charset='utf-8'></head>"
        "<body><h1>Boş Rapor — ğüşıöçİĞÜŞÖÇ</h1>"
        "<p>Türkçe karakterler: ığüşöç İĞÜŞÖÇ · 0 bulgu · " + ("uzun/dosya/yolu/" * 25) + "file.py</p></body></html>"
    ).encode("utf-8")
    r = subprocess.run([str(pdf_py), "-I", RENDER_PY, str(out)], input=html, capture_output=True, timeout=60, env=_clean_env())
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")[-800:]
    data = out.read_bytes()
    assert len(data) > 1024
    assert data.startswith(b"%PDF-")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"SyntaxError" not in r.stderr and b"Traceback" not in r.stderr


def test_pdf_offline_url_fetcher_blocks_external_schemes():
    pdf_py = _require_runtime()
    code = (
        "import sys; sys.path.insert(0, %r); "
        "from security_scanner.pdf_render import local_brand_only\n"
        "blocked = ['https://example.com/pixel.png', 'http://127.0.0.1/x.png', 'file:///C:/Windows/win.ini']\n"
        "for url in blocked:\n"
        "    try:\n"
        "        local_brand_only(url)\n"
        "        print('ALLOWED', url); sys.exit(3)\n"
        "    except ValueError as exc:\n"
        "        assert 'Only approved offline brand assets' in str(exc)\n"
        "print('BLOCKED_OK')\n"
    ) % str(ROOT / "SOURCE" / "src")
    r = subprocess.run([str(pdf_py), "-I", "-c", code], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=_clean_env())
    assert r.returncode == 0 and "BLOCKED_OK" in r.stdout, r.stdout + r.stderr


def test_pdf_missing_runtime_returns_controlled_503(monkeypatch, tmp_path):
    from security_scanner import web
    missing = tmp_path / "missing-runtime" / "python.exe"
    monkeypatch.setattr(web, "PDF_PYTHON", str(missing))
    client = TestClient(web.app, base_url=web.ALLOWED_ORIGIN, client=("127.0.0.1", 50001))
    r = client.get(
        "/reports/scan-20261222190620-ec221e/pdf",
        headers={"Sec-Fetch-Site": "same-origin"},
    )
    assert r.status_code == 503, r.text
    assert "not configured" in r.text.lower()
