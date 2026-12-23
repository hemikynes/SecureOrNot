import os
import pathlib
import subprocess
import sys
import tempfile

from security_scanner.pdf_render import approved_assets

PDF_PY = os.environ.get("SECURITY_SCANNER_PDF_PYTHON") or sys.executable
RENDER_PY = str(pathlib.Path(__file__).resolve().parents[1] / "src/security_scanner/pdf_render.py")


def test_offline_url_fetcher_blocks_external_urls():
    code = (
        "import sys; sys.path.insert(0, %r); "
        "from security_scanner.pdf_render import local_brand_only; "
        "local_brand_only('https://example.com/pixel.png')"
    ) % str(pathlib.Path(__file__).resolve().parents[1] / "src")
    r = subprocess.run(
        [PDF_PY, "-c", code],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=30,
    )
    assert r.returncode != 0
    assert "Only approved offline brand assets" in r.stdout


def test_approved_brand_assets_loaded():
    assets = approved_assets()
    assert len(assets) == 2
    assert all(k.startswith("data:image/png;base64,") for k in assets)


def test_pdf_render_empty_long_path_and_turkish_chars():
    html = (
        "<!doctype html><html lang='tr'><head><meta charset='utf-8'></head>"
        "<body><h1>Boş Rapor</h1>"
        "<p>0 bulgu · &lt;script&gt; &amp; \"özel\" 'karakter' ğüşıöç ÖÇŞİĞÜ</p>"
        "<p>" + ("uzun/dosya/yolu/" * 25) + "file.py</p></body></html>"
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="security-scanner-pdf-test-") as td:
        out = pathlib.Path(td) / "report.pdf"
        subprocess.run([PDF_PY, "-I", RENDER_PY, str(out)], input=html, check=True, timeout=30)
        data = out.read_bytes()
        assert len(data) > 1024
        assert data.startswith(b"%PDF-")
        assert data.rstrip().endswith(b"%%EOF")


def test_pdf_render_rejects_empty_html():
    with tempfile.TemporaryDirectory(prefix="security-scanner-pdf-test-") as td:
        out = pathlib.Path(td) / "bad.pdf"
        r = subprocess.run(
            [PDF_PY, "-I", RENDER_PY, str(out)],
            input=b"",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        assert r.returncode != 0
        assert not out.exists()
