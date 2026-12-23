"""Offline renderer entry point, invoked in the optional pinned PDF environment."""
from base64 import b64encode
from functools import lru_cache
import os
import sys
from importlib.metadata import version
from pathlib import Path

_DLL_HANDLES = []


def _configure_pdf_runtime() -> None:
    """Point WeasyPrint at the isolated runtime/pdf DLLs and fonts on Windows."""
    if sys.platform != "win32":
        return
    root = Path(sys.prefix)
    dll_dir = root / "dlls"
    fonts_dir = root / "fonts"
    conf = fonts_dir / "fonts.conf"
    if dll_dir.is_dir():
        os.environ.setdefault("WEASYPRINT_DLL_DIRECTORIES", str(dll_dir))
        os.environ["PATH"] = str(dll_dir) + os.pathsep + os.environ.get("PATH", "")
        if hasattr(os, "add_dll_directory"):
            try:
                _DLL_HANDLES.append(os.add_dll_directory(str(dll_dir)))
            except OSError:
                pass
    if conf.is_file():
        os.environ.setdefault("FONTCONFIG_FILE", str(conf))
        os.environ.setdefault("FONTCONFIG_PATH", str(fonts_dir))


_configure_pdf_runtime()

@lru_cache(maxsize=1)
def approved_assets():
    root = Path(__file__).resolve().parent / "static" / "branding"
    assets = {}
    for name in ("report-en.png", "report-tr.png"):
        data = (root / name).read_bytes()
        assets["data:image/png;base64," + b64encode(data).decode("ascii")] = data
    return assets

def local_brand_only(url, *args, **kwargs):
    from weasyprint.urls import URLFetcherResponse

    data = approved_assets().get(url)
    if data is None:
        raise ValueError("Only approved offline brand assets may be rendered")
    return URLFetcherResponse(url, data, {"Content-Type": "image/png"})

def main():
    if version("weasyprint") != "70.0":
        raise RuntimeError("Unsupported PDF renderer version")
    from weasyprint import HTML
    html = sys.stdin.buffer.read(24 * 1024**2 + 1)
    if not html or len(html) > 24 * 1024**2:
        raise ValueError("Report size limit exceeded")
    HTML(string=html.decode("utf-8"), url_fetcher=local_brand_only, media_type="print").write_pdf(Path(sys.argv[1]))

if __name__ == "__main__":
    main()
