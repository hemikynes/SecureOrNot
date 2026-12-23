"""Local immutable PNG brand assets for portable HTML and PDF reports."""
from base64 import b64encode
from functools import lru_cache
from pathlib import Path

@lru_cache(maxsize=3)
def brand_data(name):
    if name not in {"report-en", "report-tr", "nav-dark"}:
        raise ValueError("Unknown report asset")
    root = Path(__file__).resolve().parent / "static" / "branding"
    return "data:image/png;base64," + b64encode((root / (name + ".png")).read_bytes()).decode("ascii")
