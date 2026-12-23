# SecureOrNot? Application Source

This directory contains the Python application source for SecureOrNot? Windows Native (`v1.1.0`):

- `src/security_scanner/` — FastAPI web UI, scan orchestrator, engine adapters, update manager, reporting, PDF renderer, localization, and Windows platform helpers.
- `tests/` — pytest regression suite. Engine integration tests skip when local engines, fixtures, or runtimes are not present.
- `LICENSE` — MIT license for the original application code.
- `NOTICE.txt` — scope of the MIT license and third-party license locations.
- `pyproject.toml`, `requirements.lock`, `example.env` — Python package metadata and environment template.

For the product overview, download links, engine matrix, requirements, and licensing package, see the repository root `README.md`, `RELEASE_NOTES_v1.1.0.md`, `THIRD_PARTY_NOTICES.txt`, `LICENSE_INVENTORY.md`, `CORRESPONDING_SOURCE_OFFER.txt`, and `SOURCE_MANIFEST.json`.

## Running from source

Python 3.12+ is recommended with the dependencies from `requirements.lock` installed in an isolated virtual environment. The application expects private engine/runtime directories via environment variables:

```powershell
$env:PYTHONPATH = "SOURCE/src"
$env:SECURITY_SCANNER_HOME = "C:\path\to\secureornot-state"
$env:SCANNER_HOME = "C:\path\to\secureornot-state\engines"
$env:SECURITY_SCANNER_PDF_PYTHON = "C:\path\to\pdf-runtime\Scripts\python.exe"
python -m security_scanner.cli serve --host 127.0.0.1 --port 8090
```

The server binds to loopback only. Use `python -m pytest` from this directory to run the test suite.
