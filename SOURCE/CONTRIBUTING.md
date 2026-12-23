# Contributing

Thanks for considering a contribution to SecureOrNot? Windows Native.

## Development setup

- Use Python 3.12+ in an isolated virtual environment with `SOURCE/requirements.lock`.
- Run the application from `SOURCE` with `PYTHONPATH=SOURCE/src` and isolated state/temp directories.
- Bind only to loopback addresses (`127.0.0.1`) when running the web UI.
- Use synthetic or approved local test projects; never commit real credentials, private keys, production data, or user reports.

## Checks

```powershell
$env:PYTHONPATH = "SOURCE/src"
python -m compileall -q SOURCE/src SOURCE/tests
python -m pytest -q SOURCE/tests
```

Engine integration tests are skipped automatically when local engines, fixtures, or optional runtimes are unavailable.

## Pull requests

- Keep changes focused and include regression tests for behavior changes.
- Preserve the offline/loopback security model: no telemetry, no hidden network access, and no automatic downloads or updates.
- Update `LICENSE_INVENTORY.md`, `THIRD_PARTY_NOTICES.txt`, `licenses/`, and `SOURCE_MANIFEST.json` when adding or updating third-party components.
- Do not commit build outputs (`dist/`, `runtime/`, `state/`, `tools/`, `seed/`, executables, archives, databases, or logs); these are ignored by `.gitignore`.

## Security reports

Please follow `SECURITY.md` and avoid sharing secrets, private source code, or production state in reports.
