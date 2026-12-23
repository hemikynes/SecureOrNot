# SecureOrNot? — Windows Native Security Scanner

**Scan. Detect. Verify.**  
**Tara. Tespit Et. Doğrula.**

SecureOrNot? Windows Native is an offline-first, multi-engine security scanner for Windows x64. It combines 21 native/local security engines behind a Windows desktop application and a loopback-only web interface, with Turkish/English HTML and PDF reports. Local folder scans require **no Hyper-V, no WSL, no Docker, and no internet connection**; no telemetry or automatic data download is performed.

## Download

- **Release:** [SecureOrNot? Windows Native v1.1.0](https://github.com/hemikynes/secureornot/releases/tag/v1.1.0)
- **Installer:** `SecureOrNot-Setup.exe` (1,107,697,888 bytes)
- **SHA-256:** `02b341539fc02abdead6e9dbd5df70b994124f444287473e8192e8ac70b8dbcf`
- Checksum files in the release: `SecureOrNot-Setup.exe.sha256`, `SHA256SUMS.txt`

Verify the downloaded installer in PowerShell:

```powershell
Get-FileHash .\SecureOrNot-Setup.exe -Algorithm SHA256
```

Expected output:

```text
02B341539FC02ABDEAD6E9DBD5DF70B994124F444287473E8192E8AC70B8DBCF
```

The installer and `SecureOrNot.exe` are unsigned (no Authenticode signature). If Windows SmartScreen shows a warning, verify the SHA-256 digest above, then choose **More info → Run anyway** (Turkish: **Ek bilgi → Yine de çalıştır**).

## Features

- **21 integrated security engines** with per-engine status, offline version management, atomic updates, rollback, and optional package import.
- **Windows native:** desktop shell plus local web UI bound only to `127.0.0.1`.
- **Offline-first static analysis:** source files stay local; engine processes run inside Windows Job Objects with `KILL_ON_JOB_CLOSE`.
- **Bilingual reports:** Turkish and English HTML and PDF summary/detail reports with severity, confidence, CWE/CVE context, masked evidence, grouping, and priority lists.
- **Safe dynamic checks:** Wapiti, OWASP ZAP passive mode, and SSLyze operate only against explicitly configured local/loopback targets; SSLyze runs as an isolated AGPL subprocess.
- **No hidden network calls:** restricted modes are blocked in code; Foxguard runs only its offline `scan` command (`--sca`, secrets, and PQC modes are disabled).
- **Manual engine/data updates:** local verified packages only; no automatic update checks or downloads.

## Security Engines (21)

| # | Engine | Version | License | Scope / Notes |
|---|---|---|---|---|
| 1 | Gitleaks | 8.30.1 | MIT | Secret and credential detection |
| 2 | Trivy | 0.77.0 | Apache-2.0 | Vulnerability and configuration scanning with offline DB |
| 3 | Bandit | 1.9.4 | Apache-2.0 | Python static analysis |
| 4 | Semgrep CE | 1.190.0 | LGPL-2.1-or-later | Static analysis with 13 bundled internal rule packs |
| 5 | Wapiti | 3.3.8 | GPL-2.0-only | Dynamic web scanning for local/loopback targets |
| 6 | OWASP ZAP | 2.17.1 | Apache-2.0 | Passive loopback web scanning |
| 7 | pip-audit | 2.10.1 | Apache-2.0 | Verified offline PyPI snapshot |
| 8 | Nuclei | 3.11.1 | MIT | Reviewed safe template subset |
| 9 | OSV-Scanner | 2.8.0 | Apache-2.0 | Offline OSV dependency advisories (PyPI snapshot) |
| 10 | Syft | 1.58.0 | Apache-2.0 | SBOM and component inventory |
| 11 | Zizmor | 1.33.1 | MIT | Offline GitHub Actions workflow audit |
| 12 | Hadolint | 2.17.0 | GPL-3.0-only | Dockerfile linting |
| 13 | ShellCheck | 0.12.0 | GPL-3.0-or-later | Shell script analysis |
| 14 | Retire.js | 6.1.3 | Apache-2.0 | JavaScript component vulnerability data |
| 15 | Checkov | 3.4.15 | Apache-2.0 | IaC policy checks |
| 16 | actionlint | 1.7.12 | MIT | GitHub Actions syntax and expression checks |
| 17 | Cppcheck | 2.23.0 | GPL-3.0-or-later | C/C++ static analysis |
| 18 | SSLyze | 7.0.1 | AGPL-3.0-only | Isolated local/loopback TLS checks |
| 19 | Flawfinder | 2.0.20 | GPL-2.0-or-later | C/C++ lexical security hints |
| 20 | gosec | 2.30.0 | Apache-2.0 | Go security analysis |
| 21 | Foxguard | 0.15.0 | Apache-2.0 | Native offline SAST only; `--sca`/secrets/PQC disabled |

## Offline and Loopback Architecture

- The web server listens only on the loopback interface (`127.0.0.1`) and rejects non-local `Host`, `Origin`, and cross-site requests.
- Scan workspaces, reports, engine generations, and SQLite state are stored under the user's local data directory (`%LOCALAPPDATA%\SecureOrNot` or `SECUREORNOT_DATA_DIR`).
- Engines execute as separate processes in a Windows Job Object; timeouts and user cancellation terminate the entire process tree.
- Engine binaries and data are versioned under `engines\managed\<engine>\<generation>` with atomic `active.json` pointers and rollback support.
- Optional public GitHub repository import is an explicit user action and requires internet access; local folder scans remain fully offline. No scanner output is uploaded anywhere.
- Embedded rule packs and database snapshots are local files under `seed/` in the installed package; no automatic refresh occurs. Trivy DB expiry warnings are shown explicitly.

## System Requirements

- Windows 10 or Windows 11, x64.
- Microsoft Edge **WebView2 Evergreen Runtime** (required by the desktop shell; not bundled and governed by Microsoft's license).
- Approximately 5 GB free disk space for installation plus scan workspace/report space.
- No Python, Node.js, Java, Go, WSL, Hyper-V, or Docker installation is required for the packaged application; private runtimes are bundled in the installer.
- Long project paths beyond `MAX_PATH` (260 characters) are supported through extended-length paths; some third-party engines may report `PARTIAL` with an explicit reason in such paths.

## Installation

1. Download `SecureOrNot-Setup.exe` from the [v1.1.0 release](https://github.com/hemikynes/secureornot/releases/tag/v1.1.0).
2. Verify its SHA-256 with `Get-FileHash` as shown above.
3. Run the installer; silent installation is supported:
   ```powershell
   .\SecureOrNot-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
   ```
4. Silent uninstall uses the installed `unins000.exe`:
   ```powershell
   unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
   ```
   Uninstall removes the application directory; user data under `%LOCALAPPDATA%\SecureOrNot` or `SECUREORNOT_DATA_DIR` is preserved.

## Repository Layout

```text
README.md
LICENSE
NOTICE.txt
THIRD_PARTY_NOTICES.txt
LICENSE_INVENTORY.md
CORRESPONDING_SOURCE_OFFER.txt
SOURCE_MANIFEST.json
RELEASE_NOTES_v1.1.0.md
licenses/                 verbatim third-party license and NOTICE archive
SOURCE/                   application source, tests, and package metadata
packaging/                Windows packaging scripts, assets, notices, and licenses
scripts/                  desktop shell and staging helper
```

Build artifacts (`dist/`, `runtime/`, `state/`, reports, databases, executables, archives, and local workspaces) are intentionally excluded from Git.

## Development and Build Notes

The release installer is built from the application source in `SOURCE/` with private runtimes under `runtime/` (obtained from their official upstream distributions) and the packaging scripts under `packaging/`:

- `packaging/build_desktop.ps1` — builds the PyInstaller onedir desktop application.
- `packaging/build_installer.ps1` — builds staging and compiles `SecureOrNot-Setup.exe` with Inno Setup.
- `scripts/build_staging.py` — assembles the clean staging tree; engine binaries/data are read from a local profile directory supplied via `SECURENOT_PROFILE`.

For application execution details see `SOURCE/README.md` and `SOURCE/CONTRIBUTING.md`.

## Licensing

- **Original SecureOrNot? code:** MIT License — see `LICENSE`. The MIT license applies only to SecureOrNot?'s original source code and documentation; see `NOTICE.txt`.
- **Third-party engines, runtimes, libraries, fonts, and data sets:** governed by their own upstream licenses. Complete verbatim texts and NOTICE files are under `licenses/` and indexed in `licenses/INDEX.json`.
- **Component inventory:** `THIRD_PARTY_NOTICES.txt` and `LICENSE_INVENTORY.md`.
- **Copyleft source availability:** `SOURCE_MANIFEST.json` (exact versions, SPDX expressions, upstream repositories, tags, and source archive URLs) and `CORRESPONDING_SOURCE_OFFER.txt` (bilingual written offer for GPL/LGPL/AGPL components).
- **Commercial distribution:** This release is distributed free of charge for **non-commercial** use. Inno Setup 7.1.1 is used under its **"Non-commercial use only"** mode; commercial redistribution requires an Inno Setup commercial license (or an alternative installer) and Authenticode code signing. Review `CORRESPONDING_SOURCE_OFFER.txt` and `THIRD_PARTY_NOTICES.txt` for copyleft obligations. This documentation is a technical compliance package, not legal advice.
