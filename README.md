<div align="center">

# 🛡️ SecureOrNot? — Windows Native

### **Scan. Detect. Verify.**

**Offline-first, 21-engine security scanner for Windows x64 — no Hyper-V, no WSL, no Docker, no cloud uploads.**

[![Release](https://img.shields.io/badge/release-v1.1.0-blue.svg)](https://github.com/hemikynes/secureornot/releases/tag/v1.1.0)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6.svg)](#system-requirements)
[![Engines](https://img.shields.io/badge/engines-21%20integrated-success.svg)](#security-engines-21)
[![Offline](https://img.shields.io/badge/mode-100%25%20offline%20SAST-brightgreen.svg)](#offline-and-loopback-architecture)
[![License](https://img.shields.io/badge/license-MIT%20(original%20code)-informational.svg)](#licensing)

[Features](#key-features) • [Engines](#security-engines-21) • [Architecture](#offline-and-loopback-architecture) • [Download](#download--verify) • [Quick Start](#quick-start--installation) • [Licensing](#licensing)

</div>

> [!TIP]
> **Privacy & Offline Guarantee:** Local folder scans require **no internet connection, no Hyper-V, no WSL, and no Docker**. Your source code never leaves your machine, and **no telemetry or automatic data downloads** are performed.

**SecureOrNot? Windows Native** unifies **21 native and local security engines** behind a Windows desktop shell and a loopback-only (`127.0.0.1`) web interface, producing structured **English and Turkish HTML & PDF reports** with CWE/CVE context, masked evidence, and prioritized remediation lists.

<!--
Optional: Add screenshots here once uploaded to the repository (e.g., docs/screenshots/dashboard.png)
<div align="center">
  <img src="docs/screenshots/dashboard.png" alt="SecureOrNot? Dashboard" width="85%" />
</div>
-->

---

## Why SecureOrNot?

Setting up a comprehensive local AppSec toolchain on Windows usually means wrestling with containers, WSL, conflicting runtimes, and incompatible CLI outputs. **SecureOrNot?** replaces that friction with a single native installer.

| Capability | Traditional Multi-Tool Setup | 🛡️ SecureOrNot? Windows Native |
| --- | --- | --- |
| **Setup & Runtimes** | Docker, WSL, Python, Node, Go, Java | **Single `SecureOrNot-Setup.exe`** with bundled private runtimes |
| **Offline Operation** | Frequent cloud DB/telemetry calls | **100% offline local scans**; zero telemetry or auto-downloads |
| **Process Isolation** | Orphan processes on cancel/timeout | **Windows Job Objects (`KILL_ON_JOB_CLOSE`)** clean up entire trees |
| **Reporting** | 21 separate JSON/CLI formats | **Unified EN/TR HTML & PDF reports** with CWE/CVE & masked evidence |
| **Engine Updates** | Manual `PATH` & version conflicts | **Atomic generation pointers** (`active.json`) with instant rollback |

---

## Key Features

* **21 Integrated Security Engines:** Per-engine health status, offline version management, atomic updates, instant rollback, and verified local package import.
* **True Windows Native:** Desktop shell (`WebView2`) paired with a local web UI strictly bound to `127.0.0.1`, rejecting non-local `Host`, `Origin`, and cross-site requests.
* **Bilingual Executive & Technical Reports:** English and Turkish HTML & PDF summary/detail reports featuring severity, confidence, CWE/CVE mapping, masked evidence, grouping, and priority lists.
* **Safe Local Dynamic Checks:** Wapiti, OWASP ZAP (passive mode), and SSLyze run **only** against explicitly configured local/loopback targets; SSLyze executes as an isolated AGPL subprocess.
* **No Hidden Network Calls:** Restricted network modes are blocked in code. Foxguard runs strictly in offline `scan` mode (`--sca`, secrets, and PQC modes are disabled).
* **Manual, Verified Updates Only:** Engine and database updates are performed exclusively via user-supplied, SHA-256 verified local packages—never automatically.

---

## Security Engines (21)

SecureOrNot? covers **SAST, Secret Detection, SCA/SBOM, IaC, CI/CD Workflows, Containers, and Loopback DAST/TLS** across Python, JavaScript/TypeScript, Go, C/C++, Shell, Docker, Terraform/IaC, and GitHub Actions.

| Category | Engines Included |
| --- | --- |
| **SAST (Static Analysis)** | Semgrep CE (13 bundled rule packs), Bandit, Foxguard, Cppcheck, Flawfinder, gosec, ShellCheck |
| **Secrets & Credentials** | Gitleaks |
| **SCA, Dependencies & SBOM** | Trivy (offline DB), OSV-Scanner (PyPI snapshot), pip-audit (PyPI snapshot), Retire.js, Syft |
| **IaC, Containers & CI/CD** | Checkov, Hadolint, Zizmor, actionlint |
| **Local / Loopback DAST & TLS** | OWASP ZAP (passive), Wapiti, Nuclei (reviewed safe subset), SSLyze (isolated subprocess) |

<details>
<summary><strong>View full engine inventory (versions, licenses, and scope)</strong></summary>

| # | Engine | Version | License | Scope / Notes |
| --- | --- | --- | --- | --- |
| 1 | **Gitleaks** | `8.30.1` | MIT | Secret and credential detection |
| 2 | **Trivy** | `0.77.0` | Apache-2.0 | Vulnerability and configuration scanning with offline DB |
| 3 | **Bandit** | `1.9.4` | Apache-2.0 | Python static analysis |
| 4 | **Semgrep CE** | `1.190.0` | LGPL-2.1-or-later | Static analysis with 13 bundled internal rule packs |
| 5 | **Wapiti** | `3.3.8` | GPL-2.0-only | Dynamic web scanning for local/loopback targets |
| 6 | **OWASP ZAP** | `2.17.1` | Apache-2.0 | Passive loopback web scanning |
| 7 | **pip-audit** | `2.10.1` | Apache-2.0 | Verified offline PyPI snapshot |
| 8 | **Nuclei** | `3.11.1` | MIT | Reviewed safe template subset |
| 9 | **OSV-Scanner** | `2.8.0` | Apache-2.0 | Offline OSV dependency advisories (PyPI snapshot) |
| 10 | **Syft** | `1.58.0` | Apache-2.0 | SBOM and component inventory |
| 11 | **Zizmor** | `1.33.1` | MIT | Offline GitHub Actions workflow audit |
| 12 | **Hadolint** | `2.17.0` | GPL-3.0-only | Dockerfile linting |
| 13 | **ShellCheck** | `0.12.0` | GPL-3.0-or-later | Shell script analysis |
| 14 | **Retire.js** | `6.1.3` | Apache-2.0 | JavaScript component vulnerability data |
| 15 | **Checkov** | `3.4.15` | Apache-2.0 | IaC policy checks |
| 16 | **actionlint** | `1.7.12` | MIT | GitHub Actions syntax and expression checks |
| 17 | **Cppcheck** | `2.23.0` | GPL-3.0-or-later | C/C++ static analysis |
| 18 | **SSLyze** | `7.0.1` | AGPL-3.0-only | Isolated local/loopback TLS checks |
| 19 | **Flawfinder** | `2.0.20` | GPL-2.0-or-later | C/C++ lexical security hints |
| 20 | **gosec** | `2.30.0` | Apache-2.0 | Go security analysis |
| 21 | **Foxguard** | `0.15.0` | Apache-2.0 | Native offline SAST only; `--sca`/secrets/PQC disabled |

</details>

---

## Offline and Loopback Architecture

```mermaid
flowchart LR
    UI["🖥️ Desktop Shell\n(WebView2)"] -->|Loopback Only| SRV["🔒 Local Server\n(127.0.0.1)"]
    SRV -->|Windows Job Object\nKILL_ON_JOB_CLOSE| ENG["⚙️ 21 Offline Engines\n(Managed Generations)"]
    ENG -->|Read-Only| SEED["📦 Offline Seed DBs\n& Rule Packs"]
    ENG -->|Normalized Findings| DB[("🗄️ Local SQLite\n%LOCALAPPDATA%\\SecureOrNot")]
    DB --> RPT["📄 EN / TR Reports\n(HTML & PDF)"]
```

* **Strict Loopback Binding:** The web server listens exclusively on `127.0.0.1` and rejects non-local `Host`, `Origin`, and cross-site requests.
* **Clean Data Separation:** Scan workspaces, reports, engine generations, and SQLite state live in `%LOCALAPPDATA%\SecureOrNot` (or `SECUREORNOT_DATA_DIR`), keeping the installation directory read-only.
* **Zero Orphan Processes:** Every engine runs inside a Windows Job Object; timeouts or user cancellations terminate the entire process tree cleanly.
* **Atomic Engine Generations:** Binaries and datasets are versioned under `engines\managed\<engine>\<generation>` with atomic `active.json` pointers and rollback support.
* **Explicit Network Actions Only:** Optional public GitHub repository import is an explicit user action requiring internet access; local folder scans remain 100% offline and no scanner output is ever uploaded.
* **Transparent DB Expiry:** Embedded rule packs and database snapshots reside locally under `seed/`. No automatic refresh occurs; Trivy DB expiry warnings are surfaced explicitly.

---

## Download & Verify

* **Latest Release:** [SecureOrNot? Windows Native v1.1.0](https://github.com/hemikynes/secureornot/releases/tag/v1.1.0)
* **Installer:** `SecureOrNot-Setup.exe` (`1,107,697,888` bytes · ~1.05 GB)
* **SHA-256:** `02b341539fc02abdead6e9dbd5df70b994124f444287473e8192e8ac70b8dbcf`
* **Checksum Files:** `SecureOrNot-Setup.exe.sha256`, `SHA256SUMS.txt`

Verify the downloaded installer in PowerShell before running:

```powershell
Get-FileHash .\SecureOrNot-Setup.exe -Algorithm SHA256
```

Expected output:

```text
02B341539FC02ABDEAD6E9DBD5DF70B994124F444287473E8192E8AC70B8DBCF
```

> [!IMPORTANT]
> **Windows SmartScreen Notice:** The installer and `SecureOrNot.exe` are currently unsigned (no Authenticode signature). After verifying the SHA-256 hash above, if SmartScreen prompts you, select **More info → Run anyway**.

---

## Quick Start & Installation

### 1. Install

Run `SecureOrNot-Setup.exe` interactively, or use silent deployment:

```powershell
# Silent install
.\SecureOrNot-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# Silent uninstall (preserves user data under %LOCALAPPDATA%\SecureOrNot)
unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

### 2. Run Your First Scan

1. Launch **SecureOrNot?** from the Start Menu or Desktop shortcut.
2. Select any local project folder (no internet required).
3. Review prioritized findings in the UI or export **English / Turkish HTML & PDF** reports.

---

## System Requirements

* **OS:** Windows 10 or Windows 11 (x64).
* **Runtime Prerequisite:** Microsoft Edge **WebView2 Evergreen Runtime** (required by the desktop shell; not bundled and governed by Microsoft's license).
* **Disk Space:** Approximately 5 GB free disk space for installation plus scan workspace and report storage.
* **Zero External Toolchain Dependencies:** No Python, Node.js, Java, Go, WSL, Hyper-V, or Docker installation is required for the packaged application; private runtimes are bundled in the installer.
* **Long Paths:** Project paths beyond `MAX_PATH` (260 characters) are supported through extended-length paths; some third-party engines may report `PARTIAL` with an explicit reason in such paths.

---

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

---

## Development and Build Notes

The release installer is built from the application source in `SOURCE/` with private runtimes under `runtime/` (obtained from their official upstream distributions) and the packaging scripts under `packaging/`:

* `packaging/build_desktop.ps1` — builds the PyInstaller onedir desktop application.
* `packaging/build_installer.ps1` — builds staging and compiles `SecureOrNot-Setup.exe` with Inno Setup.
* `scripts/build_staging.py` — assembles the clean staging tree; engine binaries/data are read from a local profile directory supplied via `SECURENOT_PROFILE`.

For application execution details, see `SOURCE/README.md` and `SOURCE/CONTRIBUTING.md`.

---

## Licensing

* **Original SecureOrNot? code:** MIT License — see `LICENSE`. The MIT license applies only to SecureOrNot?'s original source code and documentation; see `NOTICE.txt`.
* **Third-party engines, runtimes, libraries, fonts, and data sets:** Governed by their own upstream licenses. Complete verbatim texts and NOTICE files are under `licenses/` and indexed in `licenses/INDEX.json`.
* **Component inventory:** `THIRD_PARTY_NOTICES.txt` and `LICENSE_INVENTORY.md`.
* **Copyleft source availability:** `SOURCE_MANIFEST.json` (exact versions, SPDX expressions, upstream repositories, tags, and source archive URLs) and `CORRESPONDING_SOURCE_OFFER.txt` (written offer for GPL/LGPL/AGPL components).
* **Commercial distribution:** This release is distributed free of charge for **non-commercial** use. Inno Setup 7.1.1 is used under its **"Non-commercial use only"** mode; commercial redistribution requires an Inno Setup commercial license (or an alternative installer) and Authenticode code signing. Review `CORRESPONDING_SOURCE_OFFER.txt` and `THIRD_PARTY_NOTICES.txt` for copyleft obligations. This documentation is a technical compliance package, not legal advice.