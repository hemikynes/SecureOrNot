# Changelog

## v1.1.0 — Windows Native

- Added Foxguard 0.15.0 as the 21st native engine, running offline SAST only (`--sca`, secrets, PQC, external rules, fix and PR modes disabled).
- Added conservative cross-engine duplicate correlation between Foxguard and Semgrep/Gitleaks where file, line, and CWE or rule family match.
- Expanded TR/EN localization for engine states, guidance, reasons, reports, and Foxguard labels.
- Added the complete third-party license archive (`licenses/`), updated `THIRD_PARTY_NOTICES.txt` and `LICENSE_INVENTORY.md`, and added `SOURCE_MANIFEST.json` and `CORRESPONDING_SOURCE_OFFER.txt` for copyleft source compliance.
- Updated application, desktop executable, and installer version metadata to `1.1.0-win-native` / `1.1.0.0`.

## v1.0.1 — Quality update

- Offline OSV scanning skips lockfiles for ecosystems not covered by local advisory data instead of producing engine exit 127.
- Improved finding classification, report table ordering, redaction idempotence, and TR/EN percentage/plural localization.
- Updated report presentation for zero-finding scans and long-path targets.

## v1.0.0 — Initial Windows Native release

- Windows native desktop shell with local loopback web UI and 20 integrated security engines.
- Offline-first engine management, verified local package imports, engine/data rollback, and SQLite scan history.
- Turkish/English HTML and PDF reporting with masked evidence and contextual risk assessment.
