# Security Policy

## Supported version

Security fixes are provided for the current `v1.1.0` release line.

## Design boundaries

- The local web interface binds to loopback only and rejects non-local hosts/origins and cross-site requests.
- Local folder scans are offline; optional engine modes that would require network access are disabled or blocked.
- No telemetry, automatic update check, or background upload is implemented.
- Engine processes run in a Windows Job Object so timeouts and cancellation terminate their process trees.
- Embedded engines and data have no hidden auto-download; updates are explicit manual imports of verified packages.

## Reporting a vulnerability

Do not open a public issue containing secrets, private source code, access tokens, or production data. Share a minimal redacted reproduction (version, steps, sanitized logs or screenshots) through the maintainer's private security channel, and allow time for triage and a coordinated fix.

Verify release files independently with SHA-256 and review the license and component inventory files before redistributing or repackaging.
