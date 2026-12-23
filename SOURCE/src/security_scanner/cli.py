from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import uvicorn

from .adapters import ADAPTERS, get_db_status
from . import platform_support
from .orchestrator import ScanOrchestrator


def main() -> None:
    parser = argparse.ArgumentParser(prog="security-scanner", description="Local zero-AI security scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Start web UI")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8090)

    p_scan = sub.add_parser("scan", help="Run a scan")
    p_scan.add_argument("source", help="Local path or GitHub URL")
    p_scan.add_argument("--url", default=None, help="Optional target URL for DAST")
    p_scan.add_argument("--optional", action="store_true", help="Enable optional tools (pip-audit, nuclei)")
    p_scan.add_argument("--lang", default="tr", choices=["tr", "en"])

    sub.add_parser("doctor", help="Check installed tools")
    sub.add_parser("history", help="List recent scans")
    sub.add_parser("update-db", help="Check local security DBs")
    sub.add_parser("refresh-trivy-db", help="Explicitly download a fresh Trivy DB with atomic pointer switch")

    args = parser.parse_args()
    base_dir = platform_support.data_root()

    if args.cmd == "serve":
        if args.host not in {"127.0.0.1", "localhost", "::1"}:
            parser.error("Only loopback hosts are supported (127.0.0.1, localhost, ::1)")
        from .web import app
        config = uvicorn.Config(app, host=args.host, port=args.port, reload=False)
        server = uvicorn.Server(config)
        app.state.shutdown_callback = lambda: setattr(server, "should_exit", True)
        server.run()
    elif args.cmd == "doctor":
        print(json.dumps({n: {"available": ok, "info": msg} for n, (ok, msg) in ((k, v.is_available()) for k, v in ADAPTERS.items())}, indent=2))
    elif args.cmd == "history":
        orch = ScanOrchestrator(base_dir)
        print(json.dumps(orch.db.list_scans(20), indent=2))
    elif args.cmd == "update-db":
        print(json.dumps(get_db_status(), indent=2))
    elif args.cmd == "refresh-trivy-db":
        from .updates import Manager
        print(json.dumps(Manager().refresh_trivy_db(), indent=2))
    elif args.cmd == "scan":
        orch = ScanOrchestrator(base_dir)
        res = orch.run_scan(args.source, target_url=args.url, enable_optional=args.optional, lang=args.lang)
        print(json.dumps({"id": res.get("id"), "status": res.get("status"), "summary": res.get("summary")}, indent=2))


if __name__ == "__main__":
    main()
