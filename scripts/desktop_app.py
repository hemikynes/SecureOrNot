"""SecureOrNot? Windows Native desktop launcher (pywebview / WebView2)."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
_DEV_SRC = ROOT / "SOURCE" / "src"
if _DEV_SRC.is_dir() and str(_DEV_SRC) not in sys.path:
    sys.path.insert(0, str(_DEV_SRC))

from security_scanner import desktop_support, platform_support  # noqa: E402


def _message_box(title: str, text: str, *, error: bool = True) -> None:
    try:
        ctypes.windll.user32.MessageBoxW(0, text, title, 0x10 if error else 0x40)
    except Exception:
        pass


def _log(data_root: Path, message: str) -> None:
    try:
        logs = data_root / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        with (logs / "desktop.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now(timezone.utc).isoformat()} {message}\n")
    except OSError:
        pass


def _repair_pdf_venv(app_root: Path) -> bool:
    cfg = app_root / "runtime" / "pdf" / "pyvenv.cfg"
    base = app_root / "runtime" / "python314" / "python.exe"
    if not cfg.is_file() or not base.is_file():
        return False
    try:
        lines = cfg.read_text(encoding="utf-8", errors="replace").splitlines()
        changed = False
        updated = []
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("home") and "=" in stripped:
                new = f"home = {base.parent}"
                changed = changed or new != line
                updated.append(new)
            elif stripped.startswith("executable") and "=" in stripped:
                new = f"executable = {base}"
                changed = changed or new != line
                updated.append(new)
            else:
                updated.append(line)
        if changed:
            data = ("\n".join(updated) + "\n").encode("utf-8")
            tmp = cfg.with_suffix(".cfg.tmp")
            tmp.write_bytes(data)
            os.replace(tmp, cfg)
        return changed
    except OSError:
        return False


def _pdf_bindings() -> dict[str, str]:
    pdf = platform_support.runtime_dir("pdf")
    py = pdf / "Scripts" / "python.exe"
    if not py.is_file():
        return {}
    return {
        "SECURITY_SCANNER_PDF_PYTHON": str(py),
        "WEASYPRINT_DLL_DIRECTORIES": str(pdf / "dlls"),
        "FONTCONFIG_FILE": str(pdf / "fonts" / "fonts.conf"),
        "FONTCONFIG_PATH": str(pdf / "fonts"),
    }


def _server_env(port: int) -> dict[str, str]:
    data = platform_support.data_root()
    app = platform_support.app_root()
    temp = data / "temp"
    temp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env.update({
        "SECUREORNOT_DATA_DIR": str(data),
        "SECUREORNOT_APP_ROOT": str(app),
        "SECURITY_SCANNER_HOME": str(data),
        "SCANNER_HOME": str(data / "engines"),
        "SECURITY_SCANNER_ALLOWED_ORIGIN": f"http://127.0.0.1:{port}",
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TEMP": str(temp),
        "TMP": str(temp),
        "SECUREORNOT_SEED_DONE": "1",
    })
    if not platform_support.is_frozen_app():
        env["PYTHONPATH"] = str(_DEV_SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    for key in ("SECURITY_SCANNER_PDF_PYTHON", "WEASYPRINT_DLL_DIRECTORIES", "FONTCONFIG_FILE", "FONTCONFIG_PATH"):
        env.pop(key, None)
    env.update(_pdf_bindings())
    return env


def _server_command(port: int, host: str = "127.0.0.1") -> list[str]:
    base = [sys.executable] if platform_support.is_frozen_app() else [sys.executable, str(Path(__file__).resolve())]
    return base + ["--server", "--host", host, "--port", str(port)]


def _run_server(host: str, port: int) -> int:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print("Only loopback hosts are supported", file=sys.stderr or sys.stdout)
        return 2
    data = platform_support.data_root()
    data.mkdir(parents=True, exist_ok=True)
    if sys.stdout is None:
        logs = data / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        sys.stdout = (logs / "server-child.out.log").open("a", encoding="utf-8")
    if sys.stderr is None:
        logs = data / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        sys.stderr = (logs / "server-child.err.log").open("a", encoding="utf-8")
    if platform_support.is_frozen_app() and os.environ.get("SECUREORNOT_SEED_DONE") != "1":
        try:
            platform_support.ensure_seed()
        except Exception:
            pass
    import uvicorn
    from security_scanner.web import app as app_obj

    config = uvicorn.Config(app_obj, host=host, port=port, reload=False, access_log=True)
    server = uvicorn.Server(config)
    app_obj.state.shutdown_callback = lambda: setattr(server, "should_exit", True)
    server.run()
    return 0


def _wait_ready(url: str, proc, timeout: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url + "/api/tools", timeout=1.5) as response:
                if response.status == 200:
                    return True
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="SecureOrNot")
    parser.add_argument("--server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8401)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)
    if args.server:
        return _run_server(args.host, args.port)

    data_root = platform_support.data_root()
    app_root = platform_support.app_root()
    for name in ("logs", "temp", "WebView2"):
        try:
            (data_root / name).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    _log(data_root, f"desktop start app_root={app_root} data_root={data_root} frozen={platform_support.is_frozen_app()}")
    try:
        seed = platform_support.ensure_seed()
    except Exception as exc:
        _log(data_root, f"seed failed: {exc!r}")
        _message_box("SecureOrNot?", f"Veri haz��rl���� ba��ar��s��z / First-run data preparation failed:\n{exc}")
        return 6
    _log(data_root, f"seed result={seed}")
    _repair_pdf_venv(app_root)

    wv2 = desktop_support.webview2_runtime_version()
    if not wv2:
        message = ("SecureOrNot? için Microsoft Edge WebView2 Runtime gerekli ancak kurulu değil.\n"
                   "Lütfen resmî Microsoft WebView2 Evergreen Runtime'ı kurup uygulamayı yeniden başlatın.\n\n"
                   "Microsoft Edge WebView2 Runtime is required but was not found.")
        _log(data_root, "WebView2 Runtime missing")
        _message_box("SecureOrNot?", message)
        return 2

    try:
        port = desktop_support.pick_loopback_port(args.port)
    except Exception as exc:
        _log(data_root, f"port selection failed: {exc}")
        _message_box("SecureOrNot?", f"Uygun yerel port bulunamadı / No free loopback port:\n{exc}")
        return 3

    url = f"http://127.0.0.1:{port}"
    env = _server_env(port)
    server = None
    state_path = data_root / "desktop-state.json"
    stop_result = {}
    try:
        server = desktop_support.ManagedServer(
            _server_command(port), env,
            data_root / "logs" / "desktop-server.out.log",
            data_root / "logs" / "desktop-server.err.log",
        )
        _log(data_root, f"server started pid={server.pid} port={port}")
        if not _wait_ready(url, server.proc, timeout=60.0):
            detail = ""
            try:
                detail = (data_root / "logs" / "desktop-server.err.log").read_text(encoding="utf-8", errors="replace")[-1200:]
            except OSError:
                pass
            _log(data_root, f"server did not become ready: {detail}")
            _message_box("SecureOrNot?", "Yerel sunucu başlatılamadı / Local server failed to start.\n" + detail[-500:])
            return 4
        desktop_support.write_state_file(state_path, {
            "pid": os.getpid(), "server_pid": server.pid, "port": port, "url": url,
            "app_root": str(app_root), "data_root": str(data_root), "frozen": platform_support.is_frozen_app(),
            "webview2": wv2, "edgechromium": True, "debug": bool(args.debug),
            "started_at": datetime.now(timezone.utc).isoformat(),
        })
        try:
            import webview  # pywebview
        except Exception as exc:
            _log(data_root, f"pywebview import failed: {exc!r}")
            _message_box("SecureOrNot?", "WebView2 masaüstü kabuğu yüklenemedi / Desktop shell failed to load:\n" + str(exc))
            return 5
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
        api = desktop_support.DesktopApi()
        window = webview.create_window(
            "SecureOrNot?", url, js_api=api, width=1280, height=800,
            min_size=(1024, 680), resizable=True, background_color="#f6f8fb", text_select=True,
        )

        def _inject_guard(*_args):
            try:
                window.evaluate_js(desktop_support.external_link_guard_js())
            except Exception as exc:  # pragma: no cover - GUI timing
                _log(data_root, f"link guard injection skipped: {exc!r}")

        window.events.loaded += _inject_guard
        _log(data_root, f"webview starting gui=edgechromium debug={args.debug}")
        webview.start(gui="edgechromium", debug=bool(args.debug), private_mode=False, storage_path=str(data_root / "WebView2"))
        _log(data_root, "webview closed")
        return 0
    finally:
        if server is not None:
            stop_result = server.stop()
            _log(data_root, f"server stopped: {stop_result}")
        try:
            desktop_support.write_state_file(state_path, {
                "pid": os.getpid(), "server_pid": server.pid if server else None,
                "port": port, "url": url, "app_root": str(app_root), "data_root": str(data_root),
                "frozen": platform_support.is_frozen_app(), "webview2": wv2,
                "stopped": True, "cleanup": stop_result, "stopped_at": datetime.now(timezone.utc).isoformat(),
            })
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
