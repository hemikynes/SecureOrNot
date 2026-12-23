"""DESKTOP regressions: desktop support helpers, frozen path split/seed and job-managed server."""
from __future__ import annotations

import ctypes
import os
import re
import socket
import sys
import time
import webbrowser
from pathlib import Path

import pytest

from security_scanner import desktop_support, platform_support
from security_scanner.desktop_support import DesktopApi, ManagedServer


def test_desktop_webview2_runtime_detection():
    version = desktop_support.webview2_runtime_version()
    if version is None:
        pytest.skip("WebView2 Evergreen Runtime is not installed on this machine")
    assert isinstance(version, str) and re.match(r"^\d+\.\d+", version), version


def test_desktop_loopback_port_selection_skips_busy_port():
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy = blocker.getsockname()[1]
    try:
        chosen = desktop_support.pick_loopback_port(busy, span=25)
        assert busy < chosen <= busy + 25
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", chosen))
    finally:
        blocker.close()


def test_desktop_url_policy_and_external_link_guard(monkeypatch):
    for url in ("http://127.0.0.1:8401/", "http://localhost:8401/x", "http://[::1]:8401/", "https://127.0.0.1/a"):
        assert desktop_support.is_loopback_url(url) is True
        assert desktop_support.is_external_http_url(url) is False
    for url in ("https://example.com/x", "http://github.com/org/repo", "http://10.0.0.5/"):
        assert desktop_support.is_loopback_url(url) is False
        assert desktop_support.is_external_http_url(url) is True
    for url in ("file:///C:/Windows/win.ini", "javascript:alert(1)", "mailto:a@b.c", ""):
        assert desktop_support.is_external_http_url(url) is False
    calls = []
    monkeypatch.setattr(webbrowser, "open", lambda url: calls.append(url) or True)
    assert desktop_support.open_external_url("https://example.com/doc") is True
    assert desktop_support.open_external_url("https://127.0.0.1:8401/") is False
    assert desktop_support.open_external_url("file:///C:/Secret.txt") is False
    assert calls == ["https://example.com/doc"]
    api = DesktopApi()
    assert api.open_external("https://example.com/help") is True
    assert api.open_external("http://localhost:8401/") is False
    assert api.opened == ["https://example.com/help"]
    script = desktop_support.external_link_guard_js()
    assert "pywebview.api.open_external" in script and "127.0.0.1" in script and "https?" in script


def test_desktop_frozen_readonly_app_root_and_seed_copy(monkeypatch, tmp_path):
    app = tmp_path / "app root"
    data = tmp_path / "user data"
    (app / "runtime" / "pdf" / "Scripts").mkdir(parents=True)
    (app / "runtime" / "pdf" / "Scripts" / "python.exe").write_bytes(b"MZ")
    (app / "runtime" / "python313").mkdir(parents=True)
    (app / "runtime" / "python313" / "python.exe").write_bytes(b"MZ313")
    gen = app / "seed" / "engines" / "managed" / "demo" / "1.0-demo"
    (gen / "bin").mkdir(parents=True)
    (gen / "manifest.json").write_text('{"id":"demo","version":"1.0","entry":"bin/demo.exe"}', encoding="utf-8")
    (gen / "bin" / "demo.exe").write_bytes(b"MZ demo")
    venv_scripts = gen / "venv" / "Scripts"
    venv_scripts.mkdir(parents=True)
    (venv_scripts / "python.exe").write_bytes(b"MZ313")
    (gen / "venv" / "pyvenv.cfg").write_text("home = C:\\OldBuild\\runtime\\python313\nexecutable = C:\\OldBuild\\runtime\\python313\\python.exe\ninclude-system-site-packages = false\n", encoding="utf-8")
    old_launcher = b"MZ stub" + b"#!\"C:\\OldBuild\\venv\\Scripts\\python.exe\"\nPK\x03\x04zipdata"
    (venv_scripts / "demo-tool.exe").write_bytes(old_launcher)
    (app / "seed" / "engines" / "managed" / "demo" / "active.json").write_text('{"generation":"1.0-demo"}', encoding="utf-8")
    trivy_dir = app / "seed" / "security-data" / "trivy" / "db" / "trivy" / "db"
    trivy_dir.mkdir(parents=True)
    (trivy_dir / "trivy.db").write_bytes(b"db")
    monkeypatch.setenv("SECUREORNOT_APP_ROOT", str(app))
    monkeypatch.setenv("SECUREORNOT_DATA_DIR", str(data))
    for key in ("SECURITY_SCANNER_HOME", "SCANNER_HOME", "SECURITY_SCANNER_SECURITY_DATA", "SECURITY_SCANNER_PDF_RUNTIME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert platform_support.is_frozen_app() is True
    assert platform_support.app_root().resolve() == app.resolve()
    assert platform_support.data_root().resolve() == data.resolve()
    assert platform_support.runtime_dir("pdf").resolve() == (app / "runtime" / "pdf").resolve()
    assert platform_support.engines_root().resolve() == (data / "engines").resolve()
    # Before seeding, read-only seed security-data is the fallback.
    assert platform_support.security_data_root().resolve() == (app / "seed" / "security-data").resolve()
    result = platform_support.ensure_seed()
    assert result["present"] is True and (result["linked"] + result["copied"]) >= 3
    assert (data / "engines" / "managed" / "demo" / "1.0-demo" / "bin" / "demo.exe").is_file()
    assert (data / "engines" / "managed" / "demo" / "active.json").is_file()
    assert (data / "security-data" / "trivy" / "db" / "trivy" / "db" / "trivy.db").is_file()
    assert platform_support.security_data_root().resolve() == (data / "security-data").resolve()
    # Seed tree remains untouched under the read-only app root.
    assert (app / "seed" / "engines" / "managed" / "demo" / "1.0-demo" / "bin" / "demo.exe").is_file()
    assert not (app / "engines").exists()
    copied_cfg = data / "engines" / "managed" / "demo" / "1.0-demo" / "venv" / "pyvenv.cfg"
    copied_cfg_text = copied_cfg.read_text(encoding="utf-8")
    assert str((app / "runtime" / "python313").resolve()) in copied_cfg_text
    assert "OldBuild" not in copied_cfg_text
    copied_tool = data / "engines" / "managed" / "demo" / "1.0-demo" / "venv" / "Scripts" / "demo-tool.exe"
    assert str((data / "engines" / "managed" / "demo" / "1.0-demo" / "venv" / "Scripts" / "python.exe").resolve()).encode("utf-8") in copied_tool.read_bytes()
    assert "OldBuild" not in (gen / "venv" / "pyvenv.cfg").read_text(encoding="utf-8") if False else "OldBuild" in (gen / "venv" / "pyvenv.cfg").read_text(encoding="utf-8")
    assert result.get("repaired", {}).get("pyvenv", 0) >= 1 and result.get("repaired", {}).get("launchers", 0) >= 1
    # Frozen default data root remains %LOCALAPPDATA%\SecureOrNot when no override is supplied.
    monkeypatch.delenv("SECUREORNOT_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    assert platform_support.data_root().resolve() == (tmp_path / "LocalAppData" / "SecureOrNot").resolve()


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows Job Object")
def test_desktop_managed_server_clean_close_job_object(tmp_path):
    helper = tmp_path / "server_tree.py"
    helper.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        "pidfile = pathlib.Path(sys.argv[1])\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "pidfile.write_text(str(os.getpid()) + '\\n' + str(child.pid), encoding='utf-8')\n"
        "time.sleep(120)\n",
        encoding="utf-8",
    )
    pidfile = tmp_path / "pids.txt"
    server = ManagedServer([sys.executable, str(helper), str(pidfile)], os.environ.copy(), tmp_path / "out.log", tmp_path / "err.log")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not pidfile.is_file():
        time.sleep(0.05)
    pids = [int(x) for x in pidfile.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(pids) == 2
    assert server.job is not None and set(server.job.active_process_ids())
    result = server.stop()
    assert result["active_after"] == []
    assert server.poll() is not None
    time.sleep(0.3)
    alive = []
    for pid in pids:
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if handle:
            code = ctypes.c_ulong(0)
            ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(handle)
            if code.value == 259:
                alive.append(pid)
    assert alive == []
    assert (tmp_path / "out.log").exists() and (tmp_path / "err.log").exists()
