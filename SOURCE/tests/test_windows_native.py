"""NATIVE Windows-native platform adapter regressions (no engines, no PDF runtime)."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from security_scanner import platform_support


def test_default_roots_for_windows_and_posix():
    env = {"LOCALAPPDATA": r"C:\Users\Example\AppData\Local", "USERPROFILE": r"C:\Users\Example"}
    assert platform_support.default_data_root("nt", env) == Path(env["LOCALAPPDATA"]) / "SecureOrNot"
    assert platform_support.default_engines_root("nt", env) == Path(env["LOCALAPPDATA"]) / "SecureOrNot" / "engines"

    posix = {"HOME": "/home/example"}
    assert platform_support.default_data_root("posix", posix) == Path("/home/example/.local/share/security-scanner")
    assert platform_support.default_engines_root("posix", posix) == Path("/home/example/.local/share/security-scanner")
    xdg = {"HOME": "/home/example", "XDG_DATA_HOME": "/data/xdg"}
    assert platform_support.default_data_root("posix", xdg) == Path("/data/xdg/security-scanner")


def test_ensure_layout_supports_unicode_and_spaces(tmp_path):
    root = tmp_path / "SecureOrNot Profil ığüşöç"
    returned = platform_support.ensure_layout(root)
    assert returned == root.resolve()
    for name in platform_support.USER_DIRECTORIES:
        assert (root / name).is_dir(), name
    probe = root / "temp" / "şğü dosya.txt"
    probe.write_text("içerik", encoding="utf-8")
    assert probe.read_text(encoding="utf-8") == "içerik"


@pytest.mark.parametrize("name", ["CON", "con.txt", "NUL", "COM1", "lpt9.log", "bad:name", "trail.", "trail ", "a<b", "a|b", "?", ".."])
def test_windows_reserved_or_invalid_names_are_rejected(name):
    assert platform_support.windows_part_is_unsafe(name) is True


@pytest.mark.parametrize("name", ["report.pdf", "normal-name_1.py", "türkçe-dosya.txt", "..hidden", "CONtract.txt"])
def test_windows_safe_names_are_accepted(name):
    assert platform_support.windows_part_is_unsafe(name) is False


def test_file_lock_is_exclusive_across_processes(tmp_path):
    lock_file = tmp_path / "kilit ığüşöç" / ".operation.lock"
    src_dir = str(Path(platform_support.__file__).resolve().parents[1])
    env = os.environ.copy()
    env["PYTHONPATH"] = src_dir + os.pathsep + env.get("PYTHONPATH", "")
    code = (
        "import time\n"
        "from security_scanner import platform_support\n"
        f"p = {str(lock_file)!r}\n"
        "with platform_support.file_lock(p):\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(2.5)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", env=env, creationflags=platform_support.subprocess_creationflags(),
    )
    try:
        assert proc.stdout.readline().strip() == "LOCKED"
        with pytest.raises(BlockingIOError):
            with platform_support.file_lock(lock_file):
                pass
        proc.wait(timeout=10)
        assert proc.returncode == 0, proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
    with platform_support.file_lock(lock_file):
        assert lock_file.exists()


def test_shutdown_requests_use_embedded_server_callback():
    pytest.importorskip("fastapi")
    from security_scanner import web

    callback = threading.Event()
    sentinel = object()
    previous = getattr(web.app.state, "shutdown_callback", sentinel)
    web.app.state.shutdown_callback = callback.set
    try:
        web.request_shutdown()
        assert callback.wait(2.0), "graceful shutdown callback was not invoked"
    finally:
        if previous is sentinel:
            try:
                del web.app.state.shutdown_callback
            except AttributeError:
                pass
        else:
            web.app.state.shutdown_callback = previous


def test_parallel_static_gate_returns_boolean_only():
    value = platform_support.can_overlap_static_scans()
    assert isinstance(value, bool)
