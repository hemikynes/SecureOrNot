"""JOBS native Windows regressions: Job Object process trees + native GitHub flow."""
from __future__ import annotations

import ctypes
import importlib
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from security_scanner import platform_support
from security_scanner.adapters.base import run_cmd
from security_scanner.github_native import (
    GithubFetchCancelled,
    GithubUrlError,
    _git_env,
    _git_safe_config,
    parse_github_url,
    workspace_name,
)

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "SOURCE" / "src" / "security_scanner"

CHAIN = r"""
import os, pathlib, subprocess, sys, time
pidfile = pathlib.Path(sys.argv[1])
depth = int(sys.argv[2])
with pidfile.open("a", encoding="utf-8") as fh:
    fh.write(f"{os.getpid()}\n")
if depth > 0:
    subprocess.Popen([sys.executable, __file__, str(pidfile), str(depth - 1)])
time.sleep(120)
"""


def _pid_alive(pid: int) -> bool:
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return False
    code = ctypes.c_ulong(0)
    ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
    ctypes.windll.kernel32.CloseHandle(handle)
    return code.value == 259  # STILL_ACTIVE


def _wait_for_pids(pidfile: Path, count: int, timeout: float = 15.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pidfile.is_file():
            pids = [int(x) for x in pidfile.read_text(encoding="utf-8").splitlines() if x.strip()]
            if len(pids) >= count:
                return pids
        time.sleep(0.05)
    return [int(x) for x in pidfile.read_text(encoding="utf-8").splitlines() if x.strip()] if pidfile.is_file() else []


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows Job Object")
def test_jobs_job_object_wrapper_assign_terminate_and_query():
    job = platform_support.JobObject()
    proc, proc_job = platform_support.popen_in_job(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        assert proc_job is not None
        assert proc.pid in proc_job.active_process_ids()
        proc_job.terminate(7)
        assert proc_job.wait_empty(5.0) is True
        assert proc_job.active_process_ids() == []
        assert proc.wait(timeout=5) == 7
    finally:
        proc_job.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        job.close()


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows Job Object")
def test_jobs_timeout_kills_entire_process_tree(tmp_path):
    helper = tmp_path / "chain.py"
    helper.write_text(CHAIN, encoding="utf-8")
    pidfile = tmp_path / "pids.txt"
    t0 = time.monotonic()
    rc, _out, err, cancelled = run_cmd([sys.executable, str(helper), str(pidfile), "2"], timeout_sec=2)
    elapsed = time.monotonic() - t0
    pids = _wait_for_pids(pidfile, 3)
    assert rc == -2 and cancelled is False, (rc, err)
    assert "Timed out" in err
    assert len(pids) == 3, pids
    assert elapsed < 10
    time.sleep(0.3)
    assert [pid for pid in pids if _pid_alive(pid)] == []


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows Job Object")
def test_jobs_cancel_kills_entire_process_tree(tmp_path):
    helper = tmp_path / "chain.py"
    helper.write_text(CHAIN, encoding="utf-8")
    pidfile = tmp_path / "pids.txt"
    cancel_event = threading.Event()
    holder = {}

    def worker():
        holder["result"] = run_cmd([sys.executable, str(helper), str(pidfile), "2"], timeout_sec=60, cancel_event=cancel_event)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    pids = _wait_for_pids(pidfile, 3)
    assert len(pids) == 3, pids
    assert all(_pid_alive(pid) for pid in pids)
    t0 = time.monotonic()
    cancel_event.set()
    thread.join(timeout=15)
    elapsed = time.monotonic() - t0
    rc, _out, err, cancelled = holder.get("result", (None, "", "", False))
    assert rc == -1 and cancelled is True, (rc, err)
    assert "Cancelled" in err
    assert elapsed < 5
    time.sleep(0.3)
    assert [pid for pid in pids if _pid_alive(pid)] == []


@pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows Job Object")
def test_jobs_normal_exit_closes_job_and_kills_leftover_descendant(tmp_path):
    helper = tmp_path / "spawn_orphan.py"
    helper.write_text(CHAIN.replace("time.sleep(120)", "time.sleep(120)"), encoding="utf-8")
    pidfile = tmp_path / "pids.txt"
    # Parent depth 1 exits immediately after spawning a sleeping child.
    quick = tmp_path / "quick.py"
    quick.write_text(
        "import os,pathlib,subprocess,sys\n"
        "p=pathlib.Path(sys.argv[1])\n"
        "child=subprocess.Popen([sys.executable,sys.argv[2],str(p),'0'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
        "p.write_text(str(os.getpid())+'\\n'+str(child.pid)+'\\n',encoding='utf-8')\n",
        encoding="utf-8",
    )
    rc, _out, _err, cancelled = run_cmd([sys.executable, str(quick), str(pidfile), str(helper)], timeout_sec=15)
    assert rc == 0 and cancelled is False
    pids = _wait_for_pids(pidfile, 2)
    assert len(pids) == 2
    time.sleep(0.3)
    assert [pid for pid in pids if _pid_alive(pid)] == []


@pytest.mark.parametrize("url,owner,repo", [
    ("https://github.com/actions/hello-world-javascript-action", "actions", "hello-world-javascript-action"),
    ("https://github.com/actions/hello-world-javascript-action/", "actions", "hello-world-javascript-action"),
    ("https://github.com/actions/hello-world-javascript-action.git", "actions", "hello-world-javascript-action"),
    ("https://GitHub.com/octocat/Hello-World", "octocat", "Hello-World"),
])
def test_jobs_github_url_accepts_only_canonical_https(url, owner, repo):
    parsed = parse_github_url(url)
    assert parsed.owner == owner and parsed.name == repo
    assert parsed.canonical == f"https://github.com/{owner}/{repo}"
    assert parsed.url == parsed.canonical + ".git"
    assert workspace_name(parsed).startswith("gh-") and len(workspace_name(parsed)) == 15


@pytest.mark.parametrize("url", [
    "file:///C:/Windows/System32",
    "file://localhost/c:/temp/repo",
    "ssh://git@github.com/owner/repo",
    "git@github.com:owner/repo.git",
    "http://github.com/owner/repo",
    "git://github.com/owner/repo",
    "https://evil.example/owner/repo",
    "https://github.com.evil.example/owner/repo",
    "https://user:pass@github.com/owner/repo",
    "https://github.com:443/owner/repo",
    "https://github.com/owner/repo?x=1",
    "https://github.com/owner/repo#frag",
    "https://github.com/owner/repo/extra",
    "https://github.com/owner/../repo",
    "https://github.com/owner/..",
    "https://github.com/./repo",
    "https://github.com/owner/-c",
    "https://github.com/owner/--upload-pack=evil",
    "https://github.com/owner/repo%2f..",
    "https://github.com/owner/repo\n--upload-pack=evil",
    "https://github.com/owner\\repo",
    "https://github.com/owner/repo ",
    "",
    None,
])
def test_jobs_github_url_rejects_unsafe_or_non_github(url):
    with pytest.raises(GithubUrlError):
        parse_github_url(url)


def test_jobs_git_clone_configuration_is_hardened():
    config = _git_safe_config()
    assert "core.symlinks=false" in config
    assert any(item.startswith("core.hooksPath=") for item in config)
    assert "protocol.file.allow=never" in config
    assert "protocol.ext.allow=never" in config
    env = _git_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ALLOW_PROTOCOL"] == "https"


def test_jobs_ui_uses_native_backend_and_has_no_8188_bridge():
    index = (SOURCE / "templates" / "index.html").read_text(encoding="utf-8")
    assert "8188" not in index
    assert "/bridge/github-fetch" not in index
    assert "127.0.0.1:8188" not in index
    assert "/api/github/fetch" in index
    assert "/api/github/fetch/status" in index
    web_text = (SOURCE / "web.py").read_text(encoding="utf-8")
    assert "@app.post(\"/api/github/fetch\")" in web_text
    assert "@app.get(\"/api/github/fetch/status\")" in web_text
    for path in SOURCE.rglob("*.py"):
        assert "8188" not in path.read_text(encoding="utf-8", errors="ignore"), path
    for path in SOURCE.rglob("*.html"):
        assert "8188" not in path.read_text(encoding="utf-8", errors="ignore"), path
    for path in (SOURCE / "static").rglob("*.js"):
        assert "8188" not in path.read_text(encoding="utf-8", errors="ignore"), path


def test_jobs_native_github_api_flow_and_cancel(monkeypatch, tmp_path):
    old_home = os.environ.get("SECURITY_SCANNER_HOME")
    home = tmp_path / "home"
    os.environ["SECURITY_SCANNER_HOME"] = str(home)
    try:
        import security_scanner.web as web_mod

        importlib.reload(web_mod)
        origin = web_mod.ALLOWED_ORIGIN
        headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
        workspace = tmp_path / "clone-target"
        workspace.mkdir()

        def fake_clone(repo, workspaces_root, *, cancel_event=None, timeout_sec=120):
            if cancel_event is not None:
                deadline = time.monotonic() + 0.05
                while time.monotonic() < deadline:
                    if cancel_event.is_set():
                        raise GithubFetchCancelled("cancelled")
                    time.sleep(0.01)
            if cancel_event is not None and cancel_event.is_set():
                raise GithubFetchCancelled("cancelled")
            return {"workspace": str(workspace), "files": 3, "bytes": 123, "commit": "abc123", "repo": repo.slug}

        monkeypatch.setattr(web_mod, "clone_github_repo", fake_clone)
        client = TestClient(web_mod.app, base_url=origin, client=("127.0.0.1", 50000))
        with client:
            r_init = client.post("/scan-init", data={"source": "https://github.com/actions/hello-world-javascript-action"}, headers=headers)
            assert r_init.status_code == 200, r_init.text
            sid = r_init.json()["scan_id"]
            assert r_init.json()["project"] == "actions/hello-world-javascript-action"

            for bad in ("file:///C:/Windows", "ssh://git@github.com/a/b", "https://github.com/a/../b", "https://github.com/a/--upload-pack=x"):
                r_bad = client.post("/api/github/fetch", json={"url": bad, "scan_id": sid}, headers=headers)
                assert r_bad.status_code == 400, (bad, r_bad.status_code, r_bad.text)

            r_fetch = client.post("/api/github/fetch", json={"url": "https://github.com/actions/hello-world-javascript-action", "scan_id": sid}, headers=headers)
            assert r_fetch.status_code == 202, r_fetch.text
            deadline = time.monotonic() + 5
            status = {}
            while time.monotonic() < deadline:
                status = client.get("/api/github/fetch/status", params={"scan_id": sid}).json()
                if status.get("status") == "done":
                    break
                time.sleep(0.02)
            assert status.get("status") == "done" and status.get("workspace") == str(workspace)
            assert status.get("verified") is True and status.get("files") == 3

            r_init2 = client.post("/scan-init", data={"source": "https://github.com/octocat/Hello-World"}, headers=headers)
            sid2 = r_init2.json()["scan_id"]

            def slow_clone(repo, workspaces_root, *, cancel_event=None, timeout_sec=120):
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if cancel_event is not None and cancel_event.is_set():
                        raise GithubFetchCancelled("cancelled")
                    time.sleep(0.01)
                return {"workspace": str(workspace), "files": 1, "bytes": 1, "commit": "x", "repo": repo.slug}

            monkeypatch.setattr(web_mod, "clone_github_repo", slow_clone)
            r_fetch2 = client.post("/api/github/fetch", json={"url": "https://github.com/octocat/Hello-World", "scan_id": sid2}, headers=headers)
            assert r_fetch2.status_code == 202
            time.sleep(0.05)
            r_cancel = client.post(f"/scans/{sid2}/cancel", headers=headers)
            assert r_cancel.status_code == 200 and r_cancel.json()["cancelled"] is True
            deadline = time.monotonic() + 5
            status2 = {}
            while time.monotonic() < deadline:
                status2 = client.get("/api/github/fetch/status", params={"scan_id": sid2}).json()
                if status2.get("status") == "cancelled":
                    break
                time.sleep(0.02)
            assert status2.get("status") == "cancelled"
    finally:
        if old_home is None:
            os.environ.pop("SECURITY_SCANNER_HOME", None)
        else:
            os.environ["SECURITY_SCANNER_HOME"] = old_home
