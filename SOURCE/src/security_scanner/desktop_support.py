"""Windows desktop shell helpers: WebView2 detection, loopback URL policy, ports, job-managed server."""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

from . import platform_support

_WEBVIEW2_CLIENT = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"


def webview2_runtime_version() -> str | None:
    """Return installed Evergreen WebView2 Runtime version from the registry, if any."""
    if not platform_support.IS_WINDOWS:
        return None
    import winreg

    keys = [
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{_WEBVIEW2_CLIENT}"),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{_WEBVIEW2_CLIENT}"),
        (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{_WEBVIEW2_CLIENT}"),
    ]
    for root, path in keys:
        try:
            with winreg.OpenKey(root, path) as key:
                value, _kind = winreg.QueryValueEx(key, "pv")
                if isinstance(value, str) and value.strip():
                    return value.strip()
        except OSError:
            continue
    return None


def is_loopback_url(url: str) -> bool:
    try:
        parsed = urlsplit(str(url))
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in {"http", "https"} or not host:
            return False
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        import ipaddress
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_external_http_url(url: str) -> bool:
    try:
        parsed = urlsplit(str(url))
        return parsed.scheme in {"http", "https"} and bool(parsed.hostname) and not is_loopback_url(url)
    except ValueError:
        return False


def open_external_url(url: str) -> bool:
    """Open only external http(s) URLs in the default system browser."""
    if not is_external_http_url(url):
        return False
    return bool(webbrowser.open(url))


def pick_loopback_port(preferred: int = 8401, span: int = 100) -> int:
    for port in range(int(preferred), int(preferred) + int(span)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"No free loopback port in {preferred}-{preferred + span - 1}")


def external_link_guard_js() -> str:
    return r"""
(function(){
  if (window.__secureornotLinkGuard) return;
  window.__secureornotLinkGuard = true;
  function external(url){
    try {
      var u = new URL(url, location.href);
      if (!/^https?:$/.test(u.protocol)) return false;
      var h = u.hostname.toLowerCase();
      if (h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1') return false;
      return true;
    } catch (e) { return false; }
  }
  document.addEventListener('click', function(e){
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a) return;
    var href = a.href;
    if (external(href)) {
      e.preventDefault();
      e.stopPropagation();
      if (window.pywebview && window.pywebview.api && window.pywebview.api.open_external) {
        window.pywebview.api.open_external(href);
      }
    }
  }, true);
  var origOpen = window.open;
  window.open = function(url){
    if (external(url)) {
      if (window.pywebview && window.pywebview.api && window.pywebview.api.open_external) {
        window.pywebview.api.open_external(String(url));
      }
      return null;
    }
    return origOpen.apply(window, arguments);
  };
})();
"""


class DesktopApi:
    opened: list[str]

    def __init__(self):
        self.opened = []

    def open_external(self, url: str) -> bool:
        if open_external_url(str(url)):
            self.opened.append(str(url))
            return True
        return False


class ManagedServer:
    """Server child inside a Windows Job Object (KILL_ON_JOB_CLOSE)."""

    def __init__(self, cmd: list[str], env: dict[str, str], stdout_path: Path, stderr_path: Path):
        self.stdout_path = Path(stdout_path)
        self.stderr_path = Path(stderr_path)
        self.stdout_path.parent.mkdir(parents=True, exist_ok=True)
        self.stdout_path.parent.mkdir(parents=True, exist_ok=True)
        self._out = self.stdout_path.open("ab")
        self._err = self.stderr_path.open("ab")
        self.proc = None
        self.job = None
        try:
            self.proc, self.job = platform_support.popen_in_job(
                cmd, stdin=__import__("subprocess").DEVNULL,
                stdout=self._out, stderr=self._err, env=env, cwd=str(platform_support.app_root()),
            )
        except Exception:
            self._out.close()
            self._err.close()
            raise

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc is not None else None

    def poll(self):
        return self.proc.poll() if self.proc is not None else None

    def stop(self) -> dict[str, object]:
        active = []
        exited = False
        if self.job is not None:
            try:
                active = self.job.active_process_ids()
            except OSError:
                active = []
            try:
                self.job.terminate(1)
            except OSError:
                pass
            try:
                self.proc.wait(timeout=10)
                exited = True
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.job.wait_empty(5.0)
            remaining = self.job.active_process_ids()
            self.job.close()
        else:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                    exited = True
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
            remaining = []
        try:
            self._out.close()
        except OSError:
            pass
        try:
            self._err.close()
        except OSError:
            pass
        return {"terminated": exited, "active_before": active, "active_after": remaining}


def write_state_file(path: Path, payload: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
