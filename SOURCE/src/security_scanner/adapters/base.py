from __future__ import annotations

import ipaddress
import json
import os
import signal
import shutil
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from ..models import Finding, ProjectProfile, ToolRun
from .. import platform_support

SCANNER_HOME = platform_support.engines_root()


def dast_namespace_prefix(target_url: str) -> tuple[list[str], str | None]:
    """Enter only the network namespace owning an explicitly targeted Docker IP."""
    try:
        parsed = urlsplit(target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return [], "DAST target must be an HTTP(S) URL"
        if parsed.username or parsed.password:
            return [], "Credentials in DAST target URLs are not supported"
        host = parsed.hostname
    except ValueError:
        return [], "Malformed DAST target URL"
    try:
        target_ip = ipaddress.ip_address(host or "")
    except ValueError:
        return [], None
    if target_ip.is_loopback or target_ip.version != 4 or not shutil.which("docker"):
        return [], None
    try:
        listed = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return [], "Unable to inspect local Docker targets safely"
    if listed.returncode != 0:
        return [], "Unable to inspect local Docker targets safely"
    if not listed.stdout.strip():
        return [], None
    ids = listed.stdout.split()
    try:
        inspected = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return [], "Unable to inspect local Docker target safely"
    if inspected.returncode != 0:
        return [], "Unable to inspect local Docker target safely"
    try:
        containers = json.loads(inspected.stdout)
    except json.JSONDecodeError:
        return [], "Invalid Docker inspection response"
    matches = []
    for container in containers:
        addresses = [network.get("IPAddress") for network in (container.get("NetworkSettings", {}).get("Networks", {}) or {}).values()]
        if str(target_ip) in addresses and int(container.get("State", {}).get("Pid", 0)) > 0:
            matches.append(int(container["State"]["Pid"]))
    if not matches:
        return [], None
    if len(matches) != 1:
        return [], "Target IP belongs to multiple running containers"
    if not shutil.which("sudo") or not shutil.which("nsenter") or not shutil.which("setpriv"):
        return [], "Container target requires sudo nsenter and setpriv"
    try:
        probe = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return [], "Passwordless privilege for isolated network namespace is unavailable"
    if probe.returncode != 0:
        return [], "Passwordless privilege for isolated network namespace is unavailable"
    return [
        "sudo", "-n", "nsenter", "-t", str(matches[0]), "-n", "--", "setpriv",
        "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--init-groups", "--", "env",
        f"HOME={Path.home()}", f"USER={os.environ.get('USER', '')}",
    ], None


def dast_effective_url(target_url: str, namespace_prefix: list[str]) -> str:
    """Use the explicitly targeted container's loopback after entering its netns."""
    parsed = urlsplit(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("DAST target must be an HTTP(S) URL")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in DAST target URLs are not supported")
    if not namespace_prefix:
        return target_url
    port = parsed.port
    netloc = "127.0.0.1" + (f":{port}" if port else "")
    return urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, ""))


def shred_or_unlink(path: Path) -> None:
    if not path.exists():
        return
    shred = shutil.which("shred")
    if shred:
        subprocess.run([shred, "-u", str(path)], capture_output=True)
    else:
        path.unlink(missing_ok=True)


def run_cmd(
    cmd: list[str],
    timeout_sec: int = 300,
    env: dict[str, str] | None = None,
    cancel_event: threading.Event | None = None,
    cwd: str | None = None,
) -> tuple[int, str, str, bool]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    popen_kwargs = dict(
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=merged_env,
        cwd=cwd,
        start_new_session=(os.name == "posix"),
    )
    try:
        proc, job = platform_support.popen_in_job(cmd, **popen_kwargs)
    except Exception:
        # Job containment is best-effort only if the OS rejects job creation;
        # the taskkill fallback below still terminates the process tree.
        job = None
        proc = subprocess.Popen(cmd, creationflags=platform_support.subprocess_creationflags(), **popen_kwargs)

    def stop_process_tree() -> None:
        if os.name == "posix":
            def group_exists() -> bool:
                try:
                    os.killpg(proc.pid, 0)
                    return True
                except ProcessLookupError:
                    return False
            try: os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            deadline = time.monotonic() + 2.0
            while group_exists() and time.monotonic() < deadline: time.sleep(0.05)
            if group_exists():
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
            try: proc.communicate(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.communicate()
        elif job is not None:
            # TerminateJobObject kills the root process and every descendant
            # (e.g. python -> cmd -> java/node) atomically, then we wait for
            # the job to report zero active processes before releasing it.
            try:
                job.terminate(1)
            except OSError:
                pass
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            job.wait_empty(5.0)
        else:
            tree_killed = False
            try:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                tree_killed = True
            except (OSError, subprocess.SubprocessError):
                tree_killed = False
            if not tree_killed:
                proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()

    try:
        start = time.monotonic()
        while True:
            if cancel_event and cancel_event.is_set():
                stop_process_tree()
                return -1, "", "Cancelled by user", True
            remaining = timeout_sec - (time.monotonic() - start)
            if remaining <= 0:
                stop_process_tree()
                return -2, "", f"Timed out after {timeout_sec}s", False
            try:
                out, err = proc.communicate(timeout=min(0.25, remaining))
                return proc.returncode, out, err, False
            except subprocess.TimeoutExpired:
                continue
    finally:
        if job is not None:
            try:
                job.close()
            except Exception:
                pass


class BaseAdapter(ABC):
    name: str = ""
    timeout_sec: int = 300

    @abstractmethod
    def is_available(self) -> tuple[bool, str]:
        ...

    @abstractmethod
    def run(
        self,
        profile: ProjectProfile,
        raw_dir: Path,
        cancel_event: threading.Event | None = None,
        timeout_scale: float = 1.0,
    ) -> tuple[ToolRun, list[Finding]]:
        ...
