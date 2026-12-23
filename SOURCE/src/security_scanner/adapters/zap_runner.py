from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from security_scanner import platform_support  # noqa: E402


def api(base: str, key: str, group: str, kind: str, name: str, **params):
    query = urllib.parse.urlencode({"apikey": key, **params})
    endpoint = f"{base}/{group}/{kind}/{name}/?{query}"
    try:
        with urllib.request.urlopen(endpoint, timeout=15) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"ZAP API {group}/{kind}/{name} returned HTTP {exc.code}: {exc.read(500).decode('utf-8', 'replace')}") from exc


def target_scope_regex(parsed):
    return "^" + re.escape(f"{parsed.scheme}://{parsed.netloc}") + r"/.*"


def windows_ascii_path(path: Path) -> str:
    """Java's Windows launcher decodes argv with the ANSI code page (not Unicode),
    so non-ASCII paths passed as arguments must use an ASCII 8.3 short path."""
    text = str(path)
    if os.name != "nt":
        return text
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        pass
    import ctypes
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetShortPathNameW(text, buffer, 32768)
    return buffer.value if length else text


def off_scope_regex(parsed):
    return r"^https?://(?!" + re.escape(parsed.netloc) + r"/).*"


def poll(base, key, group, view, scan_id, timeout):
    deadline = time.monotonic() + timeout
    status = "0"
    while time.monotonic() < deadline:
        status = str(api(base, key, group, "view", view, scanId=scan_id)["status"])
        if status == "100":
            return status
        time.sleep(2)
    return status


def main() -> int:
    target, zap_dir, java_home, report_file, workdir = sys.argv[1:]
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("ZAP target must be an HTTP(S) URL without credentials")
    scope = target_scope_regex(parsed)
    passive_only = os.environ.get("ZAP_PASSIVE_ONLY", "").strip().lower() in {"1", "true", "yes"}
    home = Path(workdir) / "zap-home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    port = 18000 + secrets.randbelow(30000)
    key = secrets.token_hex(24)
    base = f"http://127.0.0.1:{port}"
    log = Path(workdir) / "zap-daemon.log"
    env = os.environ.copy()
    zap_args = ["-daemon", "-host", "127.0.0.1", "-port", str(port), "-newsession", str(home / "session"), "-silent", "-notel", "-dir", str(home), "-config", "api.enabled=true", "-config", f"api.key={key}", "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false", "-config", "start.checkForUpdates=false", "-config", "start.checkAddonUpdates=false", "-config", "start.downloadNewRelease=false", "-config", "start.installAddonUpdates=false"]
    if os.name == "nt":
        temp_dir = Path(workdir) / "zap-tmp"
        temp_dir.mkdir(parents=True, exist_ok=True)
        java_home_arg = windows_ascii_path(Path(java_home))
        home_arg = windows_ascii_path(home)
        temp_arg = windows_ascii_path(temp_dir)
        env.update({"HOME": home_arg, "USERPROFILE": home_arg, "JAVA_HOME": java_home_arg,
                    "PATH": str(Path(java_home) / "bin") + os.pathsep + env.get("PATH", ""),
                    "TEMP": temp_arg, "TMP": temp_arg})
        env.pop("JAVA_OPTS", None)
        jars = sorted(Path(zap_dir).glob("zap-*.jar"))
        if not jars:
            raise RuntimeError("ZAP jar not found in installation directory")
        zap_args = ["-daemon", "-host", "127.0.0.1", "-port", str(port), "-newsession", home_arg + "\\session", "-silent", "-notel", "-dir", home_arg, "-config", "api.enabled=true", "-config", f"api.key={key}", "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false", "-config", "start.checkForUpdates=false", "-config", "start.checkAddonUpdates=false", "-config", "start.downloadNewRelease=false", "-config", "start.installAddonUpdates=false"]
        command = [str(Path(java_home) / "bin" / "java.exe"), "-Xmx768m", "-XX:+UseSerialGC", f"-Duser.home={home_arg}", "-jar", jars[0].name] + zap_args
    else:
        env.update({"HOME": str(home), "JAVA_HOME": java_home, "PATH": f"{java_home}/bin:/usr/bin:/bin", "JAVA_OPTS": f"-Xmx768m -XX:+UseSerialGC -Duser.home={home}"})
        command = [f"{zap_dir}/zap.sh"] + zap_args
    log_handle = log.open("wb")
    proc, job = platform_support.popen_in_job(
        command, stdin=subprocess.DEVNULL, stdout=log_handle,
        stderr=subprocess.STDOUT, env=env,
        cwd=str(zap_dir) if os.name == "nt" else None,
    )

    def stop(signum, _frame):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if job is not None:
            job.close()
        log_handle.close()
        if not log_handle.closed:
            log_handle.close()
        shutil.rmtree(home, ignore_errors=True)
        log.unlink(missing_ok=True)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    active_status = "0"
    spider_status = "0"
    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError("ZAP daemon exited before API startup")
            try:
                api(base, key, "JSON/core", "view", "version")
                break
            except Exception:
                time.sleep(1)
        else:
            raise TimeoutError("ZAP API did not become ready")
        api(base, key, "JSON/core", "action", "setMode", mode="protect")
        context = "scanner-target"
        api(base, key, "JSON/context", "action", "newContext", contextName=context)
        api(base, key, "JSON/context", "action", "setContextRegexs", contextName=context, incRegexs=json.dumps([scope]), excRegexs="[]")
        api(base, key, "JSON/context", "action", "setContextInScope", contextName=context, booleanInScope="true")
        api(base, key, "JSON/spider", "action", "excludeFromScan", regex=off_scope_regex(parsed))
        if not passive_only:
            api(base, key, "JSON/ascan", "action", "excludeFromScan", regex=off_scope_regex(parsed))
        api(base, key, "JSON/pscan", "action", "setScanOnlyInScope", onlyInScope="true")
        endpoints = [("spider", {"setOptionThreadCount": 1, "setOptionMaxDuration": 2, "setOptionMaxDepth": 5, "setOptionMaxChildren": 40})]
        if not passive_only:
            endpoints.append(("ascan", {"setOptionThreadPerHost": 1, "setOptionDelayInMs": 100, "setOptionMaxRuleDurationInMins": 1, "setOptionMaxScanDurationInMins": 15}))
        for endpoint, options in endpoints:
            for option, value in options.items():
                key_name = "Integer" if isinstance(value, int) else "String"
                api(base, key, f"JSON/{endpoint}", "action", option, **{key_name: value})
        spid = api(base, key, "JSON/spider", "action", "scan", url=target, contextName=context, subtreeOnly="true", recurse="true")["scan"]
        spider_status = poll(base, key, "JSON/spider", "status", spid, 120)
        deadline = time.monotonic() + 60
        queue = -1
        while time.monotonic() < deadline:
            queue = int(api(base, key, "JSON/pscan", "view", "recordsToScan")["recordsToScan"])
            if queue == 0:
                break
            time.sleep(2)
        if passive_only:
            report_url = f"{base}/OTHER/core/other/jsonreport/?{urllib.parse.urlencode({'apikey': key})}"
            with urllib.request.urlopen(report_url, timeout=60) as response:
                Path(report_file).write_bytes(response.read())
            print(json.dumps({"passive_only": True, "active_status": "not_run", "spider_status": spider_status, "passive_status": "100" if queue == 0 else "incomplete", "passive_records_to_scan": queue, "complete": spider_status == "100" and queue == 0}))
            return 0
        # ZAP 2.17.1 rejects the Active Scan API in Protected mode even when the
        # target is in scope. The API remains loopback-only with a random key,
        # and this runner submits exactly one in-scope URL with a bounded policy.
        api(base, key, "JSON/core", "action", "setMode", mode="standard")
        policy = "ScannerLow"
        api(base, key, "JSON/ascan", "action", "addScanPolicy", scanPolicyName=policy, alertThreshold="LOW", attackStrength="LOW")
        context_state = api(base, key, "JSON/context", "view", "context", contextName=context)
        context_urls = api(base, key, "JSON/context", "view", "urls", contextName=context)
        try:
            scan_id = api(base, key, "JSON/ascan", "action", "scan", url=target, inScopeOnly="true", recurse="true", scanPolicyName=policy)["scan"]
        except Exception as exc:
            raise RuntimeError(f"Active scan rejected: inScope={context_state.get('context', {}).get('inScope')} include={context_state.get('context', {}).get('includeRegexs')} urls={context_urls} error={exc}") from exc
        active_status = poll(base, key, "JSON/ascan", "status", scan_id, 900)
        api(base, key, "JSON/core", "action", "setMode", mode="protect")
        report_url = f"{base}/OTHER/core/other/jsonreport/?{urllib.parse.urlencode({'apikey': key})}"
        with urllib.request.urlopen(report_url, timeout=60) as response:
            Path(report_file).write_bytes(response.read())
        print(json.dumps({"active_status": active_status, "spider_status": spider_status, "complete": active_status == "100" and spider_status == "100"}))
        return 0
    finally:
        if proc.poll() is None:
            try:
                api(base, key, "JSON/core", "action", "shutdown")
            except Exception:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        if job is not None:
            job.close()
        if not log_handle.closed:
            log_handle.close()
        shutil.rmtree(home, ignore_errors=True)
        shutil.rmtree(Path(workdir) / "zap-tmp", ignore_errors=True)
        log.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"error": str(exc)[:300]}))
        raise SystemExit(2)
