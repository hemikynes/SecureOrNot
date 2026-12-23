"""Offline-first engine/data update transactions with Windows-native support.

Linux behaviour (ELF binaries, POSIX venvs, symlink pointers) is preserved;
Windows uses PE executables, ``venv/Scripts``, ``node.exe``/``java.exe`` and
atomic ``active.json`` / ``data-active.json`` pointer files.
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from pathlib import Path
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, uuid, zipfile, stat, tarfile
from datetime import datetime, timezone

from . import platform_support
from .registry import (
    REGISTRY, HOME, ENGINE_NAMES, active_generation, engine_version, engine_path,
    data_path, release_acceptance, ACCEPTED_RELEASES,
)

IS_WINDOWS = platform_support.IS_WINDOWS
WORKSPACE_ROOT = Path(__file__).resolve().parents[3]


class Busy(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def operation_lock(home=HOME):
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    try:
        with platform_support.file_lock(home / ".operation.lock"):
            yield
    except BlockingIOError:
        raise Busy("Scan or update in progress")


def is_busy(home=HOME):
    try:
        with operation_lock(home):
            return False
    except Busy:
        return True


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            Path(tmp).unlink(missing_ok=True)
        except OSError:
            pass


def read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def _valid_sha(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def safe_rel(name):
    """Reject traversal, absolute/ADS/backslash paths and Windows-reserved names."""
    if not isinstance(name, str) or not name:
        raise ValueError("Unsafe archive member")
    if chr(0) in name or "\\" in name or ":" in name or name.startswith("/"):
        raise ValueError("Unsafe archive member")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValueError("Unsafe archive member")
    parts = name.rstrip("/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("Unsafe archive member")
    if IS_WINDOWS and any(platform_support.windows_part_is_unsafe(part) for part in parts):
        raise ValueError("Unsafe archive member")
    return Path(*parts)


def _member_key(relative: Path) -> str:
    text = relative.as_posix()
    return text.casefold() if IS_WINDOWS else text


def read_zip(path, dest, *, max_members=30000, max_bytes=3 * 1024 ** 3):
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        members = z.infolist()
        if len(members) > max_members:
            raise ValueError("Archive limit exceeded")
        total = 0
        names = set()
        for x in members:
            relative = safe_rel(x.filename)
            key = _member_key(relative)
            if key in names:
                raise ValueError("Duplicate archive path")
            names.add(key)
            mode = x.external_attr >> 16
            if stat.S_IFMT(mode) not in (0, stat.S_IFDIR, stat.S_IFREG):
                raise ValueError("Archive special file")
            if x.file_size > max_bytes or (total := total + x.file_size) > max_bytes:
                raise ValueError("Archive limit exceeded")
            target = dest / relative
            if (target.exists() or target.is_symlink()) and platform_support.is_link_like(target):
                raise ValueError("Archive link target")
            if x.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(x) as inp, target.open("xb") as out:
                shutil.copyfileobj(inp, out, length=1024 * 1024)


def read_tar(path, dest, *, max_members=30000, max_bytes=3 * 1024 ** 3):
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    mode = "r:*"
    try:
        tf = tarfile.open(path, mode)
    except tarfile.ReadError:
        import compression.zstd  # Python 3.14+; optional zstd tar support
        tf = tarfile.open(path, "r:zst")
    with tf as t:
        members = t.getmembers()
        if len(members) > max_members:
            raise ValueError("Archive limit exceeded")
        total = 0
        names = set()
        for m in members:
            relative = safe_rel(m.name)
            key = _member_key(relative)
            if key in names:
                raise ValueError("Duplicate archive path")
            names.add(key)
            if m.issym() or m.islnk() or not (m.isfile() or m.isdir()):
                raise ValueError("Archive special file")
            if m.size > max_bytes or (total := total + m.size) > max_bytes:
                raise ValueError("Archive limit exceeded")
            target = dest / relative
            if (target.exists() or target.is_symlink()) and platform_support.is_link_like(target):
                raise ValueError("Archive link target")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with t.extractfile(m) as inp, target.open("xb") as out:
                shutil.copyfileobj(inp, out, length=1024 * 1024)
            if not IS_WINDOWS and (m.mode & 0o111):
                try:
                    target.chmod(0o700)
                except OSError:
                    pass


def read_archive(path, dest, *, max_members=30000, max_bytes=3 * 1024 ** 3):
    if zipfile.is_zipfile(path):
        read_zip(path, dest, max_members=max_members, max_bytes=max_bytes)
        return "zip"
    if tarfile.is_tarfile(path):
        read_tar(path, dest, max_members=max_members, max_bytes=max_bytes)
        return "tar"
    raise ValueError("Unsupported or invalid archive")


def _subprocess_env(generation, extra=None):
    generation = Path(generation)
    temp = generation / "temp"
    try:
        temp.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    if IS_WINDOWS:
        sysroot = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        env = {
            "SystemRoot": sysroot, "WINDIR": sysroot,
            "COMSPEC": os.environ.get("COMSPEC") or str(Path(sysroot) / "System32" / "cmd.exe"),
            "PATH": os.pathsep.join([str(generation), str(Path(sysroot) / "System32"), sysroot]),
            "HOME": str(generation), "USERPROFILE": str(generation),
            "TEMP": str(temp), "TMP": str(temp),
            "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
            "TRIVY_DISABLE_TELEMETRY": "true",
            "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_CONFIG_FILE": os.devnull,
        }
    else:
        env = {"PATH": "/usr/bin:/bin", "HOME": str(generation)}
    if extra:
        env.update(extra)
    return env


def _run(cmd, generation, *, timeout=60, extra_env=None):
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, env=_subprocess_env(generation, extra_env), cwd=str(generation),
    )


def _validate_engine_manifest(mf, id):
    if not isinstance(mf, dict):
        raise ValueError("Invalid manifest")
    if mf.get("id") != id:
        raise ValueError("Manifest engine mismatch")
    version = mf.get("version")
    if not isinstance(version, str) or not version.strip() or len(version) > 80 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", version):
        raise ValueError("Invalid manifest version")
    return version


def _validate_data_manifest(mf, id):
    if not isinstance(mf, dict):
        raise ValueError("Invalid data manifest")
    if mf.get("id") != id or mf.get("kind") != "data":
        raise ValueError("Invalid data manifest")
    if "version" in mf and (not isinstance(mf["version"], str) or not mf["version"].strip()):
        raise ValueError("Invalid data manifest version")
    return mf


def _native_exe_name(name):
    name = Path(name).name
    if IS_WINDOWS and not name.lower().endswith(".exe"):
        name += ".exe"
    return name


def _venv_bin(venv):
    return Path(venv) / ("Scripts" if IS_WINDOWS else "bin")


def _venv_python(venv):
    return _venv_bin(venv) / ("python.exe" if IS_WINDOWS else "python")


def _venv_entry(venv, executable):
    name = Path(executable).name
    if IS_WINDOWS and not name.lower().endswith(".exe"):
        name += ".exe"
    return _venv_bin(venv) / name


def _entry_python(entry):
    return Path(entry).with_name("python.exe" if IS_WINDOWS else "python")


def _engine_venv_base():
    if IS_WINDOWS:
        for candidate in (WORKSPACE_ROOT / "runtime" / "python313" / "python.exe",
                          WORKSPACE_ROOT / "runtime" / "python314" / "python.exe"):
            if candidate.is_file():
                return candidate
    return Path(sys.executable)


def _node_runtime(home):
    if IS_WINDOWS:
        candidates = [
            platform_support.runtime_dir("node") / "node.exe",
            Path(home) / "wheels" / "node" / "bin" / "node.exe",
            Path(home) / "wheels" / "node" / "node.exe",
        ]
        return next((p for p in candidates if p.is_file()), None)
    candidate = Path("/usr/bin/node")
    return candidate if candidate.is_file() else (Path(shutil.which("node")) if shutil.which("node") else None)


def _java_runtime(home):
    candidates = []
    if IS_WINDOWS:
        candidates.append(platform_support.runtime_dir("jre") / "bin" / "java.exe")
        candidates.append(Path(home) / "wheels" / "zap" / "jre" / "bin" / "java.exe")
    for p in sorted((Path(home) / "wheels" / "zap" / "jre").glob("*")):
        candidates.append(p / "bin" / ("java.exe" if IS_WINDOWS else "java"))
    return next((p for p in candidates if p.is_file()), None)


def version_tuple(tag):
    s = str(tag).lstrip("v")
    return tuple(int(x) for x in re.findall(r"\d+", s)) if re.fullmatch(r"\d+(?:\.\d+)+", s) else ()


def engine_state(home=HOME):
    home = Path(home)
    catalog = read_json(home / "managed" / "catalog.json", {})
    settings = read_json(home / "managed" / "settings.json", {"auto_check": False})
    events = read_json(home / "managed" / "events.json", {})
    check = read_json(home / "managed" / "check.json", {})
    from .data_health import engine_data_health
    rows = {}
    snap = data_snapshot(home)
    for id, e in REGISTRY.items():
        remote = catalog.get("engines", {}).get(id, {})
        installed = engine_version(id, home) if engine_path(id, home).exists() else "not installed"
        latest = remote.get("version")
        update = bool(latest and version_tuple(latest) > version_tuple(installed))
        p = active_generation(id, home)
        health = engine_data_health(id, home)
        rows[id] = {
            "data_snapshot": snap.get(id, {}).get("data", {}), "data_health": health,
            "display_name": ENGINE_NAMES.get(id, id), "dynamic": bool(e.target), "id": id,
            "installed": installed, "acceptance": release_acceptance(id, installed),
            "supported_version": REGISTRY[id].version if id not in ACCEPTED_RELEASES else ACCEPTED_RELEASES[id],
            "latest": latest, "update_available": update, "repo": e.repo, "license": e.license,
            "kind": e.kind, "data": list(e.data), "active": bool(p),
            "managed_version": read_json(p / "manifest.json", {}) if p else None,
            "event": events.get(id, {}),
            "rollback": (home / "managed" / id / "previous.json").exists(),
            "data_rollback": (home / "managed" / id / "data-previous.json").exists(),
            "asset": remote.get("asset"), "note": remote.get("note", ""),
        }
    return {
        "engines": rows, "auto_check": settings.get("auto_check", False),
        "checked_at": catalog.get("checked_at"),
        "check": check or {"status": "never", "detail": "Henüz kontrol edilmedi", "at": None},
        "available": sum(x["update_available"] for x in rows.values()), "busy": is_busy(home),
    }


def data_snapshot(home=HOME):
    home = Path(home)
    result = {}
    for id, e in REGISTRY.items():
        item = {"version": engine_version(id, home), "data": {}}
        for rel in e.data:
            p = data_path(id, rel, home)
            if id == "trivy":
                for name in ("db", "java-db", "policy"):
                    meta = p / name / "metadata.json"
                    item["data"][name] = read_json(meta, {}) if meta.exists() else {"status": "not_available"}
            elif id == "pip_audit":
                mf = p / "manifest.json"
                item["data"][rel] = {"sha256": digest(mf), "entries": len(read_json(mf, {}).get("entries", {}))} if mf.is_file() else {"status": "not_available"}
            elif id in {"osv", "retire"}:
                if id == "retire" and active_generation(id, home):
                    p = active_generation(id, home)
                meta = read_json(p / ("database-manifest.json" if id == "retire" else "manifest.json"), {"status": "not_available"})
                if id == "osv" and isinstance(meta, list):
                    for row in meta:
                        item["data"]["OSV " + str(row.get("ecosystem", "?"))] = row
                else:
                    item["data"][rel] = meta
            else:
                files = sorted(x for x in p.glob("*.yaml") if x.is_file())
                item["data"][rel] = {
                    "sha256": hashlib.sha256("".join(x.name + ":" + digest(x) for x in files).encode()).hexdigest() if files else None,
                    "files": len(files),
                }
        if id == "sslyze" and active_generation(id, home):
            gen = active_generation(id, home)
            stores = [
                gen / "venv/lib/python3.12/site-packages/sslyze/plugins/certificate_info/trust_stores",
                gen / "venv/Lib/site-packages/sslyze/plugins/certificate_info/trust_stores",
                gen / "venv/lib/site-packages/sslyze/plugins/certificate_info/trust_stores",
            ]
            store = next((s for s in stores if s.is_dir()), stores[0])
            pem = sorted(store.rglob("*.pem"))
            item["data"]["bundled CA stores"] = {
                "sha256": hashlib.sha256("".join(x.name + ":" + digest(x) for x in pem).encode()).hexdigest() if pem else None,
                "files": len(pem),
            }
        if id == "checkov":
            item["data"]["bundled policies"] = {"status": item["version"] if engine_path(id, home).is_file() else "not_available"}
        if id == "cppcheck":
            item["data"]["bundled cfg"] = {"status": item["version"] if engine_path(id, home).is_file() else "not_available"}
        try:
            from .data_health import engine_data_health
            item["health"] = engine_data_health(id, home)
        except Exception:
            item["health"] = {"status": "unverifiable"}
        result[id] = item
    return result


class Manager:
    def __init__(self, home=HOME):
        self.home = Path(home)

    def state(self):
        return engine_state(self.home)

    def event(self, id, stage, detail=""):
        path = self.home / "managed" / "events.json"
        s = read_json(path, {})
        s[id] = {"stage": stage, "detail": str(detail)[:350], "at": now()}
        atomic_json(path, s)

    def set_auto(self, value):
        atomic_json(self.home / "managed" / "settings.json", {"auto_check": bool(value)})

    def record_check(self, status, detail, update_count=0):
        if status not in {"checked", "unavailable"}:
            raise ValueError("Invalid check status")
        atomic_json(self.home / "managed" / "check.json", {"status": status, "detail": str(detail)[:350], "updates": int(update_count), "at": now()})
        return read_json(self.home / "managed" / "check.json", {})

    def _activate(self, id, generation):
        directory = self.home / "managed" / id
        active = directory / "active"
        previous = active_generation(id, self.home)
        atomic_json(directory / "previous.json", {"generation": previous.name if previous else None})
        if IS_WINDOWS:
            version = read_json(generation / "manifest.json", {}).get("version")
            platform_support.write_pointer(directory, "active.json", generation.name, version=version, activated_at=now())
            return
        temp = directory / (".next-" + uuid.uuid4().hex)
        temp.symlink_to(generation.name)
        os.replace(temp, active)

    def _activate_data(self, id, generation):
        directory = self.home / "managed" / id
        version = read_json(generation / "manifest.json", {}).get("version")
        if IS_WINDOWS:
            active_data = platform_support.pointer_generation(directory, "data-active.json")
            previous = active_data.name if active_data else None
            atomic_json(directory / "data-previous.json", {"generation": previous})
            platform_support.write_pointer(directory, "data-active.json", generation.name, version=version, activated_at=now())
        else:
            pointer = directory / "data-active"
            previous = pointer.resolve().name if pointer.is_symlink() else None
            atomic_json(directory / "data-previous.json", {"generation": previous})
            temp = directory / (".next-data-" + uuid.uuid4().hex)
            temp.symlink_to(generation.name)
            os.replace(temp, pointer)

    def rollback(self, id):
        if id not in REGISTRY:
            raise ValueError("Unknown engine")
        with operation_lock(self.home):
            directory = self.home / "managed" / id
            prev = directory / "previous.json"
            if not prev.exists():
                raise ValueError("No previous version")
            old = read_json(prev, {}).get("generation")
            active = active_generation(id, self.home)
            if old is None:
                if IS_WINDOWS:
                    (directory / "active.json").unlink(missing_ok=True)
                else:
                    (directory / "active").unlink(missing_ok=True)
            else:
                if not isinstance(old, str):
                    raise ValueError("Previous generation unavailable")
                target = directory / safe_rel(old)
                if target.parent != directory or not (target / "manifest.json").is_file():
                    raise ValueError("Previous generation unavailable")
                manifest = read_json(target / "manifest.json", {})
                if _validate_engine_manifest(manifest, id) is None:
                    raise ValueError("Previous generation manifest invalid")
                entry = target / safe_rel(manifest["entry"])
                if not entry.is_file():
                    raise ValueError("Previous executable unavailable")
                if manifest.get("binary_sha256") and digest(entry) != manifest["binary_sha256"]:
                    raise ValueError("Previous binary integrity mismatch")
                if IS_WINDOWS:
                    platform_support.write_pointer(directory, "active.json", old, version=manifest.get("version"), activated_at=now())
                else:
                    temp = directory / (".next-" + uuid.uuid4().hex)
                    temp.symlink_to(old)
                    os.replace(temp, directory / "active")
            atomic_json(prev, {"generation": active.name if active else None})
            self.event(id, "ROLLED_BACK")
            return {"version": engine_version(id, self.home)}

    def _native_candidates(self, e):
        name = Path(e.executable).name
        return [_native_exe_name(name)]

    def install_native(self, id, archive, expected_version, expected_sha, reserved=False):
        """Accept only an independently trusted upstream archive digest."""
        e = REGISTRY.get(id)
        if not e or e.kind != "native":
            raise ValueError("Native update is not supported for this engine")
        if not version_tuple(expected_version) or not _valid_sha(expected_sha):
            raise ValueError("Invalid version or verified SHA-256")
        archive = Path(archive)
        directory = self.home / "managed" / id
        directory.mkdir(parents=True, exist_ok=True)
        with (nullcontext() if reserved else operation_lock(self.home)):
            self.event(id, "VERIFYING")
            generation = None
            try:
                if digest(archive) != expected_sha:
                    raise ValueError("SHA-256 mismatch")
                if shutil.disk_usage(directory).free < 5 * 1024 ** 3:
                    raise ValueError("Insufficient disk reserve")
                generation = directory / (expected_version.lstrip("v") + "-" + uuid.uuid4().hex[:10])
                generation.mkdir(mode=0o700)
                name = _native_exe_name(e.executable)
                dest = generation / name
                self.event(id, "STAGING")
                if zipfile.is_zipfile(archive):
                    with zipfile.ZipFile(archive) as z:
                        members = z.infolist()
                        if len(members) > 10000:
                            raise ValueError("Archive limit exceeded")
                        matches, seen, total = [], set(), 0
                        for i in members:
                            relative = safe_rel(i.filename)
                            key = _member_key(relative)
                            if key in seen:
                                raise ValueError("Duplicate archive path")
                            seen.add(key)
                            if stat.S_IFMT(i.external_attr >> 16) not in (0, stat.S_IFDIR, stat.S_IFREG):
                                raise ValueError("Archive special file")
                            if i.file_size > 500 * 1024 ** 2 or (total := total + i.file_size) > 2 * 1024 ** 3:
                                raise ValueError("Archive limit exceeded")
                            if relative.name == name and not i.is_dir():
                                matches.append(i)
                        if len(matches) != 1 or matches[0].file_size > 500 * 1024 ** 2:
                            raise ValueError("Unexpected executable")
                        with z.open(matches[0]) as inp, dest.open("xb") as out:
                            shutil.copyfileobj(inp, out, 1024 * 1024)
                elif tarfile.is_tarfile(archive):
                    with tarfile.open(archive, "r:*") as t:
                        members = t.getmembers()
                        if len(members) > 10000:
                            raise ValueError("Archive limit exceeded")
                        matches, seen, total = [], set(), 0
                        for i in members:
                            relative = safe_rel(i.name)
                            key = _member_key(relative)
                            if key in seen:
                                raise ValueError("Duplicate archive path")
                            seen.add(key)
                            if i.issym() or i.islnk() or not (i.isfile() or i.isdir()):
                                raise ValueError("Archive special file")
                            if i.size > 500 * 1024 ** 2 or (total := total + i.size) > 2 * 1024 ** 3:
                                raise ValueError("Archive limit exceeded")
                            if relative.name == name and i.isfile():
                                matches.append(i)
                        if len(matches) != 1 or matches[0].size > 500 * 1024 ** 2:
                            raise ValueError("Unexpected executable")
                        with t.extractfile(matches[0]) as inp, dest.open("xb") as out:
                            shutil.copyfileobj(inp, out, 1024 * 1024)
                else:
                    size = archive.stat().st_size
                    if size > 500 * 1024 ** 2:
                        raise ValueError("Binary size limit")
                    with open(archive, "rb") as f:
                        magic = f.read(4)
                    if IS_WINDOWS:
                        if magic[:2] != b"MZ":
                            raise ValueError("Expected verified Windows PE executable")
                    elif magic != bytes([127]) + b"ELF":
                        raise ValueError("Expected verified Linux ELF")
                    shutil.copyfile(archive, dest)
                dest.chmod(0o700)
                self.event(id, "COMPATIBILITY")
                version_arguments = {
                    "gitleaks": "version", "trivy": "--version", "nuclei": "-version", "osv": "--version",
                    "syft": "version", "zizmor": "--version", "hadolint": "--version", "shellcheck": "--version",
                    "gosec": "-version", "actionlint": "-version", "cppcheck": "--version",
                    "foxguard": "--version",
                }
                version_arg = version_arguments.get(id)
                if not version_arg:
                    raise ValueError("No native smoke recipe for this engine")
                proc = _run([str(dest), version_arg], generation, timeout=20)
                if proc.returncode or not re.search(r"(?<![0-9.])" + re.escape(expected_version.lstrip("v")) + r"(?![0-9.])", proc.stdout + proc.stderr):
                    raise ValueError("Engine version mismatch")
                if id == "gitleaks":
                    fixture = generation / "fixture"
                    fixture.mkdir()
                    (fixture / "safe.txt").write_text("hello", encoding="utf-8")
                    result = _run([str(dest), "detect", "--no-git", "--source", str(fixture), "--redact", "--report-format", "json", "--report-path", str(generation / "smoke.json")], generation, timeout=30)
                    if result.returncode != 0:
                        raise ValueError("Offline smoke failed")
                    shutil.rmtree(fixture)
                    (generation / "smoke.json").unlink(missing_ok=True)
                elif id == "nuclei":
                    proc = _run([str(dest), "-validate", "-duc", "-ni", "-t", str(data_path(id, "nuclei-templates-safe", self.home))], generation, timeout=60)
                    if proc.returncode:
                        raise ValueError("Safe template validation failed")
                elif id == "trivy":
                    cache = data_path(id, "db/trivy", self.home)
                    if (cache / "db/metadata.json").exists() or (cache / "db/trivy.db").exists():
                        meta = read_json(cache / "db/metadata.json", {})
                        if meta.get("Version") != 2:
                            raise ValueError("Expected Trivy DB schema 2; manual acceptance required")
                        fixture = generation / "fixture"
                        fixture.mkdir()
                        (fixture / "safe.txt").write_text("hello", encoding="utf-8")
                        cmd = [str(dest), "--cache-dir", str(cache), "fs", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--scanners", "vuln,misconfig", "--format", "json", str(fixture)]
                        proc = _run(cmd, generation, timeout=90, extra_env={"TRIVY_DISABLE_TELEMETRY": "true"})
                        if proc.returncode:
                            raise ValueError("Offline DB smoke failed")
                        json.loads(proc.stdout)
                        shutil.rmtree(fixture)
                atomic_json(generation / "manifest.json", {
                    "id": id, "version": expected_version.lstrip("v"), "entry": name,
                    "archive_sha256": expected_sha, "binary_sha256": digest(dest), "verified_at": now(),
                })
                self._activate(id, generation)
                self.event(id, "READY")
                return {"version": engine_version(id, self.home)}
            except Exception as exc:
                self.event(id, "FAILED", exc)
                if generation and generation.exists() and active_generation(id, self.home) != generation:
                    shutil.rmtree(generation, ignore_errors=True)
                raise

    def import_prepared(self, id, archive, expected_sha):
        """Manually approved offline package, with digest obtained independently."""
        if id not in REGISTRY or not _valid_sha(expected_sha):
            raise ValueError("Invalid approved digest")
        e = REGISTRY[id]
        archive = Path(archive)
        with operation_lock(self.home):
            self.event(id, "VERIFYING")
            if digest(archive) != expected_sha:
                self.event(id, "FAILED", "SHA-256 mismatch")
                raise ValueError("SHA-256 mismatch")
            if shutil.disk_usage(self.home).free < 5 * 1024 ** 3:
                raise ValueError("Insufficient disk reserve")
            directory = self.home / "managed" / id
            directory.mkdir(parents=True, exist_ok=True)
            generation = directory / ("prepared-" + uuid.uuid4().hex)
            generation.mkdir(mode=0o700)
            try:
                self.event(id, "STAGING")
                read_archive(archive, generation)
                manifest_path = generation / "manifest.json"
                if not manifest_path.is_file():
                    raise ValueError("Missing manifest.json")
                mf = read_json(manifest_path, None)
                version = _validate_engine_manifest(mf, id)
                if e.kind == "java":
                    zap = generation / "payload"
                    jars = sorted(zap.glob("zap-*.jar"))
                    if not jars:
                        raise ValueError("Invalid ZAP installation")
                    j = jars[0]
                    if IS_WINDOWS:
                        java = _java_runtime(self.home)
                        if not java:
                            raise ValueError("Approved Java runtime missing")
                        proc = _run([str(java), "-jar", str(j), "-cmd", "-version", "-config", "autoupdate.checkOnStart=false"], generation, timeout=60)
                        if proc.returncode or version.lstrip("v") not in proc.stdout + proc.stderr:
                            raise ValueError("ZAP version/Java compatibility failed")
                        bat = zap / "zap.bat"
                        entry_rel = bat.relative_to(generation).as_posix() if bat.is_file() else j.relative_to(generation).as_posix()
                    else:
                        if not (zap / "zap.sh").is_file():
                            raise ValueError("Invalid ZAP installation")
                        java = _java_runtime(self.home)
                        if not java:
                            raise ValueError("Approved Java runtime missing")
                        proc = _run([str(java), "-jar", str(j), "-cmd", "-version", "-config", "autoupdate.checkOnStart=false"], generation, timeout=60)
                        if proc.returncode or version.lstrip("v") not in proc.stdout + proc.stderr:
                            raise ValueError("ZAP version/Java compatibility failed")
                        (zap / "zap.sh").chmod(0o700)
                        entry_rel = "payload"
                    atomic_json(generation / "manifest.json", {
                        "id": id, "version": version.lstrip("v"), "entry": entry_rel,
                        "package_sha256": expected_sha, "verified_at": now(),
                    })
                    self._activate(id, generation)
                    self.event(id, "READY")
                    return {"version": engine_version(id, self.home)}
                if id == "cppcheck" and e.kind == "prepared":
                    candidates = ["cppcheck.exe", "cppcheck"] if IS_WINDOWS else ["cppcheck"]
                    entry = next((generation / c for c in candidates if (generation / c).is_file()), None)
                    if entry is None:
                        raise ValueError("Missing cppcheck executable")
                    if not IS_WINDOWS:
                        entry.chmod(0o700)
                    if not (generation / "share/cfg/std.cfg").is_file():
                        raise ValueError("Missing Cppcheck standard library definitions")
                    v = _run([str(entry), "--version"], generation, timeout=20)
                    if v.returncode or version not in v.stdout + v.stderr:
                        raise ValueError("Cppcheck version mismatch")
                    atomic_json(generation / "manifest.json", {
                        "id": id, "version": version, "entry": entry.relative_to(generation).as_posix(),
                        "binary_sha256": digest(entry), "package_sha256": expected_sha, "verified_at": now(),
                    })
                    self._activate(id, generation)
                    self.event(id, "READY")
                    return {"version": engine_version(id, self.home)}
                if e.kind == "node":
                    if id != "retire":
                        raise ValueError("Unapproved Node engine")
                    entry = generation / "node_modules/retire/lib/cli.js"
                    db = generation / "jsrepository.json"
                    dm = read_json(generation / "database-manifest.json", None)
                    if not entry.is_file() or not db.is_file() or not isinstance(dm, dict) or not _valid_sha(dm.get("sha256")) or digest(db) != dm.get("sha256"):
                        raise ValueError("Invalid Retire database")
                    if not isinstance(json.loads(db.read_text(encoding="utf-8")), dict):
                        raise ValueError("Invalid Retire database")
                    node = _node_runtime(self.home)
                    if not node:
                        raise ValueError("Approved Node runtime missing")
                    v = _run([str(node), str(entry), "--version"], generation, timeout=30)
                    if v.returncode or version not in v.stdout + v.stderr:
                        raise ValueError("Node/version mismatch")
                    atomic_json(generation / "manifest.json", {
                        "id": id, "version": version, "entry": entry.relative_to(generation).as_posix(),
                        "cli": entry.relative_to(generation).as_posix(), "database": "jsrepository.json",
                        "package_sha256": expected_sha, "verified_at": now(),
                    })
                    self._activate(id, generation)
                    self.event(id, "READY")
                    return {"version": engine_version(id, self.home)}
                if e.kind != "python":
                    raise ValueError("Use official native update archive or approved engine-specific recipe")
                lock = generation / "requirements.lock"
                if not lock.is_file():
                    raise ValueError("Missing wheelhouse requirements.lock")
                lines = [l.strip() for l in lock.read_text(encoding="utf-8").splitlines() if l.strip()]
                rex = r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+(?: --hash=sha256:[a-f0-9]{64})+"
                if not lines or any(not re.fullmatch(rex, x) for x in lines):
                    raise ValueError("Invalid wheelhouse lock")
                package = {"semgrep": "semgrep", "bandit": "bandit", "pip_audit": "pip-audit", "wapiti": "wapiti3", "checkov": "checkov", "sslyze": "sslyze", "flawfinder": "flawfinder"}.get(id)
                if not package:
                    raise ValueError("No approved Python package mapping")
                if not any(x.lower().replace("_", "-").startswith(package + "==" + version.lstrip("v") + " ") for x in lines):
                    raise ValueError("Package version mismatch")
                venv = generation / "venv"
                self.event(id, "COMPATIBILITY")
                pip_wheels = list((generation / "wheelhouse").glob("pip-*.whl"))
                if len(pip_wheels) != 1:
                    raise ValueError("Exactly one pinned pip bootstrap wheel required (no host package changes)")
                pip_wheel = pip_wheels[0]
                pip_hash = digest(pip_wheel)
                if not any(x.startswith("pip==") and "--hash=sha256:" + pip_hash in x.split() for x in lines):
                    raise ValueError("Bootstrap pip wheel hash missing")
                base_python = _engine_venv_base()
                venv_proc = subprocess.run([str(base_python), "-m", "venv", "--without-pip", str(venv)], capture_output=True, text=True, timeout=180)
                if venv_proc.returncode:
                    raise ValueError("Engine venv creation failed: " + (venv_proc.stderr or venv_proc.stdout)[-200:])
                venv_python = _venv_python(venv)
                pip_proc = _run(
                    [str(venv_python), "-m", "pip", "install", "--no-index", "--only-binary=:all:", "--require-hashes", "--find-links", str(generation / "wheelhouse"), "-r", str(lock)],
                    generation, timeout=300,
                    extra_env={"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_CONFIG_FILE": os.devnull, "PYTHONPATH": str(pip_wheel)},
                )
                if pip_proc.returncode:
                    raise ValueError("Engine pip install failed: " + (pip_proc.stderr or pip_proc.stdout)[-200:])
                entry = _venv_entry(venv, e.executable)
                if not entry.is_file():
                    raise ValueError("Engine entry point missing after install")
                version_cmd = [str(venv_python), "-c", "from importlib.metadata import version;print(version('sslyze'))"] if id == "sslyze" else [str(entry), "--version"]
                proc = _run(version_cmd, generation, timeout=30, extra_env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
                if proc.returncode or version.lstrip("v") not in proc.stdout + proc.stderr:
                    raise ValueError("Version mismatch")
                fixture = generation / "fixture"
                fixture.mkdir()
                (fixture / "safe.py").write_text("x=1", encoding="utf-8")
                env_extra = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
                if id == "semgrep":
                    rules = sorted(data_path(id, "rules/semgrep", self.home).glob("*.yaml"))
                    if not rules:
                        check_rule = fixture / "bootstrap.yaml"
                        check_rule.write_text("rules:\n- id: rc-bootstrap\n  languages: [python]\n  message: local install check\n  severity: INFO\n  pattern: pass\n", encoding="utf-8")
                        rules = [check_rule]
                    argv = [str(entry), "scan", "--metrics=off", "--disable-version-check", "--json", "--no-git-ignore"]
                    for rule in rules:
                        argv.extend(["--config", str(rule)])
                    check = _run(argv + [str(fixture)], generation, timeout=180, extra_env=env_extra)
                    if check.returncode or any(str(x.get("level", "")).lower() == "error" for x in json.loads(check.stdout).get("errors", [])):
                        raise ValueError("Existing rule pack compatibility failed")
                elif id == "bandit":
                    check = _run([str(entry), "-q", "-f", "json", str(fixture / "safe.py")], generation, timeout=30, extra_env=env_extra)
                    if check.returncode:
                        raise ValueError("Bandit offline fixture failed")
                    json.loads(check.stdout)
                else:
                    check = _run([str(entry), "--help"], generation, timeout=30, extra_env=env_extra)
                    if check.returncode:
                        raise ValueError("CLI compatibility failed")
                shutil.rmtree(fixture)
                atomic_json(generation / "manifest.json", {
                    "id": id, "version": version.lstrip("v"), "entry": entry.relative_to(generation).as_posix(),
                    "package_sha256": expected_sha, "verified_at": now(),
                })
                self._activate(id, generation)
                self.event(id, "READY")
                return {"version": engine_version(id, self.home)}
            except Exception as exc:
                self.event(id, "FAILED", exc)
                if generation.exists() and active_generation(id, self.home) != generation:
                    shutil.rmtree(generation, ignore_errors=True)
                raise

    def import_data(self, id, archive, expected_sha):
        if id not in {"semgrep", "trivy", "nuclei", "osv", "pip_audit"}:
            raise ValueError("No approved data update recipe")
        if not _valid_sha(expected_sha):
            raise ValueError("Verified digest required")
        archive = Path(archive)
        with operation_lock(self.home):
            self.event(id, "VERIFYING_DATA")
            if digest(archive) != expected_sha:
                raise ValueError("SHA-256 mismatch")
            if shutil.disk_usage(self.home).free < 5 * 1024 ** 3:
                raise ValueError("Insufficient disk reserve")
            d = self.home / "managed" / id
            d.mkdir(parents=True, exist_ok=True)
            g = d / ("data-" + uuid.uuid4().hex)
            g.mkdir(mode=0o700)
            try:
                if id == "pip_audit":
                    read_archive(archive, g, max_members=516, max_bytes=65 * 1024 ** 2)
                else:
                    read_archive(archive, g)
                if not (g / "manifest.json").is_file():
                    raise ValueError("Missing data manifest.json")
                mf = _validate_data_manifest(read_json(g / "manifest.json", None), id)
                payload = g / "payload"
                if not payload.is_dir():
                    raise ValueError("Missing data payload")
                if id == "pip_audit":
                    validator = Path(__file__).with_name("adapters") / "pip_audit_offline.py"
                    runtime = _entry_python(engine_path(id, self.home))
                    if not runtime.is_file():
                        raise ValueError("pip-audit runtime missing")
                    result = _run([str(runtime), "-I"] + (["-X", "utf8"] if IS_WINDOWS else []) + [str(validator), "--validate", str(payload)], g, timeout=45)
                    if result.returncode:
                        raise ValueError("Offline PyPI snapshot did not validate")
                elif id == "semgrep":
                    names = {p.name for p in payload.iterdir()}
                    allowed = {x + ".yaml" for x in ("python", "django", "javascript", "typescript", "golang", "java", "php", "ruby", "csharp", "dockerfile", "terraform", "kotlin", "rust")}
                    if names != allowed:
                        raise ValueError("Exact 13 rule packs required")
                    fixture = g / "fixture"
                    fixture.mkdir()
                    (fixture / "safe.py").write_text("x=1", encoding="utf-8")
                    cmd = [str(engine_path(id, self.home)), "scan", "--metrics=off", "--disable-version-check", "--json", "--no-git-ignore"]
                    for f in sorted(payload.glob("*.yaml")):
                        cmd.extend(["--config", str(f)])
                    result = _run(cmd + [str(fixture)], g, timeout=180, extra_env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
                    if result.returncode or any(str(x.get("level", "")).lower() == "error" for x in json.loads(result.stdout).get("errors", [])):
                        raise ValueError("Semgrep rule compatibility failed")
                    shutil.rmtree(fixture)
                elif id == "osv":
                    manifest = read_json(payload / "manifest.json", [])
                    if not isinstance(manifest, list) or not manifest:
                        raise ValueError("OSV data manifest required")
                    for row in manifest:
                        if not isinstance(row, dict):
                            raise ValueError("OSV data manifest required")
                        ecosystem = row.get("ecosystem")
                        if not isinstance(ecosystem, str) or not re.fullmatch(r"[A-Za-z0-9_. -]{1,60}", ecosystem) or ".." in ecosystem:
                            raise ValueError("Invalid ecosystem")
                        f = payload / "osv-scalibr" / ecosystem / "all.zip"
                        if not f.is_file() or digest(f) != row.get("sha256") or not zipfile.is_zipfile(f):
                            raise ValueError("OSV DB hash or archive mismatch")
                    fixture = g / "fixture"
                    fixture.mkdir()
                    (fixture / "requirements.txt").write_text("Django==2.2.0\n", encoding="utf-8")
                    cmd = [str(engine_path(id, self.home)), "scan", "source", "--offline", "--no-resolve", "--format", "json", str(fixture)]
                    result = _run(cmd, g, timeout=120, extra_env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(payload)})
                    if result.returncode not in (0, 1):
                        raise ValueError("OSV offline database smoke failed")
                    json.loads(result.stdout)
                    shutil.rmtree(fixture)
                elif id == "nuclei":
                    old_names = {p.name for p in data_path(id, "nuclei-templates-safe", self.home).glob("*.yaml")}
                    if {p.name for p in payload.iterdir()} != old_names or not old_names:
                        raise ValueError("Only the already-approved template subset can be imported")
                    reviewed = read_json(self.home / "managed/nuclei/reviewed-template-hashes.json", {})
                    for f in payload.glob("*.yaml"):
                        old = data_path(id, "nuclei-templates-safe", self.home) / f.name
                        if digest(f) != digest(old) and reviewed.get(f.name) != digest(f):
                            raise ValueError("Changed Nuclei template requires separate safety review")
                    result = _run([str(engine_path(id, self.home)), "-duc", "-ni", "-validate", "-t", str(payload)], g, timeout=60)
                    if result.returncode:
                        raise ValueError("Safe Nuclei template validation failed")
                else:
                    meta = read_json(payload / "db/metadata.json", {})
                    if meta.get("Version") != 2 or not (payload / "db/trivy.db").is_file():
                        raise ValueError("Trivy CVE DB schema invalid")
                    fixture = g / "fixture"
                    fixture.mkdir()
                    (fixture / "safe.txt").write_text("hello", encoding="utf-8")
                    cmd = [str(engine_path(id, self.home)), "--cache-dir", str(payload), "fs", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--scanners", "vuln,misconfig", "--format", "json", str(fixture)]
                    result = _run(cmd, g, timeout=120, extra_env={"TRIVY_DISABLE_TELEMETRY": "true"})
                    if result.returncode:
                        raise ValueError("Offline Trivy data compatibility failed")
                    json.loads(result.stdout)
                    shutil.rmtree(fixture)
                atomic_json(g / "manifest.json", {
                    "id": id, "kind": "data", "version": mf.get("version", "unknown"),
                    "sha256": expected_sha, "verified_at": now(),
                })
                self._activate_data(id, g)
                self.event(id, "DATA_READY")
                return {"status": "READY"}
            except Exception as exc:
                active = platform_support.pointer_generation(d, "data-active.json") if IS_WINDOWS else (d / "data-active" if (d / "data-active").is_symlink() else None)
                if active is not None and active.resolve() == g.resolve():
                    return {"status": "READY", "warning": "Update completed; event log could not be written"}
                shutil.rmtree(g, ignore_errors=True)
                self.event(id, "FAILED", exc)
                raise

    def rollback_data(self, id):
        if id not in {"semgrep", "trivy", "nuclei", "osv", "pip_audit"}:
            raise ValueError("No approved data rollback recipe")
        with operation_lock(self.home):
            d = self.home / "managed" / id
            prev = d / "data-previous.json"
            pointer = d / "data-active"
            if not prev.exists():
                raise ValueError("No previous data")
            old = read_json(prev, {}).get("generation")
            active_data = platform_support.pointer_generation(d, "data-active.json") if IS_WINDOWS else None
            current = active_data.name if active_data else (pointer.resolve().name if pointer.is_symlink() else None)
            if old is None:
                if IS_WINDOWS:
                    (d / "data-active.json").unlink(missing_ok=True)
                else:
                    pointer.unlink(missing_ok=True)
            else:
                if not isinstance(old, str):
                    raise ValueError("Previous data unavailable")
                dest = d / safe_rel(old)
                if dest.parent != d or not (dest / "manifest.json").is_file():
                    raise ValueError("Previous data unavailable")
                manifest = _validate_data_manifest(read_json(dest / "manifest.json", None), id)
                if IS_WINDOWS:
                    platform_support.write_pointer(d, "data-active.json", old, version=manifest.get("version"), activated_at=now())
                else:
                    temp = d / (".next-" + uuid.uuid4().hex)
                    temp.symlink_to(old)
                    os.replace(temp, pointer)
            atomic_json(prev, {"generation": current})
            self.event(id, "DATA_ROLLED_BACK")
            return {"status": "READY"}

    def _trivy_download(self, trivy_bin, payload, generation, timeout):
        proc = _run(
            [str(trivy_bin), "image", "--download-db-only", "--cache-dir", str(payload),
             "--skip-java-db-update", "--no-progress", "--timeout", f"{max(1, int(timeout // 60))}m"],
            generation, timeout=timeout, extra_env={"TRIVY_DISABLE_TELEMETRY": "true"},
        )
        if proc.returncode:
            detail = (proc.stderr or proc.stdout or "trivy download failed").strip().splitlines()
            raise ValueError("Trivy DB download failed: " + (detail[-1] if detail else "unknown error")[:200])

    def refresh_trivy_db(self, timeout=300):
        """Explicit user/API-triggered online Trivy DB refresh with atomic rollback-able switch."""
        with operation_lock(self.home):
            self.event("trivy", "VERIFYING_DATA")
            d = self.home / "managed" / "trivy"
            d.mkdir(parents=True, exist_ok=True)
            g = d / ("data-" + uuid.uuid4().hex)
            g.mkdir(mode=0o700)
            try:
                trivy_bin = engine_path("trivy", self.home)
                if not trivy_bin.is_file():
                    raise ValueError("Trivy engine binary missing")
                if shutil.disk_usage(self.home).free < 5 * 1024 ** 3:
                    raise ValueError("Insufficient disk reserve")
                payload = g / "payload"
                payload.mkdir(parents=True, exist_ok=True)
                self._trivy_download(trivy_bin, payload, g, timeout)
                meta_path = payload / "db/metadata.json"
                db_path = payload / "db/trivy.db"
                if not db_path.is_file():
                    raise ValueError("Downloaded Trivy DB file missing")
                meta = read_json(meta_path, {})
                if not isinstance(meta, dict) or meta.get("Version") != 2:
                    raise ValueError("Downloaded Trivy DB schema invalid")
                manifest = {
                    "id": "trivy", "kind": "data", "version": str(meta.get("Version")),
                    "sha256": digest(db_path), "database_updated_at": meta.get("UpdatedAt"),
                    "database_next_update": meta.get("NextUpdate"), "source": "trivy image --download-db-only",
                    "verified_at": now(),
                }
                atomic_json(g / "manifest.json", manifest)
                self._activate_data("trivy", g)
                self.event("trivy", "DATA_READY")
                return {"status": "READY", "updated_at": meta.get("UpdatedAt"), "next_update": meta.get("NextUpdate")}
            except Exception as exc:
                active = platform_support.pointer_generation(d, "data-active.json") if IS_WINDOWS else (d / "data-active" if (d / "data-active").is_symlink() else None)
                if active is not None and active.resolve() == g.resolve():
                    return {"status": "READY", "warning": "Refresh completed; event log could not be written"}
                shutil.rmtree(g, ignore_errors=True)
                self.event("trivy", "FAILED", exc)
                raise
