"""Small, dependency-free platform adapter for Windows-native operation.

Only core application concerns live here: user data locations, cross-platform
file locking, link/junction detection, Windows-safe path segments, resource
availability for parallel static scans, and subprocess creation flags.
Engine-specific packaging and process-tree management belong to later stages.
"""
from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

IS_WINDOWS = os.name == "nt"

USER_DIRECTORIES = (
    "data",
    "reports",
    "workspaces",
    "engines",
    "runtimes",
    "security-data",
    "logs",
    "temp",
)

_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_WINDOWS_INVALID_CHARS = set('<>:"/\\|?*')


def _env_path(env: dict[str, str], name: str) -> Path | None:
    value = env.get(name)
    if value and value.strip():
        return Path(os.path.expandvars(os.path.expanduser(value))).resolve()
    return None


def default_data_root(platform_name: str | None = None, env: dict[str, str] | None = None) -> Path:
    """Return the per-user application data root for the given platform."""
    env = os.environ if env is None else env
    platform_name = os.name if platform_name is None else platform_name
    if platform_name == "nt":
        local = env.get("LOCALAPPDATA")
        if not local:
            profile = env.get("USERPROFILE") or str(Path.home())
            local = str(Path(profile) / "AppData" / "Local")
        return Path(local) / "SecureOrNot"
    xdg = env.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path(env.get("HOME") or str(Path.home())) / ".local" / "share"
    return base / "security-scanner"


def is_frozen_app() -> bool:
    """True for the PyInstaller desktop build."""
    return bool(getattr(sys, "frozen", False))


def app_root() -> Path:
    """Read-only application/runtime root (install directory for frozen builds)."""
    override = _env_path(os.environ, "SECUREORNOT_APP_ROOT")
    if override is not None:
        return override
    if is_frozen_app():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[3]


def seed_root() -> Path:
    """Bundled first-run engine/security-data seed inside the application root."""
    return app_root() / "seed"


def data_root() -> Path:
    """Mutable user data root (SQLite DB, settings, reports, workspaces, logs)."""
    sec = _env_path(os.environ, "SECUREORNOT_DATA_DIR")
    if sec is not None:
        return sec
    override = _env_path(os.environ, "SECURITY_SCANNER_HOME")
    return override if override is not None else default_data_root()


def default_engines_root(platform_name: str | None = None, env: dict[str, str] | None = None) -> Path:
    """Default engine directory. On Windows engines live under the user data root."""
    env = os.environ if env is None else env
    platform_name = os.name if platform_name is None else platform_name
    if platform_name == "nt":
        override = _env_path(env, "SECURITY_SCANNER_HOME")
        root = override if override is not None else default_data_root(platform_name, env)
        return root / "engines"
    return default_data_root(platform_name, env)


def engines_root() -> Path:
    override = _env_path(os.environ, "SCANNER_HOME")
    if override is not None:
        return override
    if is_frozen_app() or _env_path(os.environ, "SECUREORNOT_DATA_DIR") is not None:
        return data_root() / "engines"
    return default_engines_root()


def security_data_root() -> Path:
    """Verified security data (Trivy DB, OSV snapshots, ...) kept apart from binaries."""
    override = _env_path(os.environ, "SECURITY_SCANNER_SECURITY_DATA")
    if override is not None:
        return override
    base = data_root() / "security-data"
    if is_frozen_app():
        try:
            has_entries = base.is_dir() and any(base.iterdir())
        except OSError:
            has_entries = False
        if not has_entries:
            seed = seed_root() / "security-data"
            if seed.is_dir() and any(seed.iterdir()):
                return seed
    return base


def runtime_dir(name: str) -> Path:
    """Private runtime directory (node, jre, pdf, ...): env override, app root runtime/, else user runtimes/."""
    override = _env_path(os.environ, "SECURITY_SCANNER_" + name.upper().replace("-", "_") + "_RUNTIME")
    if override is not None:
        return override
    app_candidate = app_root() / "runtime" / name
    if app_candidate.is_dir():
        return app_candidate
    return data_root() / "runtimes" / name


def to_long_path(path: str | Path) -> str:
    """Return an extended-length Windows path (\\\\?\\ prefix) for local filesystem access."""
    text = os.fspath(path)
    if not IS_WINDOWS or text.startswith("\\\\?\\"):
        return text
    text = os.path.abspath(text)
    if text.startswith("\\\\"):
        return "\\\\?\\UNC\\" + text[2:]
    return "\\\\?\\" + text


def strip_long_path(path: str | Path) -> str:
    """Remove a Windows extended-length prefix for display, storage and matching."""
    text = os.fspath(path)
    if text.startswith("\\\\?\\UNC\\"):
        return "\\\\" + text[8:]
    if text.startswith("\\\\?\\"):
        return text[4:]
    if text.startswith("//?/UNC/"):
        return "//" + text[8:]
    if text.startswith("//?/"):
        return text[4:]
    return text


def fs_path(path: str | Path) -> str:
    """Return a filesystem-safe path: extended only for Windows paths near the MAX_PATH limit."""
    text = os.fspath(path)
    if not IS_WINDOWS:
        return text
    if text.startswith("\\\\?\\"):
        return text
    if len(os.path.abspath(text)) >= 240:
        return to_long_path(text)
    return text


def tree_needs_long_path(root: str | Path) -> bool:
    """True when a directory itself or any descendant reaches the Windows MAX_PATH danger zone."""
    if not IS_WINDOWS:
        return False
    base = os.path.abspath(os.fspath(root))
    if len(base) >= 240:
        return True
    stack = [to_long_path(base)]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    full = directory + "\\" + entry.name
                    logical = strip_long_path(full)
                    if len(logical) >= 240:
                        return True
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        is_dir = False
                    if is_dir and not is_link_like(entry.path):
                        stack.append(full)
        except OSError:
            continue
    return False


def fs_dir_path(path: str | Path) -> str:
    """Filesystem path for a directory tree, extended when long descendants exist."""
    text = os.fspath(path)
    if not IS_WINDOWS or text.startswith("\\\\?\\"):
        return fs_path(text)
    if tree_needs_long_path(text):
        return to_long_path(text)
    return fs_path(text)


def _ext_path(path: Path) -> str:
    return to_long_path(path)


def directory_file_stats(root: str | Path) -> tuple[int, int]:
    """Count regular non-link files and total bytes below a directory, including long paths."""
    files = 0
    total = 0
    try:
        walker = os.walk(to_long_path(root), followlinks=False)
        for directory, dirs, names in walker:
            base = Path(directory)
            dirs[:] = [d for d in dirs if not is_link_like(base / d)]
            for name in names:
                path = base / name
                if is_link_like(path):
                    continue
                try:
                    total += path.stat().st_size
                    files += 1
                except OSError:
                    pass
    except OSError:
        pass
    return files, total


def _mirror_seed_tree(src: Path, dst: Path) -> dict[str, int]:
    linked = copied = skipped = 0
    for directory, _dirs, files in os.walk(_ext_path(src)):
        rel = os.path.relpath(directory, _ext_path(src))
        target_dir = dst if rel == "." else dst / rel
        try:
            os.makedirs(_ext_path(target_dir), exist_ok=True)
        except OSError:
            skipped += len(files)
            continue
        for filename in files:
            source = Path(directory) / filename
            target = target_dir / filename
            target_ext = _ext_path(target)
            if os.path.exists(target_ext) or os.path.lexists(target_ext):
                skipped += 1
                continue
            try:
                os.link(_ext_path(source), target_ext)
                linked += 1
            except OSError:
                try:
                    shutil.copy2(_ext_path(source), target_ext)
                    copied += 1
                except OSError:
                    skipped += 1
    return {"linked": linked, "copied": copied, "skipped": skipped}


def _replace_file(path: Path, data: bytes) -> bool:
    try:
        path.unlink()
        path.write_bytes(data)
        return True
    except OSError:
        return False


def _repair_seeded_engines(engines_dir: Path, app: Path) -> dict[str, int]:
    """Make copied seed engine venvs/launchers independent of the original build path."""
    repaired = {"pyvenv": 0, "launchers": 0, "retire_cmd": 0}
    managed = engines_dir / "managed"
    if not managed.is_dir():
        return repaired
    for engine_dir in managed.iterdir():
        if not engine_dir.is_dir():
            continue
        for gen in engine_dir.iterdir():
            if not gen.is_dir():
                continue
            venv = gen / "venv"
            cfg = venv / "pyvenv.cfg"
            if cfg.is_file():
                try:
                    lines = cfg.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    lines = []
                home_old = next((line.split("=", 1)[1].strip() for line in lines if line.strip().startswith("home =") or line.strip().startswith("home=")), "")
                base_name = Path(home_old).name if home_old else ""
                target_exe = app / "runtime" / base_name / "python.exe"
                if not target_exe.is_file():
                    target_exe = app / "runtime" / "python313" / "python.exe"
                if target_exe.is_file():
                    new_home = str(target_exe.parent)
                    updated = []
                    for line in lines:
                        stripped = line.strip()
                        if stripped.startswith("home") and "=" in stripped:
                            updated.append(f"home = {new_home}")
                        elif stripped.startswith("executable") and "=" in stripped:
                            updated.append(f"executable = {target_exe}")
                        else:
                            updated.append(line)
                    data = ("\n".join(updated) + "\n").encode("utf-8")
                    try:
                        if cfg.read_bytes() != data and _replace_file(cfg, data):
                            repaired["pyvenv"] += 1
                    except OSError:
                        pass
                scripts = venv / "Scripts"
                launcher_python = scripts / "python.exe"
                if scripts.is_dir() and launcher_python.is_file():
                    for script in scripts.glob("*.exe"):
                        try:
                            raw = script.read_bytes()
                        except OSError:
                            continue
                        start = raw.rfind(b"#!")
                        zip_at = raw.find(b"PK\x03\x04", start) if start >= 0 else -1
                        if start < 0 or zip_at < 0:
                            continue
                        shebang = ('#!"' + str(launcher_python) + '"\n').encode("utf-8")
                        rebuilt = raw[:start] + shebang + raw[zip_at:]
                        if rebuilt != raw and _replace_file(script, rebuilt):
                            repaired["launchers"] += 1
            if engine_dir.name == "retire":
                wrapper = gen / "retire.cmd"
                if wrapper.is_file():
                    try:
                        text = wrapper.read_text(encoding="ascii", errors="ignore")
                        node_target = str(app / "runtime" / "node" / "node.exe")
                        script_path = gen / "node_modules" / "retire" / "lib" / "cli.js"
                        if script_path.is_file():
                            new_text = f'@echo off\r\n"{node_target}" "%~dp0node_modules\\retire\\lib\\cli.js" %*\r\n'
                            if new_text != text:
                                # Batch wrappers use the Windows ANSI code page; Unicode
                                # install roots (Turkish etc.) must not crash seed repair.
                                encoded = new_text.encode("mbcs", errors="replace") if IS_WINDOWS else new_text.encode("utf-8")
                                if _replace_file(wrapper, encoded):
                                    repaired["retire_cmd"] += 1
                    except (OSError, UnicodeError):
                        pass
    return repaired


def ensure_seed() -> dict[str, object]:
    """First-run seed: hardlink/copy bundled engines + security-data into user data."""
    seed = seed_root()
    if not seed.is_dir():
        return {"seed": str(seed), "present": False, "linked": 0, "copied": 0, "skipped": 0}
    dest = data_root()
    dest.mkdir(parents=True, exist_ok=True)
    counts = {"linked": 0, "copied": 0, "skipped": 0}
    for sub in ("engines", "security-data"):
        source = seed / sub
        if source.is_dir():
            result = _mirror_seed_tree(source, dest / sub)
            for key in counts:
                counts[key] += result[key]
    repaired = _repair_seeded_engines(dest / "engines", app_root())
    return {"seed": str(seed), "present": True, **counts, "repaired": repaired}


def ensure_layout(root: str | Path | None = None) -> Path:
    """Create the regular user-data layout and return its root."""
    base = Path(root).resolve() if root is not None else data_root()
    base.mkdir(parents=True, exist_ok=True)
    for name in USER_DIRECTORIES:
        (base / name).mkdir(parents=True, exist_ok=True)
    return base


def pointer_generation(directory: str | Path, filename: str = "active.json") -> Path | None:
    """Resolve a generation directory from a small JSON pointer file (no symlinks)."""
    base = Path(directory)
    try:
        data = json.loads((base / filename).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    generation = data.get("generation")
    if not isinstance(generation, str) or not generation or generation in {".", ".."}:
        return None
    if any(sep in generation for sep in ("/", "\\", ":")):
        return None
    try:
        target = (base / generation).resolve()
        if target.parent != base.resolve():
            return None
    except OSError:
        return None
    return target


def write_pointer(directory: str | Path, filename: str, generation: str, **extra) -> None:
    """Atomically switch a generation pointer file."""
    base = Path(directory)
    base.mkdir(parents=True, exist_ok=True)
    payload = {"generation": generation, **extra}
    fd, tmp = tempfile.mkstemp(dir=base, prefix=".ptr-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, base / filename)
    finally:
        try:
            Path(tmp).unlink(missing_ok=True)
        except OSError:
            pass


@contextlib.contextmanager
def file_lock(path: str | Path, *, blocking: bool = False):
    """Cross-platform exclusive advisory lock on a lock file.

    Raises BlockingIOError when the lock is held and blocking is False.
    """
    lock_path = Path(path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        if IS_WINDOWS:
            import msvcrt

            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise BlockingIOError("File lock is already held") from exc
            acquired = True
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                raise
            acquired = True
        yield
    finally:
        if acquired:
            try:
                if IS_WINDOWS:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def is_link_like(path: str | Path) -> bool:
    """True for symlinks and (on Windows) NTFS junctions/reparse points we can detect."""
    candidate = Path(path)
    try:
        if candidate.is_symlink():
            return True
        is_junction = getattr(candidate, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
        if IS_WINDOWS:
            attrs = getattr(candidate.lstat(), "st_file_attributes", 0)
            if attrs & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
                return True
    except OSError:
        return True
    return False


def windows_part_is_unsafe(part: str) -> bool:
    """Validate one path component against Windows naming rules.

    Rejects empty/dot parts, control characters, reserved characters, alternate
    data stream separators, reserved device names (also with extensions and
    trailing spaces/dots), and overlong components.
    """
    if not part or part in {".", ".."}:
        return True
    if len(part) > 255:
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in _WINDOWS_INVALID_CHARS for ch in part):
        return True
    if part.endswith((" ", ".")):
        return True
    stem = part.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        return True
    return False


def subprocess_creationflags() -> int:
    """Hide console windows for child processes spawned by the native app."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0


# ---------------------------------------------------------------------------
# Windows Job Object process-tree containment (ctypes only, no third-party deps)
# ---------------------------------------------------------------------------
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
_CREATE_SUSPENDED = 0x00000004
_MAX_JOB_PROCESS_IDS = 4096

if IS_WINDOWS:
    from ctypes import wintypes as _wt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", ctypes.c_ulong),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_ulong),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_ulong),
            ("SchedulingClass", ctypes.c_ulong),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
        _fields_ = [
            ("NumberOfAssignedProcesses", ctypes.c_ulong),
            ("NumberOfProcessIdsInList", ctypes.c_ulong),
            ("ProcessIdList", ctypes.c_size_t * _MAX_JOB_PROCESS_IDS),
        ]

    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    _kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    _kernel32.SetInformationJobObject.restype = ctypes.c_int
    _kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    _kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    _kernel32.TerminateJobObject.restype = ctypes.c_int
    _kernel32.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    _kernel32.QueryInformationJobObject.restype = ctypes.c_int
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = ctypes.c_int
    _ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
    _ntdll.NtResumeProcess.restype = ctypes.c_long


class JobObject:
    """Windows Job Object with KILL_ON_JOB_CLOSE so descendants die with the job."""

    def __init__(self) -> None:
        if not IS_WINDOWS:
            raise OSError("Windows Job Objects are only available on Windows")
        handle = _kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        self.handle: int | None = int(handle)
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _kernel32.SetInformationJobObject(
            self.handle, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info),
        ):
            error = ctypes.get_last_error()
            self.close()
            raise OSError(error, "SetInformationJobObject failed")

    def assign(self, process) -> None:
        if not self.handle:
            raise OSError("Job object is closed")
        handle = getattr(process, "_handle", None)
        if handle is None:
            handle = process
        if not _kernel32.AssignProcessToJobObject(self.handle, int(handle)):
            raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")

    def terminate(self, exit_code: int = 1) -> None:
        if self.handle and not _kernel32.TerminateJobObject(self.handle, int(exit_code)):
            raise OSError(ctypes.get_last_error(), "TerminateJobObject failed")

    def active_process_ids(self) -> list[int]:
        if not self.handle:
            return []
        info = _JOBOBJECT_BASIC_PROCESS_ID_LIST()
        returned = ctypes.c_ulong(0)
        ok = _kernel32.QueryInformationJobObject(
            self.handle, _JOB_OBJECT_BASIC_PROCESS_ID_LIST,
            ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(returned),
        )
        if not ok:
            return []
        count = min(int(info.NumberOfProcessIdsInList), _MAX_JOB_PROCESS_IDS)
        return [int(info.ProcessIdList[i]) for i in range(count)]

    def wait_empty(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.active_process_ids():
                return True
            time.sleep(0.02)
        return not self.active_process_ids()

    def close(self) -> None:
        handle = getattr(self, "handle", None)
        self.handle = None
        if handle:
            _kernel32.CloseHandle(handle)

    def __enter__(self) -> "JobObject":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def popen_in_job(cmd, **kwargs):
    """Start a process suspended, assign it to a fresh Job Object, then resume.

    Returns ``(process, job)``; on POSIX ``job`` is ``None``.  Windows callers
    get CREATE_NO_WINDOW plus CREATE_SUSPENDED so the child cannot spawn a
    descendant before it is inside the kill-on-close job.
    """
    if not IS_WINDOWS:
        return subprocess.Popen(cmd, **kwargs), None
    kwargs.pop("creationflags", None)
    flags = subprocess_creationflags() | _CREATE_SUSPENDED
    job = JobObject()
    proc = None
    try:
        proc = subprocess.Popen(cmd, creationflags=flags, **kwargs)
        job.assign(proc)
        status = _ntdll.NtResumeProcess(int(proc._handle))
        if status != 0:
            raise OSError(f"NtResumeProcess failed with NTSTATUS {status:#x}")
        return proc, job
    except BaseException:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
        job.close()
        raise


def windows_short_path(path: str | Path) -> str:
    """Return the 8.3 short path on Windows when available (ASCII-safe for legacy tools)."""
    text = str(path)
    if not IS_WINDOWS:
        return text
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetShortPathNameW(text, buffer, len(buffer))
        if 0 < length < len(buffer):
            return buffer.value
    except (AttributeError, OSError, ValueError):
        pass
    return text


def windows_long_path(path: str | Path) -> str:
    """Expand an 8.3 short path back to its long form when the file exists."""
    text = str(path)
    if not IS_WINDOWS:
        return text
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetLongPathNameW(text, buffer, len(buffer))
        if 0 < length < len(buffer):
            return buffer.value
    except (AttributeError, OSError, ValueError):
        pass
    return text


def _windows_memory_available_bytes() -> int | None:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(status)
    try:
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
    except (AttributeError, OSError):
        return None
    return int(status.ullAvailPhys)


def can_overlap_static_scans() -> bool:
    """Resource evidence gate for overlapping independent static engines."""
    try:
        cpu = os.cpu_count() or 0
        if IS_WINDOWS:
            available = _windows_memory_available_bytes()
            return cpu >= 4 and available is not None and available >= 2560 * 1024 * 1024
        if len(os.sched_getaffinity(0)) < 4:
            return False
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) >= 2560 * 1024
    except (AttributeError, OSError, ValueError, IndexError):
        pass
    return False


def python_platform_summary() -> dict[str, object]:
    return {
        "platform": sys.platform,
        "os_name": os.name,
        "is_windows": IS_WINDOWS,
        "data_root": str(data_root()),
        "engines_root": str(engines_root()),
        "python": sys.version.split()[0],
        "executable": sys.executable,
    }
