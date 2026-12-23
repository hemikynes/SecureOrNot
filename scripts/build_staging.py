"""Build a clean staging tree for the Inno Setup installer."""
from __future__ import annotations

import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGING = ROOT / "dist" / "staging" / "SecureOrNot"
DESKTOP = ROOT / "dist" / "desktop" / "SecureOrNot"
LOCAL_APP_DATA = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
PROFILE = Path(os.environ.get("SECURENOT_PROFILE") or LOCAL_APP_DATA / "SecureOrNot" / "dev" / "profile")
EVIDENCE = Path(os.environ.get("SECURENOT_BUILD_EVIDENCE") or ROOT / "dist" / "evidence")
RUNTIMES = ["python314", "python313", "node", "jre", "pdf"]
IGNORE_NAMES = {"__pycache__", ".pytest_cache", ".git", "tests", "test", "testdata", "workspaces", "reports", "evidence", ".env", "scanner.db", "platform_root_key.pem"}
IGNORE_SUFFIXES = {".pyc", ".pyo", ".log"}


def extended(path: Path) -> str:
    text = os.path.abspath(str(path))
    if os.name == "nt" and not text.startswith("\\\\?\\"):
        return "\\\\?\\" + text
    return text


def rmtree_long(path: Path) -> None:
    root = extended(path)
    if not os.path.exists(root):
        return
    for directory, dirs, files in os.walk(root, topdown=False):
        for name in files:
            try:
                os.chmod(os.path.join(directory, name), stat.S_IWRITE)
            except OSError:
                pass
            try:
                os.unlink(os.path.join(directory, name))
            except OSError:
                pass
        for name in dirs:
            try:
                os.rmdir(os.path.join(directory, name))
            except OSError:
                pass
    try:
        os.rmdir(root)
    except OSError:
        pass


def copy_tree(src: Path, dst: Path) -> None:
    """Copy a tree with Windows extended-length paths and curated exclusions."""
    src_ext = extended(src)
    dst_ext = extended(dst)
    os.makedirs(dst_ext, exist_ok=True)
    with os.scandir(src_ext) as it:
        for entry in it:
            name = entry.name
            low = name.lower()
            if name in IGNORE_NAMES or low == ".env" or low.startswith(".env.") or Path(name).suffix.lower() in IGNORE_SUFFIXES:
                continue
            source = src / name
            target = dst / name
            if entry.is_dir(follow_symlinks=False):
                copy_tree(source, target)
            elif entry.is_file(follow_symlinks=False):
                os.makedirs(extended(target.parent), exist_ok=True)
                shutil.copy2(extended(source), extended(target))


def dir_stats(path: Path) -> tuple[int, int]:
    files = 0
    total = 0
    for directory, _dirs, names in os.walk(extended(path)):
        for name in names:
            try:
                total += os.path.getsize(os.path.join(directory, name))
                files += 1
            except OSError:
                pass
    return files, total


def main() -> int:
    if STAGING.exists():
        rmtree_long(STAGING)
    STAGING.mkdir(parents=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    report = {"created_at": datetime.now(timezone.utc).isoformat(), "staging": str(STAGING), "components": {}, "excluded": ["tests", ".git", "__pycache__", "*.pyc", "*.log", ".env/.env.*", "workspaces", "reports", "dev SQLite DB", "evidence", "backups", "engine cache/incoming/events/check/reservation"]}

    # Desktop onedir output
    if not (DESKTOP / "SecureOrNot.exe").is_file():
        raise SystemExit(f"Desktop build missing: {DESKTOP / 'SecureOrNot.exe'}")
    copy_tree(DESKTOP, STAGING)
    report["components"]["desktop"] = {"source": str(DESKTOP), "files": 0, "bytes": 0}
    report["components"]["desktop"]["files"], report["components"]["desktop"]["bytes"] = dir_stats(DESKTOP)

    # Private runtimes
    for name in RUNTIMES:
        src = ROOT / "runtime" / name
        dst = STAGING / "runtime" / name
        if not src.is_dir():
            raise SystemExit(f"Runtime missing: {src}")
        copy_tree(src, dst)
        files, total = dir_stats(dst)
        report["components"][f"runtime/{name}"] = {"source": str(src), "files": files, "bytes": total}
        print(f"COPIED runtime/{name} files={files} mb={total/1048576:.1f}")

    # Seed engines (installed engines with active.json pointers, without scratch/state)
    src_engines = PROFILE / "engines"
    dst_engines = STAGING / "seed" / "engines"
    (dst_engines / "managed").mkdir(parents=True)
    for entry in sorted((src_engines / "managed").iterdir()):
        if not entry.is_dir() or entry.name == "incoming":
            continue
        copy_tree(entry, dst_engines / "managed" / entry.name)
    files, total = dir_stats(dst_engines)
    report["components"]["seed/engines"] = {"source": str(src_engines), "files": files, "bytes": total}
    print(f"COPIED seed/engines files={files} mb={total/1048576:.1f}")

    # Seed security-data (Trivy DB, OSV snapshot, pip-audit, Semgrep rules, Nuclei template)
    src_data = PROFILE / "security-data"
    dst_data = STAGING / "seed" / "security-data"
    copy_tree(src_data, dst_data)
    files, total = dir_stats(dst_data)
    report["components"]["seed/security-data"] = {"source": str(src_data), "files": files, "bytes": total}
    print(f"COPIED seed/security-data files={files} mb={total/1048576:.1f}")

    # Go runtime (required by gosec)
    src_go = PROFILE / "runtimes" / "go1.27.5"
    dst_go = STAGING / "runtime" / "go1.27.5"
    if not src_go.is_dir():
        raise SystemExit(f"Go runtime missing: {src_go}")
    copy_tree(src_go, dst_go)
    files, total = dir_stats(dst_go)
    report["components"]["runtime/go1.27.5"] = {"source": str(src_go), "files": files, "bytes": total}
    print(f"COPIED runtime/go1.27.5 files={files} mb={total/1048576:.1f}")

    # Lightweight source helpers for external runtime helpers (ZAP runner uses platform_support job wrapper)
    helpers = STAGING / "pyhelpers"
    (helpers / "security_scanner").mkdir(parents=True)
    for src, dst in (
        (ROOT / "SOURCE/src/security_scanner/__init__.py", helpers / "security_scanner" / "__init__.py"),
        (ROOT / "SOURCE/src/security_scanner/platform_support.py", helpers / "security_scanner" / "platform_support.py"),
        (ROOT / "SOURCE/src/security_scanner/adapters/zap_runner.py", helpers / "zap_runner.py"),
    ):
        if not src.is_file():
            raise SystemExit(f"Helper source missing: {src}")
        shutil.copy2(src, dst)
    report["components"]["pyhelpers"] = {"files": 3, "bytes": dir_stats(helpers)[1]}
    print("COPIED pyhelpers (zap_runner + platform_support)")

    # Licenses and notices
    for source, name in (
        (ROOT / "SOURCE" / "LICENSE", "LICENSE"),
        (ROOT / "packaging" / "NOTICE.txt", "NOTICE.txt"),
        (ROOT / "packaging" / "THIRD_PARTY_NOTICES.txt", "THIRD_PARTY_NOTICES.txt"),
        (ROOT / "packaging" / "LICENSE_INVENTORY.md", "LICENSE_INVENTORY.md"),
        (ROOT / "packaging" / "CORRESPONDING_SOURCE_OFFER.txt", "CORRESPONDING_SOURCE_OFFER.txt"),
        (ROOT / "packaging" / "SOURCE_MANIFEST.json", "SOURCE_MANIFEST.json"),
    ):
        if not source.is_file():
            raise SystemExit(f"Required notice missing: {source}")
        shutil.copy2(source, STAGING / name)
    licenses_src = ROOT / "packaging" / "licenses"
    if not licenses_src.is_dir():
        raise SystemExit(f"Required license bundle missing: {licenses_src}")
    copy_tree(licenses_src, STAGING / "licenses")

    files, total = dir_stats(STAGING)
    top = []
    for entry in sorted(STAGING.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_dir():
            f, b = dir_stats(entry)
            top.append({"name": entry.name, "type": "dir", "files": f, "bytes": b})
        else:
            top.append({"name": entry.name, "type": "file", "files": 1, "bytes": entry.stat().st_size})
    report.update({"files": files, "bytes": total, "mb": round(total / 1048576, 2), "gb": round(total / 1073741824, 2), "top_level": top})
    (EVIDENCE / "staging_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"STAGING files={files} bytes={total} mb={report['mb']} gb={report['gb']}")
    for item in top:
        print(f"  {item['name']}: {item['bytes']/1048576:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
