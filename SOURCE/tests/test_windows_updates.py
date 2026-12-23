"""UPDATES regressions: Windows-native engine/data update transactions and rollback."""
from __future__ import annotations

import io
import json
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

import security_scanner.updates as updates_mod
from security_scanner import platform_support
from security_scanner.registry import data_path, engine_path as registry_engine_path
from security_scanner.updates import Manager, digest

ROOT = Path(__file__).resolve().parents[2]
WIN_ONLY = pytest.mark.skipif(not platform_support.IS_WINDOWS, reason="Windows native update path")


def _write_zip(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return path


def _write_tar(path: Path, entries: list[tuple[str, bytes | None, str]]) -> Path:
    with tarfile.open(path, "w") as t:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = "C:/Windows/System32/cmd.exe"
                info.size = 0
                t.addfile(info)
            else:
                info.size = len(data or b"")
                t.addfile(info, io.BytesIO(data or b""))
    return path


def _gitleaks_archive(tmp_path: Path) -> tuple[Path, str]:
    exe = registry_engine_path("gitleaks", platform_support.engines_root())
    if not exe.is_file():
        pytest.skip("gitleaks engine not installed in this test root")
    archive = tmp_path / "gitleaks-update.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as z:
        z.write(exe, exe.name)
    return archive, digest(archive)


def _data_archive(tmp_path: Path, name: str, version: str, snapshot_dir: Path) -> Path:
    archive = tmp_path / name
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("manifest.json", json.dumps({"id": "pip_audit", "kind": "data", "version": version}))
        for file in sorted(snapshot_dir.iterdir()):
            if file.is_file():
                z.write(file, "payload/" + file.name)
    return archive


@WIN_ONLY
def test_updates_native_engine_update_rollback_and_rejections(tmp_path):
    home = tmp_path / "engines"
    manager = Manager(home)
    archive, sha = _gitleaks_archive(tmp_path)
    first = manager.install_native("gitleaks", archive, "8.30.1", sha)
    assert first == {"version": "8.30.1"}
    active1 = platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json")
    assert active1 is not None and active1.is_dir()
    manifest1 = json.loads((active1 / "manifest.json").read_text(encoding="utf-8"))
    assert manifest1["id"] == "gitleaks" and manifest1["version"] == "8.30.1" and manifest1["entry"].endswith(".exe")
    assert (active1 / manifest1["entry"]).is_file()
    assert (home / "managed" / "gitleaks" / "previous.json").is_file()

    # Same verified package installs a fresh generation; previous pointer tracks generation 1.
    second = manager.install_native("gitleaks", archive, "8.30.1", sha)
    assert second == {"version": "8.30.1"}
    active2 = platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json")
    assert active2 is not None and active2.name != active1.name
    prev = json.loads((home / "managed" / "gitleaks" / "previous.json").read_text(encoding="utf-8"))
    assert prev["generation"] == active1.name

    rolled = manager.rollback("gitleaks")
    assert rolled == {"version": "8.30.1"}
    after = platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json")
    assert after is not None and after.name == active1.name

    gen_dirs_before = sorted(p.name for p in (home / "managed" / "gitleaks").iterdir() if p.is_dir())

    # Bad SHA-256 is rejected and active generation is preserved.
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        manager.install_native("gitleaks", archive, "8.30.1", "0" * 64)
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name

    # Zip path traversal is rejected and no partial generation remains.
    bad_zip = _write_zip(tmp_path / "traversal.zip", {"../evil.txt": b"x", "gitleaks.exe": active1.joinpath(manifest1["entry"]).read_bytes()})
    with pytest.raises(ValueError):
        manager.install_native("gitleaks", bad_zip, "8.30.1", digest(bad_zip))
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name
    assert sorted(p.name for p in (home / "managed" / "gitleaks").iterdir() if p.is_dir()) == gen_dirs_before

    # Missing executable entry is rejected.
    no_entry = _write_zip(tmp_path / "no-entry.zip", {"README.txt": b"no binary"})
    with pytest.raises(ValueError, match="Unexpected executable"):
        manager.install_native("gitleaks", no_entry, "8.30.1", digest(no_entry))
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name

    # Tar symlink archive is rejected before extraction.
    symlink_tar = _write_tar(tmp_path / "symlink.tar", [("gitleaks.exe", None, "sym")])
    with pytest.raises(ValueError, match="Archive special file"):
        manager.install_native("gitleaks", symlink_tar, "8.30.1", digest(symlink_tar))
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name

    # Windows-reserved archive member is rejected.
    reserved_zip = _write_zip(tmp_path / "reserved.zip", {"CON": b"x", "gitleaks.exe": active1.joinpath(manifest1["entry"]).read_bytes()})
    with pytest.raises(ValueError):
        manager.install_native("gitleaks", reserved_zip, "8.30.1", digest(reserved_zip))
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name

    # Prepared import missing manifest.json and wrong manifest id are rejected.
    for name, entries in (
        ("prep-missing-manifest.zip", {"payload/readme.txt": b"x"}),
        ("prep-wrong-id.zip", {"manifest.json": json.dumps({"id": "gitleaks", "version": "1.9.4"}), "payload/readme.txt": b"x"}),
        ("prep-missing-lock.zip", {"manifest.json": json.dumps({"id": "bandit", "version": "1.9.4"}), "payload/readme.txt": b"x"}),
    ):
        archive_bad = _write_zip(tmp_path / name, entries)
        with pytest.raises(ValueError):
            manager.import_prepared("bandit", archive_bad, digest(archive_bad))
    assert platform_support.pointer_generation(home / "managed" / "gitleaks", "active.json").name == active1.name
    assert not (home / "managed" / "bandit").exists() or not list((home / "managed" / "bandit").glob("prepared-*"))


def test_updates_data_update_pointer_rollback_and_rejections(monkeypatch, tmp_path):
    real_entry = registry_engine_path("pip_audit", platform_support.engines_root())
    snapshot = data_path("pip_audit", "db/pip-audit-pypi", platform_support.engines_root())
    if not real_entry.is_file() or not (snapshot / "manifest.json").is_file():
        pytest.skip("pip-audit data fixture not installed in this test root")
    monkeypatch.setattr(updates_mod, "engine_path", lambda id, home: real_entry if id == "pip_audit" else registry_engine_path(id, home))
    home = tmp_path / "engines"
    manager = Manager(home)
    a1 = _data_archive(tmp_path, "data1.zip", "test-1", snapshot)
    a2 = _data_archive(tmp_path, "data2.zip", "test-2", snapshot)
    assert manager.import_data("pip_audit", a1, digest(a1)) == {"status": "READY"}
    d = home / "managed" / "pip_audit"
    gen1 = platform_support.pointer_generation(d, "data-active.json")
    assert gen1 is not None and gen1.is_dir()
    assert json.loads((gen1 / "manifest.json").read_text(encoding="utf-8"))["version"] == "test-1"
    assert platform_support.pointer_generation(d, "data-active.json").name == gen1.name

    assert manager.import_data("pip_audit", a2, digest(a2)) == {"status": "READY"}
    gen2 = platform_support.pointer_generation(d, "data-active.json")
    assert gen2 is not None and gen2.name != gen1.name
    assert json.loads((d / "data-previous.json").read_text(encoding="utf-8"))["generation"] == gen1.name

    assert manager.rollback_data("pip_audit") == {"status": "READY"}
    assert platform_support.pointer_generation(d, "data-active.json").name == gen1.name
    assert json.loads((d / "data-previous.json").read_text(encoding="utf-8"))["generation"] == gen2.name
    # Rollback toggles back to generation 2.
    assert manager.rollback_data("pip_audit") == {"status": "READY"}
    assert platform_support.pointer_generation(d, "data-active.json").name == gen2.name

    # Bad digest and traversal archive leave the active generation untouched.
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        manager.import_data("pip_audit", a1, "0" * 64)
    bad = tmp_path / "data-traversal.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("manifest.json", json.dumps({"id": "pip_audit", "kind": "data", "version": "bad"}))
        z.writestr("../escape.txt", b"x")
    with pytest.raises(ValueError):
        manager.import_data("pip_audit", bad, digest(bad))
    assert platform_support.pointer_generation(d, "data-active.json").name == gen2.name
    assert not list(d.glob("data-*/payload/escape.txt"))


def test_updates_trivy_refresh_atomic_switch_and_failed_refresh_keeps_active(monkeypatch, tmp_path):
    home = tmp_path / "engines"
    manager = Manager(home)
    dummy = tmp_path / "trivy.exe"
    dummy.write_bytes(b"MZ" + b"\0" * 62)
    monkeypatch.setattr(updates_mod, "engine_path", lambda id, h: dummy)

    d = home / "managed" / "trivy"
    old = d / "data-old"
    old.mkdir(parents=True)
    (old / "manifest.json").write_text(json.dumps({"id": "trivy", "kind": "data", "version": "old"}), encoding="utf-8")
    manager._activate_data("trivy", old)
    assert platform_support.pointer_generation(d, "data-active.json").name == old.name

    calls = []

    class Result:
        def __init__(self, rc):
            self.returncode = rc
            self.stdout = ""
            self.stderr = "simulated failure" if rc else ""

    def fake_run(cmd, generation, **kwargs):
        calls.append(list(cmd))
        assert "image" in cmd and "--download-db-only" in cmd and "--cache-dir" in cmd and "--skip-java-db-update" in cmd
        payload = Path(cmd[cmd.index("--cache-dir") + 1])
        (payload / "db").mkdir(parents=True, exist_ok=True)
        (payload / "db" / "trivy.db").write_bytes(b"fake-trivy-db-content")
        (payload / "db" / "metadata.json").write_text(json.dumps({
            "Version": 2, "UpdatedAt": "2026-12-23T00:00:00Z", "NextUpdate": "2026-12-24T00:00:00Z",
        }), encoding="utf-8")
        return Result(0)

    monkeypatch.setattr(updates_mod, "_run", fake_run)
    result = manager.refresh_trivy_db()
    assert result["status"] == "READY" and result["updated_at"] == "2026-12-23T00:00:00Z"
    new_active = platform_support.pointer_generation(d, "data-active.json")
    assert new_active is not None and new_active.name != old.name
    meta = json.loads((new_active / "manifest.json").read_text(encoding="utf-8"))
    assert meta["id"] == "trivy" and meta["kind"] == "data" and meta["sha256"] == digest(new_active / "payload/db/trivy.db")
    assert json.loads((d / "data-previous.json").read_text(encoding="utf-8"))["generation"] == old.name
    assert len(calls) == 1

    # Rollback returns to the prior healthy data generation.
    assert manager.rollback_data("trivy") == {"status": "READY"}
    assert platform_support.pointer_generation(d, "data-active.json").name == old.name
    data_dirs_before = sorted(p.name for p in d.iterdir() if p.is_dir())

    def failing_run(cmd, generation, **kwargs):
        return Result(1)

    monkeypatch.setattr(updates_mod, "_run", failing_run)
    with pytest.raises(ValueError, match="Trivy DB download failed"):
        manager.refresh_trivy_db()
    assert platform_support.pointer_generation(d, "data-active.json").name == old.name
    assert sorted(p.name for p in d.iterdir() if p.is_dir()) == data_dirs_before


@WIN_ONLY
def test_updates_windows_reserved_and_tar_validation_names():
    assert updates_mod.safe_rel("payload/zap-2.17.1.jar") == Path("payload") / "zap-2.17.1.jar"
    for bad in ("../evil", "a/../../evil", "C:/Windows/win.ini", "\\\\server\\share", "CON", "aux.txt", "dir/file ", "dir/file.", "a:b", "a\\b"):
        with pytest.raises(ValueError):
            updates_mod.safe_rel(bad)
