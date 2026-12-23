"""INSTALLER packaging/installer contract regressions."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
INSTALLER_DIR = ROOT / "dist" / "installer"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def test_installer_packaging_assets_and_contract():
    ico = PACKAGING / "SecureOrNot.ico"
    manifest = PACKAGING / "SecureOrNot.manifest"
    iss = PACKAGING / "SecureOrNot.iss"
    spec = PACKAGING / "SecureOrNot.spec"
    notices = PACKAGING / "THIRD_PARTY_NOTICES.txt"
    for path in (ico, manifest, iss, spec, notices, PACKAGING / "build_desktop.ps1", PACKAGING / "build_installer.ps1"):
        assert path.is_file(), path
    assert ico.read_bytes()[:4] == b"\x00\x00\x01\x00"
    mf = manifest.read_text(encoding="utf-8")
    assert "PerMonitorV2" in mf and "<dpiAwareness" in mf
    script = iss.read_text(encoding="utf-8")
    for needle in (
        "PrivilegesRequired=lowest", "PrivilegesRequiredOverridesAllowed=dialog",
        "AppUserModelID: \"SecureOrNot.Desktop\"", "F3017226-FE2A-4295-8BDF-00C3A9A7E4C5",
        "DefaultDirName={autopf}\\{#AppShortName}", "OutputBaseFilename=SecureOrNot-Setup",
        "Name: \"turkish\"", "Name: \"english\"", "Compression=lzma2/fast", "SolidCompression=no",
    ):
        assert needle in script, needle
    assert "desktopicon" in script
    assert "[UninstallRun]" not in script
    text = notices.read_text(encoding="utf-8")
    for needle in ("CPython 3.14.11", "Node.js 26.15.1", "Temurin JRE 21.0.13.1", "WeasyPrint 70.0", "pywebview 6.2.1", "gitleaks", "zap", "bandit"):
        assert needle in text, needle


def test_installer_installer_output_hash_and_slices():
    exe = INSTALLER_DIR / "SecureOrNot-Setup.exe"
    if not exe.is_file():
        pytest.skip("INSTALLER installer has not been built in this workspace")
    assert exe.read_bytes()[:2] == b"MZ"
    assert exe.stat().st_size > 1_000_000
    sha_file = INSTALLER_DIR / "SecureOrNot-Setup.exe.sha256"
    assert sha_file.is_file()
    expected = sha_file.read_text(encoding="ascii").split()[0].lower()
    assert re.fullmatch(r"[a-f0-9]{64}", expected)
    assert _sha256(exe) == expected
    sums = INSTALLER_DIR / "SHA256SUMS.txt"
    assert sums.is_file()
    entries = [line.strip() for line in sums.read_text(encoding="ascii").splitlines() if line.strip()]
    assert entries
    for line in entries:
        digest, name = line.split(None, 1)
        target = INSTALLER_DIR / name.strip()
        assert target.is_file(), target
        assert _sha256(target) == digest.lower()
    slices = sorted(INSTALLER_DIR.glob("SecureOrNot-Setup*.bin"))
    assert all(s.stat().st_size > 0 for s in slices)
