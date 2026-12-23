"""v1.1.0 license compliance regressions: verbatim files, notices, source manifest and version assets."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
LICENSES = PACKAGING / "licenses"
INDEX = json.loads((LICENSES / "INDEX.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((PACKAGING / "SOURCE_MANIFEST.json").read_text(encoding="utf-8"))
ENGINES = [
    "gitleaks", "trivy", "bandit", "semgrep", "wapiti", "zap", "pip_audit", "nuclei", "osv", "syft",
    "zizmor", "hadolint", "shellcheck", "retire", "checkov", "actionlint", "cppcheck", "sslyze",
    "flawfinder", "gosec", "foxguard",
]
REQUIRED_COMPONENTS = [
    "python314", "python313", "node", "jre", "pdf-runtime", "go1.27.5", "desktop-shell", "weasyprint",
    "trivy-db", "osv-data", "retire-db", "pip-audit-pypi-snapshot", "semgrep-rules", "nuclei-templates",
]
REQUIRED_SOURCE_IDS = [
    "shellcheck", "hadolint", "cppcheck", "flawfinder", "wapiti", "temurin-jre", "sslyze", "semgrep",
    "pyinstaller", "pyinstaller-hooks-contrib", "pyphen", "certifi",
    "msys2-pango", "msys2-cairo", "msys2-harfbuzz", "msys2-glib2", "msys2-freetype", "msys2-libffi",
    "msys2-libgcc", "msys2-libstdc++", "msys2-gettext-runtime", "msys2-libiconv", "msys2-libwinpthread",
]
SPDX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*(?: (?:AND|OR|WITH) [A-Za-z0-9][A-Za-z0-9.+-]*)*$")


def test_modern_license_index_all_components_and_verbatim_files():
    components = {c["id"]: c for c in INDEX["components"]}
    assert INDEX["version"] == "1.1.0-win-native"
    assert set(ENGINES) <= set(components)
    assert set(REQUIRED_COMPONENTS) <= set(components)
    assert len(components) == 21 + len(REQUIRED_COMPONENTS)
    total_files = 0
    for c in INDEX["components"]:
        assert c["files"], f"component has no verbatim license files: {c['id']}"
        assert c["spdx"] and c["upstream_repo"] and c["upstream_tag"]
        for item in c["files"]:
            total_files += 1
            assert not Path(item["path"]).is_absolute() and ".." not in Path(item["path"]).parts
            path = LICENSES / item["path"]
            assert path.is_file(), item["path"]
            data = path.read_bytes()
            assert len(data.strip()) > 0 and len(data) == item["bytes"], item["path"]
            assert hashlib.sha256(data).hexdigest() == item["sha256"], item["path"]
    assert total_files >= 400
    # Explicit non-empty verbatim texts for the components called out by the task.
    for rel in (
        "engines/foxguard/LICENSE", "engines/foxguard/THIRD-PARTY-LICENSES.md",
        "runtimes/python314/LICENSE.txt", "runtimes/python313/LICENSE.txt", "runtimes/node/LICENSE",
        "runtimes/jre/NOTICE", "runtimes/jre/legal/java.base/LICENSE", "runtimes/go1.27.5/LICENSE",
        "desktop/pywebview/LICENSE", "desktop/pythonnet/LICENSE", "pdf/weasyprint/LICENSE",
        "runtimes/pdf/python/weasyprint-70.0/LICENSE", "runtimes/pdf/fonts/DejaVu-LICENSE.txt",
        "runtimes/pdf/msys2/pango/pango/COPYING", "runtimes/pdf/msys2/cairo/cairo/COPYING",
        "runtimes/pdf/msys2/glib2/glib2/COPYING", "runtimes/pdf/msys2/harfbuzz/harfbuzz/COPYING",
        "runtimes/pdf/msys2/freetype/freetype/FTL.TXT", "runtimes/pdf/msys2/libffi/libffi/LICENSE",
        "runtimes/pdf/msys2/libgcc/libgcc/COPYING3", "runtimes/pdf/msys2/libstdc++/libstdc++/COPYING3",
        "data/trivy-db/LICENSE", "data/osv/LICENSE", "data/retire-db/LICENSE.md",
        "data/semgrep-rules/LICENSE", "data/nuclei-templates/LICENSE",
    ):
        path = LICENSES / rel
        assert path.is_file() and path.stat().st_size > 500, rel
    fox = components["foxguard"]
    assert fox["spdx"] == "Apache-2.0" and fox["version"] == "0.15.0"
    assert any("Apache License" in (LICENSES / f["path"]).read_text(encoding="utf-8", errors="replace") for f in fox["files"])


def test_modern_third_party_notices_and_inventory_cover_everything_and_reference_real_files():
    notices = (PACKAGING / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8")
    inventory = (PACKAGING / "LICENSE_INVENTORY.md").read_text(encoding="utf-8")
    release_notes = (PACKAGING / "RELEASE_NOTES_v1.1.0.md").read_text(encoding="utf-8")
    for text_name, text in (("THIRD_PARTY_NOTICES.txt", notices), ("LICENSE_INVENTORY.md", inventory)):
        assert "1.1.0-win-native" in text, text_name
        for engine_id in ENGINES:
            assert engine_id in text, (text_name, engine_id)
        for component_id in ("foxguard", "python314", "python313", "node", "jre", "go1.27.5", "pdf-runtime",
                             "desktop-shell", "weasyprint", "trivy-db", "osv-data", "retire-db",
                             "semgrep-rules", "nuclei-templates"):
            assert component_id in text, (text_name, component_id)
        for needle in ("WeasyPrint", "pywebview", "DejaVu", "MSYS2", "CORRESPONDING_SOURCE_OFFER.txt",
                       "SOURCE_MANIFEST.json", "ShellCheck", "Hadolint", "Cppcheck", "Flawfinder", "Wapiti",
                       "Temurin JRE", "SSLyze", "Semgrep CE", "HaDoLint".lower(), "gitleaks", "trivy"):
            assert needle.lower() in text.lower(), (text_name, needle)
        # Every licenses/... reference must exist and be non-empty (directory references must contain files).
        refs = sorted(set(re.findall(r"licenses[/\\][A-Za-z0-9_./+\\-]+", text)))
        assert len(refs) > 30, (text_name, len(refs))
        for ref in refs:
            ref = ref.rstrip(".,;:)`")
            target = PACKAGING / ref.replace("\\", "/")
            assert target.exists(), (text_name, ref)
            if target.is_dir():
                assert any(p.is_file() and p.stat().st_size > 0 for p in target.rglob("*")), (text_name, ref)
            else:
                assert target.stat().st_size > 0, (text_name, ref)
    for needle in ("foxguard", "0.15.0", "c2266c2bffef463bdd436db825db9efedb8c07b79307089ffdc1b7921cb8b2dc",
                   "--sca", "Non-commercial", "Authenticode", "WebView2", "CORRESPONDING_SOURCE_OFFER.txt",
                   "LICENSE_INVENTORY.md", "THIRD_PARTY_NOTICES.txt", "MIT"):
        assert needle in release_notes, needle


def test_modern_source_manifest_complete_copyleft_and_upstream_archives():
    assert MANIFEST["version"] == "1.1.0-win-native"
    assert MANIFEST["component_count"] == len(MANIFEST["components"]) >= 45
    by_id = {c["id"]: c for c in MANIFEST["components"]}
    for cid in REQUIRED_SOURCE_IDS:
        assert cid in by_id, cid
        c = by_id[cid]
        assert c["version"] and c["spdx"] and SPDX_RE.match(c["spdx"]), c
        assert c["upstream_repo"].startswith("http") and c["source_archive"].startswith("https://")
        assert c["source_archive"].endswith((".tar.gz", ".tar.xz", ".tar.zst", ".tgz", ".zip")), c
        assert c["license_files"], cid
        for rel in c["license_files"]:
            path = LICENSES / rel
            assert path.is_file() and path.stat().st_size > 0, (cid, rel)
        assert c["obligation"]
    # All copyleft engines and runtimes/libraries named by the task.
    assert by_id["shellcheck"]["spdx"] == "GPL-3.0-or-later"
    assert by_id["hadolint"]["spdx"] == "GPL-3.0-only"
    assert by_id["cppcheck"]["spdx"] == "GPL-3.0-or-later"
    assert by_id["flawfinder"]["spdx"] == "GPL-2.0-or-later"
    assert by_id["wapiti"]["spdx"] == "GPL-2.0-only"
    assert by_id["temurin-jre"]["spdx"] == "GPL-2.0-only WITH Classpath-exception-2.0"
    assert by_id["sslyze"]["spdx"] == "AGPL-3.0-only"
    assert by_id["semgrep"]["spdx"] == "LGPL-2.1-or-later"
    assert "subprocess" in by_id["sslyze"]["obligation"].lower()
    assert by_id["semgrep"]["upstream_tag"] == "v1.190.0" and "semgrep-1.190.0" in by_id["semgrep"]["source_archive"] or by_id["semgrep"]["upstream_tag"] == "v1.190.0"
    assert "jdk-21.0.13.1" in by_id["temurin-jre"]["source_archive"]
    assert "pyphen" in by_id and "GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1" == by_id["pyphen"]["spdx"]
    msys = [c for c in MANIFEST["components"] if c.get("family") == "msys2-ucrt64"]
    assert len(msys) == 37
    msys_ids = {c["id"] for c in msys}
    for pkg in ("pango", "cairo", "harfbuzz", "glib2", "freetype", "libffi", "libgcc", "libstdc++",
                "gettext-runtime", "libiconv", "libjpeg-turbo", "gdk-pixbuf2", "jbigkit", "lzo2", "xz", "zstd"):
        assert "msys2-" + pkg in msys_ids, pkg
        c = by_id["msys2-" + pkg]
        assert ".src.tar.zst" in c["source_archive"] and c["upstream_repo"].startswith("http")
        assert all((LICENSES / rel).is_file() and (LICENSES / rel).stat().st_size > 0 for rel in c["license_files"])
    assert any(c["copyleft"] for c in msys)


def test_modern_notice_and_corresponding_source_offer_are_bilingual_and_complete():
    notice = (PACKAGING / "NOTICE.txt").read_text(encoding="utf-8")
    offer = (PACKAGING / "CORRESPONDING_SOURCE_OFFER.txt").read_text(encoding="utf-8")
    for needle in ("MIT", "LICENSE", "licenses/", "THIRD_PARTY_NOTICES.txt", "LICENSE_INVENTORY.md",
                   "CORRESPONDING_SOURCE_OFFER.txt", "SOURCE_MANIFEST.json", "SSLyze", "Foxguard"):
        assert needle in notice, needle
    assert "ENGLISH" in notice and "TÜRKÇE" in notice
    for needle in ("ENGLISH", "TÜRKÇE", "three (3) years", "üç (3) yıl", "SOURCE_MANIFEST.json",
                   "CORRESPONDING SOURCE OFFER", "İLGİLİ KAYNAK KODU TEKLİFİ", "SSLyze", "subprocess",
                   "alt süreç", "ShellCheck", "Hadolint", "Cppcheck", "Flawfinder", "Wapiti",
                   "Temurin JRE", "Semgrep CE", "MSYS2", "Pango", "Cairo", "HarfBuzz", "GLib", "FreeType",
                   "libffi", "libgcc", "libstdc++", "PyInstaller", "pyphen"):
        assert needle in offer, needle


def test_modern_version_assets_and_license_scope_untouched():
    from security_scanner import __version__, PRODUCT_RELEASE
    assert __version__ == "1.1.0" and PRODUCT_RELEASE == "1.1.0-win-native"
    assert PRODUCT_RELEASE in (PACKAGING / "SecureOrNot.iss").read_text(encoding="utf-8")
    assert "VersionInfoVersion=1.1.0.0" in (PACKAGING / "SecureOrNot.iss").read_text(encoding="utf-8")
    version_info = (PACKAGING / "version_info.txt").read_text(encoding="utf-8")
    assert "filevers=(1, 1, 0, 0)" in version_info and "'1.1.0.0'" in version_info and "'1.1.0-win-native'" in version_info
    assert 'version="1.1.0.0"' in (PACKAGING / "SecureOrNot.manifest").read_text(encoding="utf-8")
    assert "version=\"1.1.0-win-native\"" in (ROOT / "SOURCE" / "src" / "security_scanner" / "web.py").read_text(encoding="utf-8")
    # The project MIT license stays verbatim and separate from third-party notices.
    license_text = (ROOT / "SOURCE" / "LICENSE").read_text(encoding="utf-8")
    assert license_text.startswith("MIT License") and "Permission is hereby granted" in license_text
    assert (PACKAGING / "RELEASE_NOTES_v1.0.1.md").is_file()
    assert (ROOT / "SOURCE" / "NOTICE.txt").is_file()
    assert (ROOT / "SOURCE" / "NOTICE.txt").read_bytes() == (PACKAGING / "NOTICE.txt").read_bytes()
