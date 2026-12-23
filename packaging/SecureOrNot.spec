# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).parent if Path(SPECPATH).name == "packaging" else Path(SPECPATH)
if not (ROOT / "SOURCE").is_dir():
    ROOT = Path(r"C:\Projects\SecureOrNot-WindowsNative")
SRC = ROOT / "SOURCE" / "src"
PKG = SRC / "security_scanner"

datas = [
    (str(PKG / "templates"), "security_scanner/templates"),
    (str(PKG / "static"), "security_scanner/static"),
    (str(PKG / "pdf_render.py"), "security_scanner"),
    (str(PKG / "adapters" / "pip_audit_offline.py"), "security_scanner/adapters"),
]
binaries = []
hiddenimports = []
for pkg in ("webview", "clr_loader", "pythonnet"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h
hiddenimports += collect_submodules("security_scanner")
hiddenimports += [
    "uvicorn.logging", "uvicorn.loops.auto", "uvicorn.loops.asyncio", "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl", "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.websockets_impl", "uvicorn.protocols.websockets.wsproto_impl",
    "uvicorn.lifespan.on", "uvicorn.lifespan.off", "fastapi", "starlette", "pydantic", "jinja2",
    "multipart", "python_multipart", "webview.platforms.edgechromium", "webview.platforms.winforms",
    "clr_loader.ffi", "clr_loader.ffi.hostfxr", "clr_loader.ffi.netfx", "clr_loader.netfx",
]

a = Analysis(
    [str(ROOT / "scripts" / "desktop_app.py")],
    pathex=[str(SRC), str(ROOT / "scripts")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "playwright", "test", "tests"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SecureOrNot",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "packaging" / "SecureOrNot.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    manifest=str(ROOT / "packaging" / "SecureOrNot.manifest"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="SecureOrNot",
)
