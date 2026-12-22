# -*- mode: python ; coding: utf-8 -*-
# PyInstaller 打包配置（macOS）：onedir → build_mac.sh 再封装为 .app 与 .dmg
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
APP = os.path.join(ROOT, "app")

a = Analysis(
    [os.path.join(APP, "main.py")],
    pathex=[APP],
    binaries=[
        (os.path.join(APP, "bin", "mihomo-amd64"), "bin"),
        (os.path.join(APP, "bin", "mihomo-arm64"), "bin"),
    ],
    datas=[
        (os.path.join(APP, "ui", "index.html"), "ui"),
        (os.path.join(APP, "ui", "styles.css"), "ui"),
        (os.path.join(APP, "ui", "renderer.js"), "ui"),
        (os.path.join(APP, "ui", "leak.html"), "ui"),
        (os.path.join(APP, "ui", "assets"), "ui/assets"),
    ],
    hiddenimports=[
        "webview",
        "webview.platforms.cocoa",
        "proxy_tools",
        "bottle",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "PIL", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
_icns = os.path.join(ROOT, "build", "icon.icns")
exe = EXE(
    pyz,
    a.scripts,
    exclude_binaries=True,
    name="ClaudeSafeGuard",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=_icns if os.path.exists(_icns) else None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="ClaudeSafeGuard",
)
