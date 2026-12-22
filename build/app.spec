# -*- mode: python ; coding: utf-8 -*-
# PyInstaller 打包配置：onedir 模式，便于 MSI 收纳
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
APP = os.path.join(ROOT, "app")

a = Analysis(
    [os.path.join(APP, "main.py")],
    pathex=[APP],
    binaries=[(os.path.join(APP, "bin", "mihomo.exe"), "bin")],
    datas=[
        (os.path.join(APP, "ui", "index.html"), "ui"),
        (os.path.join(APP, "ui", "styles.css"), "ui"),
        (os.path.join(APP, "ui", "renderer.js"), "ui"),
        (os.path.join(APP, "ui", "leak.html"), "ui"),
        (os.path.join(APP, "ui", "assets"), "ui/assets"),
    ],
    hiddenimports=[
        "webview",
        "webview.platforms.edgechromium",
        "clr_loader",
        "pythonnet",
        "proxy_tools",
        "bottle",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "PIL", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    exclude_binaries=True,
    name="ClaudeSafeGuard",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=os.path.join(APP, "ui", "assets", "icon.ico"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="ClaudeSafeGuard",
)
