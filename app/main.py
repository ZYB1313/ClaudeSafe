# -*- coding: utf-8 -*-
"""Claude 安全卫士 · 入口

原生 WebView2 窗口 + 后台线程引擎，无 Electron / 无 Docker，低占用不卡顿。
所有耗时操作（引擎启停、环境扫描、出口自检）均在后台线程执行，UI 永不阻塞。
"""
from __future__ import annotations

import ctypes
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import config as C
from api import ApiServer
from controller import Controller
from engine import Engine

BIN = Path(__file__).parent / "bin" / "mihomo.exe"
MUTEX_NAME = "ClaudeGuard_SingleInstance_v1"


def _base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).parent


def _single_instance() -> bool:
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW(None, False, MUTEX_NAME)
    return kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS


def _notify(title: str, body: str):
    try:
        ctypes.windll.user32.MessageBoxW(None, body, title, 0x40)
    except Exception:
        pass


def main():
    if not _single_instance():
        ctypes.windll.user32.MessageBoxW(
            None, "Claude 安全卫士已在运行，请勿重复打开。", "Claude 安全卫士", 0x40)
        return

    base = _base_dir()
    bin_path = base / "bin" / "mihomo.exe"
    if not bin_path.is_file():
        bin_path = Path(__file__).parent / "bin" / "mihomo.exe"

    engine = Engine(bin_path, lambda m: None)
    ctrl = Controller(engine, notify=lambda t, b: threading.Thread(
        target=_notify, args=(t, b), daemon=True).start())
    engine.log = ctrl.log

    api = ApiServer(ctrl.api_state, ctrl.api_actions())
    try:
        api.start()
    except OSError as e:
        _notify("启动失败", f"本地控制接口无法启动：{e}")
        ctrl.shutdown()
        return
    ctrl.log(f"本地控制台已就绪（仅 127.0.0.1，令牌鉴权）")

    import webview
    window = webview.create_window(
        "Claude 安全卫士",
        url=api.url,
        width=1240, height=860,
        min_size=(960, 640),
        background_color="#0b1018",
        confirm_close=False,
    )

    closed = threading.Event()

    def on_closed():
        closed.set()

    window.events.closed += on_closed

    def watcher():
        closed.wait()
        ctrl.shutdown()
        try:
            api.stop()
        except Exception:
            pass

    threading.Thread(target=watcher, daemon=True, name="shutdown").start()

    try:
        webview.start(gui="edgechromium", debug=False)
    finally:
        ctrl.shutdown()
        try:
            api.stop()
        except Exception:
            pass


if __name__ == "__main__":
    main()
