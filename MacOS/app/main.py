# -*- coding: utf-8 -*-
"""Claude 安全卫士 · 入口

原生 WKWebView 窗口 + 后台线程引擎，无 Electron / 无 Docker，低占用不卡顿。
所有耗时操作（引擎启停、环境扫描、出口自检）均在后台线程执行，UI 永不阻塞。
"""
from __future__ import annotations

import platform
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import config as C
from api import ApiServer
from controller import Controller
from engine import Engine

# mihomo 二进制按 CPU 架构选择（macOS 无 .exe 后缀）
BIN_NAME = "mihomo-arm64" if platform.machine() == "arm64" else "mihomo-amd64"
BIN = Path(__file__).parent / "bin" / BIN_NAME
LOCK_NAME = "guard.lock"
_LOCK_FD = None  # 持有锁文件描述符，防止被 GC 关闭导致单实例失效


def _base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).parent


def _single_instance() -> bool:
    """flock 独占锁：Windows 版用命名互斥量，macOS 等效改用锁文件。"""
    global _LOCK_FD
    import fcntl
    import os as _os
    path = C.app_home() / LOCK_NAME
    try:
        fd = _os.open(str(path), _os.O_CREAT | _os.O_RDWR, 0o600)
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, OSError):
        _os.close(fd)
        return False
    _LOCK_FD = fd  # 常驻模块级全局，进程退出前不释放
    return True


def _osa_escape(text: str) -> str:
    """转义 AppleScript 字符串里的反斜杠与双引号。"""
    return (text or "").replace("\\", "\\\\").replace('"', '\\"')


def _notify(title: str, body: str):
    try:
        import subprocess
        script = (f'display dialog "{_osa_escape(body)}" with title '
                  f'"{_osa_escape(title)}" buttons {{"好"}} default button "好"')
        subprocess.run(["osascript", "-e", script],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=120, check=False)
    except Exception:
        pass


def main():
    if not _single_instance():
        _notify("Claude 安全卫士", "Claude 安全卫士已在运行，请勿重复打开。")
        return

    base = _base_dir()
    bin_path = base / "bin" / BIN_NAME
    if not bin_path.is_file():
        bin_path = Path(__file__).parent / "bin" / BIN_NAME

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
        webview.start(debug=False)
    finally:
        ctrl.shutdown()
        try:
            api.stop()
        except Exception:
            pass


if __name__ == "__main__":
    main()
