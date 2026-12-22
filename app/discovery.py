# -*- coding: utf-8 -*-
"""环境扫描：定位 Claude 桌面端 / Claude Code / Chrome / 已有项目。

只读取路径、版本号等元信息；不读取、不复制任何凭据文件内容。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000


def _ps(script: str, timeout: int = 20) -> str:
    exe = shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    # 强制 PowerShell 以 UTF-8 输出，避免中文系统 GBK 解码异常
    script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
    r = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    return r.stdout.strip()


def find_claude_desktop() -> dict | None:
    """优先商店版（Appx），再找传统安装路径。返回 {path, kind, version}。"""
    try:
        out = _ps(
            "Get-AppxPackage *Claude* | ForEach-Object { $_.InstallLocation + '|' + $_.Version }"
        )
        for line in out.splitlines():
            if "|" in line:
                loc, ver = line.rsplit("|", 1)
                exe = Path(loc) / "app" / "Claude.exe"
                if exe.is_file():
                    return {"path": str(exe), "kind": "store", "version": ver}
                exe = Path(loc) / "Claude.exe"
                if exe.is_file():
                    return {"path": str(exe), "kind": "store", "version": ver}
    except Exception:
        pass
    local = os.environ.get("LOCALAPPDATA", "")
    pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    candidates = [
        Path(local) / "Programs" / "Claude" / "Claude.exe",
        Path(local) / "AnthropicClaude" / "Claude.exe",
        Path(local) / "Claude" / "Claude.exe",
        Path(pf) / "Claude" / "Claude.exe",
        Path(pf) / "AnthropicClaude" / "Claude.exe",
    ]
    for c in candidates:
        if c.is_file():
            return {"path": str(c), "kind": "classic", "version": ""}
    alias = Path(local) / "Microsoft" / "WindowsApps" / "claude-desktop.exe"
    if alias.is_file():
        return {"path": str(alias), "kind": "alias", "version": ""}
    return None


def find_claude_code() -> dict | None:
    """定位 Claude Code：原生安装或 npm 全局安装。"""
    home = Path.home()
    native = home / ".local" / "bin" / "claude.exe"
    if native.is_file():
        return {"path": str(native), "kind": "native", "version": _claude_version(native)}
    native_sh = home / ".local" / "bin" / "claude"
    if native_sh.is_file() and os.name != "nt":
        return {"path": str(native_sh), "kind": "native", "version": ""}
    appdata = os.environ.get("APPDATA", "")
    for name in ("claude.cmd", "claude.ps1", "claude"):
        p = Path(appdata) / "npm" / name
        if p.is_file():
            return {"path": str(p), "kind": "npm", "version": _claude_version(p)}
    which = shutil.which("claude")
    if which:
        return {"path": which, "kind": "path", "version": _claude_version(Path(which))}
    return None


def _claude_version(exe: Path) -> str:
    try:
        r = subprocess.run([str(exe), "--version"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           timeout=15, creationflags=CREATE_NO_WINDOW)
        return (r.stdout or r.stderr).strip()[:80]
    except Exception:
        return ""


def find_chrome() -> str | None:
    pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
    local = os.environ.get("LOCALAPPDATA", "")
    for c in (
        Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(local) / "Google" / "Chrome" / "Application" / "chrome.exe",
    ):
        if c.is_file():
            return str(c)
    return None


def find_edge() -> str | None:
    pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
    pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    for c in (
        Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
    ):
        if c.is_file():
            return str(c)
    return None


def claude_data_dirs() -> list[Path]:
    """Claude 桌面端已知的数据目录（仅列出存在者，用于接管提示）。"""
    appdata = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
    out = []
    for name in ("Claude", "Claude-3p", "Claude-Data"):
        p = appdata / name
        if p.is_dir():
            out.append(p)
    return out


def claude_projects() -> list[dict]:
    """从 ~/.claude.json 的 projects 键读取已有项目路径（只取路径，不读其他内容）。"""
    f = Path.home() / ".claude.json"
    if not f.is_file():
        return []
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        projects = data.get("projects")
        if isinstance(projects, dict):
            out = []
            for p in projects.keys():
                pp = Path(p)
                out.append({"path": str(pp), "exists": pp.is_dir()})
            return out
    except (OSError, ValueError):
        pass
    return []


def scan_all() -> dict:
    return {
        "desktop": find_claude_desktop(),
        "code": find_claude_code(),
        "chrome": find_chrome(),
        "edge": find_edge(),
        "data_dirs": [str(p) for p in claude_data_dirs()],
        "projects": claude_projects(),
        "node": shutil.which("node"),
    }


def running_claude_processes() -> list[dict]:
    """检测未走防护代理的 Claude/claude 进程（用于接管提示）。"""
    try:
        out = _ps(
            "Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(Claude|claude|node)' } "
            "| ForEach-Object { $_.ProcessId.ToString() + '|' + $_.Name + '|' + $_.CommandLine }",
            timeout=25,
        )
    except Exception:
        return []
    procs = []
    for line in out.splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            pid, name, cmd = parts
            procs.append({"pid": pid, "name": name, "command": cmd})
    return procs
