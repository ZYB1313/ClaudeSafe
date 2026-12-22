# -*- coding: utf-8 -*-
"""环境扫描：定位 Claude 桌面端 / Claude Code / Chrome / 已有项目。

只读取路径、版本号等元信息；不读取、不复制任何凭据文件内容。
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path


def find_claude_desktop() -> dict | None:
    """优先 /Applications，再找用户目录安装。返回 {path, kind, version}。"""
    home = Path.home()
    candidates = [
        "/Applications/Claude.app/Contents/MacOS/Claude",
        str(home / "Applications" / "Claude.app" / "Contents" / "MacOS" / "Claude"),
    ]
    # 商店版（Mac App Store）与传统安装同样落在 /Applications，这里复用同一路径探测
    for i, c in enumerate(candidates):
        p = Path(c)
        if p.is_file():
            return {"path": str(p), "kind": "store" if i == 0 else "classic",
                    "version": ""}
    return None


def find_claude_code() -> dict | None:
    """定位 Claude Code：原生安装、npm 全局安装或 PATH。"""
    home = Path.home()
    native = home / ".local" / "bin" / "claude"
    if native.is_file():
        return {"path": str(native), "kind": "native", "version": _claude_version(native)}
    for c in ("/usr/local/bin/claude", "/opt/homebrew/bin/claude"):
        p = Path(c)
        if p.is_file():
            return {"path": str(p), "kind": "npm", "version": _claude_version(p)}
    which = shutil.which("claude")
    if which:
        return {"path": which, "kind": "path", "version": _claude_version(Path(which))}
    return None


def _claude_version(exe: Path) -> str:
    try:
        r = subprocess.run([str(exe), "--version"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=15)
        return (r.stdout or r.stderr).strip()[:80]
    except Exception:
        return ""


def find_chrome() -> str | None:
    for c in (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        str(Path.home() / "Applications" / "Google Chrome.app"
            / "Contents" / "MacOS" / "Google Chrome"),
    ):
        p = Path(c)
        if p.is_file():
            return str(p)
    return None


def find_edge() -> str | None:
    for c in (
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        str(Path.home() / "Applications" / "Microsoft Edge.app"
            / "Contents" / "MacOS" / "Microsoft Edge"),
    ):
        p = Path(c)
        if p.is_file():
            return str(p)
    return None


def claude_data_dirs() -> list[Path]:
    """Claude 桌面端已知的数据目录（仅列出存在者，用于接管提示）。"""
    base = Path.home() / "Library" / "Application Support"
    out = []
    for name in ("Claude", "Claude-3p", "Claude-Data"):
        p = base / name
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
    """检测未走防护代理的 Claude/claude 进程（用于接管提示）。

    macOS 版用 ps 枚举进程（Windows 版走系统进程查询接口）。"""
    try:
        r = subprocess.run(["ps", "-axo", "pid=,ucomm=,command="],
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=25)
        out = r.stdout
    except Exception:
        return []
    procs = []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        pid, name, cmd = parts
        if name.startswith(("Claude", "claude", "node")):
            procs.append({"pid": pid, "name": name, "command": cmd})
    return procs
