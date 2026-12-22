# -*- coding: utf-8 -*-
"""强制式出站防护：Windows 防火墙按程序阻断 Claude 直连。

协作式防护（环境变量/启动参数）可被任意子进程无视；本模块用系统防火墙
出站 BLOCK 规则把 Claude 桌面端/原生 CLI 的直连通道物理封死：
- 阻断规则命中的程序无法直接联网（防火墙优先于放行）。
- 隔离实例经 127.0.0.1 代理转发，出站由 mihomo 完成，不受影响。
- mihomo.exe 显式 ALLOW，保证防护核心自身可连出口。

安装/移除规则需管理员权限：通过一次 UAC 弹窗批量执行，用户可随时移除。
Chrome/Edge 与日常共用可执行文件，默认不加规则（可选开启，会影响日常使用）。
"""
from __future__ import annotations

import subprocess
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000
RULE_PREFIX = "ClaudeGuard-"


def rule_specs(scan: dict, core_binary: Path | str,
               include_browsers: bool = False) -> list[dict]:
    """根据环境扫描结果生成规则清单（只读，不改系统）。"""
    specs = []
    core = Path(core_binary)
    if core.is_file():
        specs.append({"name": RULE_PREFIX + "AllowCore", "action": "allow",
                      "program": str(core.resolve())})
    desktop = scan.get("desktop")
    if isinstance(desktop, dict):
        desktop = desktop.get("path")
    if desktop and Path(desktop).is_file():
        specs.append({"name": RULE_PREFIX + "BlockDesktop", "action": "block",
                      "program": str(Path(desktop).resolve())})
    code = scan.get("code")
    if isinstance(code, dict):
        code = code.get("path")
    if code:
        cp = Path(code)
        # 原生 CLI（claude.exe）按程序阻断；.cmd 包装器最终由 node.exe 执行，
        # node 与日常共用不阻断，靠 fail-closed 垫片 + 环境变量约束。
        if cp.suffix.lower() == ".exe" and cp.is_file():
            specs.append({"name": RULE_PREFIX + "BlockCode", "action": "block",
                          "program": str(cp.resolve())})
    if include_browsers:
        for kind, rule in (("chrome", "BlockChrome"), ("edge", "BlockEdge")):
            exe = scan.get(kind)
            if isinstance(exe, dict):
                exe = exe.get("path")
            if exe and Path(exe).is_file():
                specs.append({"name": RULE_PREFIX + rule, "action": "block",
                              "program": str(Path(exe).resolve())})
    return specs


def build_commands(specs: list[dict], remove: bool = False) -> list[str]:
    cmds = []
    for s in specs:
        if remove:
            cmds.append(f'netsh advfirewall firewall delete rule name="{s["name"]}"')
        else:
            cmds.append(f'netsh advfirewall firewall delete rule name="{s["name"]}" >nul 2>&1')
            cmds.append(
                f'netsh advfirewall firewall add rule name="{s["name"]}" '
                f'dir=out action={s["action"]} program="{s["program"]}" '
                f'enable=yes profile=any'
            )
    return cmds


def status() -> dict:
    """查询本软件规则的安装情况（只读）。"""
    names = [RULE_PREFIX + n for n in
             ("AllowCore", "BlockDesktop", "BlockCode", "BlockChrome", "BlockEdge")]
    out = {"installed": [], "missing": []}
    for n in names:
        try:
            r = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={n}"],
                capture_output=True, text=True, encoding="gbk", errors="replace",
                timeout=15, creationflags=CREATE_NO_WINDOW,
            )
            text = (r.stdout or "") + (r.stderr or "")
            if r.returncode == 0 and ("没有" not in text and "No rules" not in text):
                out["installed"].append(n)
            else:
                out["missing"].append(n)
        except Exception:
            out["missing"].append(n)
    return out


def run_elevated(cmds: list[str]) -> bool:
    """通过一次 UAC 提权弹窗批量执行规则命令；返回是否已发起。"""
    if not cmds:
        return False
    import base64
    import tempfile
    from config import app_home
    bat = app_home() / "firewall-task.cmd"
    bat.write_text("@echo off\r\n" + "\r\n".join(cmds) + "\r\n", encoding="gbk",
                   errors="replace")
    ps = (
        f"$p = Start-Process -FilePath '{bat}' -Verb RunAs -WindowStyle Hidden "
        f"-Wait -PassThru; exit $p.ExitCode"
    )
    enc = base64.b64encode(ps.encode("utf-16-le")).decode()
    subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
        creationflags=CREATE_NO_WINDOW,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return True