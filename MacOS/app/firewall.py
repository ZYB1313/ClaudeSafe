# -*- coding: utf-8 -*-
"""强制式出站防护：macOS「blackhole 路由」等效方案。

macOS 没有 Windows 那种「按程序」的出站防火墙规则，
无法只对 Claude 桌面端/CLI 下单向阻断。等效做法是按「目标地址」阻断：
- 解析 Claude/Anthropic 域名得到的 IPv4，逐条加入 -blackhole 路由，
  于是本机任何程序直连 Claude 服务都会失败（比按程序阻断更彻底）。
- 经 mihomo 连接你自己的出口代理不受影响：出口代理地址不在阻断清单内，
  流量由 mihomo 从远端发起，本机这条 blackhole 路由不参与。
- 隔离实例仍靠 --proxy-server / 环境变量注入走 127.0.0.1 本地代理口。

安装/移除需要管理员权限：通过一次 osascript 提权弹窗（等价 UAC）批量执行，
用户可随时移除。加过的 IP 记录在 firewall_state.json，供状态查询与回滚。
"""
from __future__ import annotations

import json
import re
import socket
import subprocess
import threading
from pathlib import Path

from config import app_home

RULE_PREFIX = "ClaudeGuard-"          # 规则名公共前缀，与 Windows 版标识保持同源
BLOCK_PREFIX = "blackhole:"           # 阻断目标标识：规则名里的地址段即 blackhole:<ip>
RULE_NAME_PREFIX = RULE_PREFIX + "Block-"   # 界面按 "Block" 子串统计已启用的阻断条目
STATE_FILE = "firewall_state.json"
DOMAINS = (
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "www.anthropic.com",
    "claude.com",
    "setup.anthropic.com",
)
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def rule_name(ip: str) -> str:
    """规则名：ClaudeGuard-Block-blackhole:<ip>，界面与状态文件共用同一标识。"""
    return RULE_NAME_PREFIX + BLOCK_PREFIX + ip


def ip_from_name(name: str) -> str:
    """从规则名取回 IP；非本方案命名（如回退占位名）返回空串。"""
    text = str(name or "")
    idx = text.find(BLOCK_PREFIX)
    if idx < 0:
        return ""
    ip = text[idx + len(BLOCK_PREFIX):].split("/")[0].strip()
    return ip if _IP_RE.match(ip) else ""


def state_path() -> Path:
    return app_home() / STATE_FILE


def _load_state() -> list[str]:
    """读取已安装的 blackhole 路由 IP 清单。"""
    try:
        data = json.loads(state_path().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            ips = data.get("ips") or []
        elif isinstance(data, list):
            ips = data
        else:
            ips = []
        return [str(x) for x in ips if _IP_RE.match(str(x))]
    except (OSError, ValueError):
        return []


def _save_state(ips: list[str]) -> None:
    try:
        state_path().write_text(json.dumps({"ips": ips}, ensure_ascii=False, indent=2),
                                encoding="utf-8")
        try:
            state_path().chmod(0o600)
        except OSError:
            pass
    except OSError:
        pass


def _clear_state() -> None:
    try:
        state_path().unlink()
    except OSError:
        pass


def resolve_ips() -> list[str]:
    """解析域名清单中的 IPv4，返回去重且稳定排序的 IP 列表。"""
    found: set[str] = set()
    for host in DOMAINS:
        try:
            for family, _t, _p, _c, sa in socket.getaddrinfo(host, None, socket.AF_INET):
                if family == socket.AF_INET and sa[0]:
                    found.add(sa[0])
        except OSError:
            continue
    return sorted(found)


def rule_specs(scan: dict, core_binary: Path | str,
               include_browsers: bool = False) -> list[dict]:
    """生成阻断清单（只读，不改系统）。

    macOS 按目标 IP 阻断，与具体程序无关，因此 scan / include_browsers 仅作
    参数兼容保留：阻断对所有本机程序生效，也包含 Chrome/Edge。"""
    specs = []
    for ip in resolve_ips():
        specs.append({"name": rule_name(ip), "action": "block", "ip": ip})
    return specs


def build_commands(specs: list[dict], remove: bool = False) -> list[str]:
    """把清单翻译成 route 命令串；remove=True 时回滚已加过的路由。"""
    cmds = []
    if remove:
        # 回滚以状态文件为准：控制器传入的 name 可能只是回退占位，不含真实 IP
        ips = {s.get("ip") for s in specs if s.get("ip")}
        for s in specs:
            ip = ip_from_name(s.get("name"))
            if ip:
                ips.add(ip)
        ips.update(_load_state())
        for ip in sorted(x for x in ips if x and _IP_RE.match(str(x))):
            cmds.append(f"route -q delete -blackhole {ip}/32")
        return cmds
    for s in specs:
        ip = s.get("ip") or ip_from_name(s.get("name"))
        if not _IP_RE.match(str(ip)):
            continue
        cmds.append(f"route -q add -blackhole {ip}/32")
    return cmds


def status() -> dict:
    """查询 blackhole 路由的安装情况（只读）。"""
    out = {"installed": [], "missing": []}
    ips = _load_state()
    if not ips:
        # 从未安装过：按当前解析结果展示为「未安装」，供界面提示可安装
        out["missing"] = [rule_name(ip) for ip in resolve_ips()]
        return out
    for ip in ips:
        name = rule_name(ip)
        try:
            r = subprocess.run(["route", "-n", "get", ip],
                               capture_output=True, text=True, timeout=10)
            # 必须命中 blackhole 路由才算生效（普通可达路由 returncode 同样为 0）
            if r.returncode == 0 and "blackhole" in (r.stdout or "").lower():
                out["installed"].append(name)
            else:
                out["missing"].append(name)
        except Exception:
            out["missing"].append(name)
    return out


def _sh_escape(text: str) -> str:
    """把 shell 命令串安全嵌入 AppleScript 的双引号字符串。"""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _added_ips(cmds: list[str]) -> list[str]:
    """从 route add 命令串里取回本次要阻断的 IP。"""
    out = []
    for c in cmds:
        if "-blackhole" not in c:
            continue
        ip = c.split("-blackhole", 1)[1].split()[0].split("/")[0]
        if _IP_RE.match(ip):
            out.append(ip)
    return sorted(set(out))


def run_elevated(cmds: list[str]) -> bool:
    """发起一次管理员授权弹窗批量执行路由命令；返回是否已发起。

    Windows 版靠一次系统授权弹窗批量提权；macOS 等效改用 osascript 的
    do shell script ... with administrator privileges。
    弹窗确认前不阻塞界面，故后台等待执行结果再落盘状态文件。"""
    if not cmds:
        return False
    script = "do shell script \"%s\" with administrator privileges" % _sh_escape("; ".join(cmds))
    removing = any("delete -blackhole" in c for c in cmds)
    added = _added_ips(cmds)
    try:
        proc = subprocess.Popen(["osascript", "-e", script],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        return False

    def finish():
        try:
            code = proc.wait(timeout=600)
        except Exception:
            return
        if code != 0:
            return                     # 用户取消或执行失败：不改状态，界面仍显示原样
        if removing:
            _clear_state()
        elif added:
            _save_state(added)

    threading.Thread(target=finish, daemon=True, name="firewall-result").start()
    return True
