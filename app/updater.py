# -*- coding: utf-8 -*-
"""在线更新：从 GitHub 仓库读取 version.json，比对版本后下载安装包并启动安装向导。

更新通道说明（知情使用）：
- 检查与下载走系统直连（GitHub），不经过防护代理链路。
- 只从用户自己配置的仓库地址下载 .msi，安装由 Windows Installer 完成并需要管理员确认。
"""
from __future__ import annotations

import json
import subprocess
import urllib.request
from pathlib import Path

REPO_RAW = "https://raw.githubusercontent.com/ZYB1313/ClaudeSafe/main/"
REPO_MIRROR = "https://cdn.jsdelivr.net/gh/ZYB1313/ClaudeSafe@main/"
UA = "ClaudeSafeGuard-Updater"


def _get(url: str, timeout: int = 25) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_manifest() -> dict:
    last = None
    for base in (REPO_RAW, REPO_MIRROR):
        try:
            return json.loads(_get(base + "version.json").decode("utf-8"))
        except Exception as e:      # 网络抖动/仓库不可达时换镜像
            last = e
    raise RuntimeError("无法连接更新服务器：" + str(last))


def cmp_ver(a: str, b: str) -> int:
    def parts(v):
        out = []
        for x in str(v).strip().split("-")[0].split("."):
            out.append(int(x) if x.strip().isdigit() else 0)
        return (out + [0, 0, 0, 0])[:4]
    pa, pb = parts(a), parts(b)
    return 1 if pa > pb else (-1 if pa < pb else 0)


def check(current: str) -> dict:
    m = fetch_manifest()
    latest = str(m.get("version", "")).strip()
    if not latest:
        raise RuntimeError("更新清单缺少版本号")
    url = str(m.get("url", "")).strip()
    fname = str(m.get("file", "")).strip() or "ClaudeSafeGuard-latest-x64.msi"
    if not url:
        url = REPO_RAW + fname
    return {
        "current": current,
        "latest": latest,
        "has_update": cmp_ver(latest, current) > 0,
        "notes": str(m.get("notes", ""))[:800],
        "url": url,
        "file": fname,
        "size": int(m.get("size") or 0),
    }


def download(url: str, dest: Path, progress=None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        got = 0
        with urllib.request.urlopen(req, timeout=120) as r:
            total = int(r.headers.get("Content-Length") or 0)
            with open(tmp, "wb") as f:
                while True:
                    chunk = r.read(262144)
                    if not chunk:
                        break
                    f.write(chunk)
                    got += len(chunk)
                    if progress and total:
                        progress(got * 100.0 / total)
        if got < 1024 * 1024:
            raise RuntimeError("下载内容过小，安装包可能不完整")
        if tmp.exists():
            tmp.replace(dest)
        return dest
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def launch_msi(path: Path) -> None:
    """启动系统安装向导升级（会弹管理员确认，属正常流程）。"""
    subprocess.Popen(["msiexec.exe", "/i", str(path)],
                     creationflags=0x08000000)
