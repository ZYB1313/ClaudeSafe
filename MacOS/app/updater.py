# -*- coding: utf-8 -*-
"""在线更新：从 GitHub 仓库读取 version.json，比对版本后下载安装包并安装到 Applications。

更新通道说明（知情使用）：
- 检查与下载走系统直连（GitHub），不经过防护代理链路。
- 只从用户自己配置的仓库地址下载 .dmg，安装由 hdiutil 挂载后复制进 /Applications。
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
    # 清单可选携带 mac 子对象：存在时以 mac 字段覆盖顶层（顶层保留 Windows 包信息）
    mac = m.get("mac")
    if isinstance(mac, dict):
        for k in ("file", "url", "size"):
            if mac.get(k):
                m[k] = mac[k]
    latest = str(m.get("version", "")).strip()
    if not latest:
        raise RuntimeError("更新清单缺少版本号")
    url = str(m.get("url", "")).strip()
    fname = str(m.get("file", "")).strip() or "ClaudeSafeGuard-latest.dmg"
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


def launch_installer(path: Path) -> bool:
    """挂载 DMG 并把应用复制进 /Applications；任一步失败返回 False（调用方回退手动拖拽）。"""
    dmg = Path(path)
    if not dmg.is_file():
        return False
    try:
        # 1) 挂载镜像（不弹出访达窗口）
        r = subprocess.run(["hdiutil", "attach", "-nobrowse", "-quiet", str(dmg)],
                           capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            return False
        mount_point = ""
        for line in (r.stdout or "").splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                mount_point = parts[-1].strip()
        volumes = Path("/Volumes")
        app_dir = None
        if mount_point and Path(mount_point).is_dir():
            app_dir = _find_app(Path(mount_point))
        if app_dir is None:      # 挂载点解析失败时按卷名兜底搜索
            for vol in sorted(volumes.iterdir()) if volumes.is_dir() else []:
                app_dir = _find_app(vol)
                if app_dir:
                    break
        if app_dir is None:
            _detach(mount_point or str(dmg))   # 没找到应用也要把已挂载的卷卸掉
            return False
        # 2) 复制应用到 /Applications
        if not mount_point:
            mount_point = str(app_dir.parent)
        cp = subprocess.run(["cp", "-R", "-f", str(app_dir), "/Applications/"],
                            capture_output=True, text=True, timeout=600)
        # 3) 无论复制成败都卸载镜像
        _detach(mount_point)
        return cp.returncode == 0
    except Exception:
        return False


def _find_app(vol: Path) -> Path | None:
    """在挂载卷里找本软件应用包：优先精确名，其次任意含 Claude 的 .app。"""
    exact = vol / "Claude 安全卫士.app"
    if exact.is_dir():
        return exact
    try:
        entries = sorted(vol.iterdir())
    except OSError:
        return None
    for p in entries:
        if p.is_dir() and p.name.endswith(".app") and "Claude" in p.name:
            return p
    return None


def _detach(vol) -> None:
    try:
        subprocess.run(["hdiutil", "detach", "-quiet", str(vol)],
                       capture_output=True, text=True, timeout=120)
    except Exception:
        pass
