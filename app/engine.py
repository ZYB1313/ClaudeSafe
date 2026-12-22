# -*- coding: utf-8 -*-
"""代理引擎：生成 mihomo 配置（入口→静态出口链 + fake-ip DNS + 故障熔断），管理核心进程。

安全设计：
- 全部规则 MATCH,PROXY，PROXY 组只含出口链，无 DIRECT 兜底 —— 配置层面杜绝直连。
- fallback 组以 https://claude.ai 为健康探针，出口链失效自动切换 REJECT（断网保护）。
- fake-ip DNS：域名解析全部由代理链远端完成，本机不向 ISP 泄露查询。
- 控制端口仅绑定 127.0.0.1 并带随机密钥。
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from config import ProxySpec, app_home, parse_proxy_url

ENGINE_DIR = app_home() / "engine"
CREATE_NO_WINDOW = 0x08000000


def _harden_acl(path: Path) -> None:
    """收紧文件 ACL：仅当前用户与 SYSTEM 可访问（尽力而为，失败不影响功能）。"""
    user = os.environ.get("USERNAME", "")
    if not user:
        return
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r",
         f"{user}:F", "SYSTEM:F"],
        capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW,
    )


def _yaml_str(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_config(entry: ProxySpec | None, exit_spec: ProxySpec,
                 proxy_port: int, control_port: int, secret: str,
                 allow_lan: bool = False, auth: str = "") -> str:
    """生成 mihomo YAML 配置文本。entry 为空时出口直连（仍强制走出口）。
    auth 非空时本地代理口启用 user:pass 鉴权，防本机其他程序借道。"""
    lines = [
        f"mixed-port: {proxy_port}",
        f"allow-lan: {'true' if allow_lan else 'false'}",
        "bind-address: '*'",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "unified-delay: true",
        f"external-controller: 127.0.0.1:{control_port}",
        f"secret: {_yaml_str(secret)}",
    ]
    if auth:
        lines += ["authentication:", f"  - {_yaml_str(auth)}"]
    lines += [
        "profile:",
        "  store-selected: false",
        "  store-fake-ip: true",
        "dns:",
        "  enable: true",
        "  listen: 127.0.0.1:1053",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  fake-ip-filter:",
        "    - '*.lan'",
        "    - '*.local'",
        "    - 'localhost.ptlogin2.qq.com'",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  nameserver:",
        "    - 'https://1.1.1.1/dns-query#PROXY'",
        "    - 'https://8.8.8.8/dns-query#PROXY'",
        "  proxy-server-nameserver:",
        "    - 'https://223.5.5.5/dns-query'",
        "proxies:",
    ]
    if entry is not None:
        lines += [
            '  - name: "ENTRY"',
            f"    type: {entry.scheme}",
            f"    server: {_yaml_str(entry.host)}",
            f"    port: {entry.port}",
            "    udp: true",
        ]
        if entry.has_auth:
            lines.append(f"    username: {_yaml_str(entry.username)}")
            lines.append(f"    password: {_yaml_str(entry.password)}")
    lines += [
        '  - name: "EXIT"',
        f"    type: {exit_spec.scheme}",
        f"    server: {_yaml_str(exit_spec.host)}",
        f"    port: {exit_spec.port}",
        "    udp: true",
    ]
    if entry is not None:
        lines.append('    dialer-proxy: "ENTRY"')
    if exit_spec.has_auth:
        lines.append(f"    username: {_yaml_str(exit_spec.username)}")
        lines.append(f"    password: {_yaml_str(exit_spec.password)}")
    lines += [
        "proxy-groups:",
        '  - name: "PROXY"',
        "    type: select",
        "    proxies:",
        '      - "EXIT"',
        '      - "REJECT"',
        "rules:",
        "  - MATCH,PROXY",
        "",
    ]
    return "\n".join(lines)


class Engine:
    """mihomo 进程管理器（后台线程操作，不阻塞 UI）。"""

    def __init__(self, binary: Path, log):
        self.binary = Path(binary)
        self.log = log
        self.proc: subprocess.Popen | None = None
        self.secret = ""
        self.control_port = 0
        self.proxy_port = 0
        self.auth_user = ""
        self.auth_pass = ""
        self._lock = threading.Lock()
        self._job = None
        self.last_error = ""

    def proxy_auth_url(self) -> str:
        """带鉴权的本地代理地址（供环境变量注入）；未启动时返回空。"""
        if not self.proxy_port or not self.auth_user:
            return ""
        from urllib.parse import quote
        return (f"http://{quote(self.auth_user, safe='')}:{quote(self.auth_pass, safe='')}"
                f"@127.0.0.1:{self.proxy_port}")

    def proxy_auth_pair(self) -> str:
        """本地代理口鉴权 user:pass；未启动时返回空。"""
        if not self.auth_user:
            return ""
        return f"{self.auth_user}:{self.auth_pass}"

    def _attach_job(self, proc) -> None:
        """把核心进程放入 Job Object：本软件进程死亡时核心随之终止（看门狗）。"""
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            job = k32.CreateJobObjectW(None, None)
            if not job:
                return

            class _Basic(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                            ("PerJobUserTimeLimit", ctypes.c_int64),
                            ("LimitFlags", ctypes.c_uint32),
                            ("MinimumWorkingSetSize", ctypes.c_size_t),
                            ("MaximumWorkingSetSize", ctypes.c_size_t),
                            ("ActiveProcessLimit", ctypes.c_uint32),
                            ("Affinity", ctypes.c_size_t),
                            ("PriorityClass", ctypes.c_uint32),
                            ("SchedulingClass", ctypes.c_uint32)]

            class _Io(ctypes.Structure):
                _fields_ = [(n, ctypes.c_uint64) for n in
                            ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                             "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

            class _Extended(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", _Basic),
                            ("IoInfo", _Io),
                            ("ProcessMemoryLimit", ctypes.c_size_t),
                            ("JobMemoryLimit", ctypes.c_size_t),
                            ("PeakProcessMemoryUsed", ctypes.c_size_t),
                            ("PeakJobMemoryUsed", ctypes.c_size_t)]

            info = _Extended()
            info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(job)
                return
            handle = int(proc._handle)
            if not k32.AssignProcessToJobObject(job, handle):
                k32.CloseHandle(job)
                return
            self._job = job
        except Exception:
            self._job = None

    def _close_job(self) -> None:
        if self._job:
            try:
                import ctypes
                ctypes.windll.kernel32.CloseHandle(self._job)
            except Exception:
                pass
            self._job = None

    # ---------- 进程 ----------
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, entry_url: str, exit_url: str, proxy_port: int,
              control_port: int, allow_lan: bool = False) -> None:
        with self._lock:
            if self.running():
                raise RuntimeError("防护引擎已在运行")
            if not self.binary.is_file():
                raise RuntimeError(f"缺少核心组件: {self.binary.name}")
            exit_spec = parse_proxy_url(exit_url, allow_http=False)
            entry_spec = parse_proxy_url(entry_url, allow_http=True) if entry_url.strip() else None
            if proxy_port == control_port:
                raise ValueError("代理端口与控制端口不能相同")
            ENGINE_DIR.mkdir(parents=True, exist_ok=True)
            self.secret = secrets.token_hex(16)
            self.auth_user = "guard"
            self.auth_pass = secrets.token_hex(12)
            cfg_text = build_config(entry_spec, exit_spec, proxy_port,
                                    control_port, self.secret, allow_lan,
                                    auth=f"{self.auth_user}:{self.auth_pass}")
            cfg_file = ENGINE_DIR / "config.yaml"
            cfg_file.write_text(cfg_text, encoding="utf-8")
            try:
                _harden_acl(cfg_file)
            except Exception:
                pass
            log_file = open(ENGINE_DIR / "engine.log", "ab", buffering=0)
            try:
                self.proc = subprocess.Popen(
                    [str(self.binary), "-d", str(ENGINE_DIR), "-f", str(cfg_file)],
                    stdout=log_file, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
                self._attach_job(self.proc)
            finally:
                log_file.close()
            self.proxy_port = proxy_port
            self.control_port = control_port
            self.last_error = ""
        # 等待就绪（最多 12 秒）
        deadline = time.time() + 12
        while time.time() < deadline:
            if not self.running():
                tail = self._log_tail()
                self.last_error = f"核心进程提前退出: {tail}"
                raise RuntimeError(self.last_error)
            try:
                self.api("GET", "/version", timeout=1.5)
                self.log("防护引擎已就绪")
                return
            except Exception:
                time.sleep(0.4)
        self.stop()
        self.last_error = "核心进程未能在 12 秒内就绪"
        raise RuntimeError(self.last_error)

    def stop(self) -> None:
        with self._lock:
            p = self.proc
            self.proc = None
            self.auth_user = ""
            self.auth_pass = ""
            self._close_job()
        if p is not None and p.poll() is None:
            try:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3)
            except OSError:
                pass
        self.log("防护引擎已停止")

    def _log_tail(self, n: int = 800) -> str:
        try:
            data = (ENGINE_DIR / "engine.log").read_bytes()[-n:]
            return data.decode("utf-8", "replace").strip()
        except OSError:
            return ""

    # ---------- 控制 API ----------
    def api(self, method: str, path: str, payload: dict | None = None,
            timeout: float = 4.0):
        url = f"http://127.0.0.1:{self.control_port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.secret}")
        if data:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return json.loads(body) if body else None

    def break_switch(self, broken: bool) -> None:
        """熔断：broken=True 强制 REJECT（全断网）；False 恢复 fallback 自动判定。"""
        target = "REJECT" if broken else "EXIT"
        self.api("PUT", "/proxies/PROXY", {"name": target})

    def proxy_alive(self) -> bool:
        """当前 PROXY 组是否选中了可用出口（而非 REJECT）。"""
        try:
            info = self.api("GET", "/proxies/PROXY")
            return info.get("now") == "EXIT"
        except Exception:
            return False

    def close_connections(self) -> None:
        try:
            self.api("DELETE", "/connections")
        except Exception:
            pass
