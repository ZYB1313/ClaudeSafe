# -*- coding: utf-8 -*-
"""守护线程：出口自检 + 泄露熔断 + 未接管进程告警。

- 周期性经防护代理访问 claude.ai/cdn-cgi/trace 与 api.ipify.org，
  核对出口 IP 一致且不为空；任一异常立即熔断（REJECT）并告警。
- 周期性扫描本机 Claude 相关进程，发现未注入防护代理的实例即告警。
- 所有网络请求只走 127.0.0.1 防护代理；绝不直连。
"""
from __future__ import annotations

import base64
import threading
import time
import urllib.request

from discovery import running_claude_processes

TRACE_URL = "https://claude.ai/cdn-cgi/trace"
IP_URL = "https://api.ipify.org?format=json"


def _fetch_via_proxy(url: str, proxy_port: int, timeout: float = 12.0,
                     auth: str = "") -> str:
    proxy = urllib.request.ProxyHandler({
        "http": f"http://127.0.0.1:{proxy_port}",
        "https": f"http://127.0.0.1:{proxy_port}",
    })
    opener = urllib.request.build_opener(proxy)
    headers = {"User-Agent": "ClaudeGuard/1.0"}
    if auth:
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(url, headers=headers)
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def check_exit(proxy_port: int, auth: str = "") -> dict:
    """返回 {ok, ip, loc, detail}。ok=False 时应熔断。auth 为本地代理口 user:pass。"""
    result = {"ok": False, "ip": "", "loc": "", "detail": ""}
    try:
        trace = _fetch_via_proxy(TRACE_URL, proxy_port, auth=auth)
        kv = {}
        for line in trace.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        ip = kv.get("ip", "")
        if not ip:
            result["detail"] = "trace 未返回 IP"
            return result
        result["ip"] = ip
        result["loc"] = kv.get("loc", "")
        result["colo"] = kv.get("colo", "")
    except Exception as e:
        result["detail"] = f"经代理访问 claude.ai 失败: {type(e).__name__}"
        return result
    # 第二源交叉验证（防单点误判）
    try:
        import json as _json
        ip2 = _json.loads(_fetch_via_proxy(IP_URL, proxy_port, timeout=10, auth=auth)).get("ip", "")
        if ip2 and ip2 != result["ip"]:
            result["detail"] = f"双源 IP 不一致: {result['ip']} vs {ip2}"
            return result
    except Exception:
        # 第二源失败不熔断（第一源已成功），仅记录
        result["detail"] = "第二校验源不可达（不影响防护）"
    result["ok"] = True
    return result


class Guardian(threading.Thread):
    def __init__(self, engine, cfg_getter, on_event, stop_event: threading.Event):
        super().__init__(daemon=True, name="guardian")
        self.engine = engine
        self.cfg_getter = cfg_getter
        self.on_event = on_event  # fn(kind, payload)
        self.stop_event = stop_event
        self.broken = False
        self.last_ip = ""
        self.baseline_ip = ""          # 首次验证通过的出口 IP（漂移检测基准）
        self.armed = False             # 先检后放：首次自检通过前流量保持 REJECT
        self.drift = None              # {old, new} 待用户确认的 IP 漂移
        self._was_running = False
        self._proc_warned: set[str] = set()

    def run(self):
        last_check = 0.0
        last_proc_scan = 0.0
        while not self.stop_event.is_set():
            cfg = self.cfg_getter()
            now = time.time()
            running = self.engine.running()
            if running and not self._was_running:
                # 新一轮启动：锁定基准、熔断待命、立即自检（消除未验证窗口）
                self.armed = False
                self.broken = False
                self.baseline_ip = ""
                self.drift = None
                try:
                    self.engine.break_switch(True)
                except Exception:
                    pass
                last_check = 0.0
            if not running and self._was_running:
                self.armed = False
                self.broken = False
            self._was_running = running
            interval = max(15, int(cfg.get("check_interval", 45))) if self.armed else 3
            if running and now - last_check >= interval:
                last_check = now
                self._do_check(cfg)
            if now - last_proc_scan >= 60:
                last_proc_scan = now
                self._scan_processes()
            self.stop_event.wait(2.0)

    def accept_drift(self) -> bool:
        """用户确认新出口 IP：重置基准并恢复放行（由控制器调用）。"""
        if not self.drift:
            return False
        self.baseline_ip = self.drift["new"]
        self.last_ip = self.drift["new"]
        self.drift = None
        try:
            self.engine.break_switch(False)
            self.broken = False
            self.armed = True
        except Exception:
            return False
        self.on_event("recovered", {"ip": self.baseline_ip, "loc": ""})
        return True

    def _do_check(self, cfg):
        port = self.engine.proxy_port
        auth_pair = self.engine.proxy_auth_pair()
        # 熔断期间流量被 REJECT，无法经代理自检；先探测出口链健康度，
        # 恢复前必须重新经代理核对出口 IP（含漂移检查），防止带病放行
        if self.broken:
            if self.drift:
                self.on_event("check_fail", {"ok": False,
                                             "detail": "出口 IP 已变化，等待确认"})
                return
            try:
                d = self.engine.api(
                    "GET",
                    "/proxies/EXIT/delay?url=https%3A%2F%2Fclaude.ai%2Fcdn-cgi%2Ftrace&timeout=5000",
                    timeout=8,
                )
                if isinstance(d, dict) and d.get("delay", 0) > 0:
                    # 临时放行做恢复复核；不通过立即重新熔断
                    self.engine.break_switch(False)
                    res = check_exit(port, auth=auth_pair)
                    if res["ok"] and (not self.baseline_ip or res["ip"] == self.baseline_ip):
                        self.broken = False
                        self.armed = True
                        self.last_ip = res["ip"]
                        self.baseline_ip = self.baseline_ip or res["ip"]
                        self.on_event("recovered", res)
                        return
                    self.engine.break_switch(True)
                    self.engine.close_connections()
                    if res["ok"] and res["ip"] != self.baseline_ip:
                        self.drift = {"old": self.baseline_ip, "new": res["ip"]}
                        self.on_event("drift", self.drift)
                    else:
                        self.on_event("check_fail", {"ok": False,
                                                     "detail": res["detail"] or "恢复复核未通过"})
                    return
            except Exception:
                try:
                    self.engine.break_switch(True)
                except Exception:
                    pass
            self.on_event("check_fail", {"ok": False, "detail": "熔断中，出口仍不可用"})
            return
        res = check_exit(port, auth=auth_pair)
        if res["ok"]:
            if not self.baseline_ip:
                self.baseline_ip = res["ip"]
            elif res["ip"] != self.baseline_ip:
                # 出口 IP 漂移：立即熔断，等待用户确认（静态出口不应换 IP）
                self.drift = {"old": self.baseline_ip, "new": res["ip"]}
                try:
                    self.engine.break_switch(True)
                    self.engine.close_connections()
                    self.broken = True
                except Exception:
                    pass
                self.on_event("drift", self.drift)
                return
            if not self.armed:
                # 先检后放：首次验证通过才放行流量
                try:
                    self.engine.break_switch(False)
                    self.armed = True
                except Exception as e:
                    self.on_event("error", {"detail": f"放行失败: {e}"})
                    return
            self.last_ip = res["ip"]
            self.on_event("check", res)
        else:
            if cfg.get("fail_closed", True) and not self.broken:
                try:
                    self.engine.break_switch(True)
                    self.engine.close_connections()
                    self.broken = True
                    self.on_event("broken", res)
                except Exception as e:
                    self.on_event("error", {"detail": f"熔断失败: {e}"})
            else:
                self.on_event("check_fail", res)

    def _scan_processes(self):
        try:
            procs = running_claude_processes()
        except Exception:
            return
        port = self.engine.proxy_port
        for p in procs:
            cmd = p.get("command") or ""
            name = (p.get("name") or "").lower()
            if name.startswith("node") and not any(
                k in cmd.lower() for k in ("claude-code", "@anthropic-ai", ".local\\bin\\claude", "claude.cmd")
            ):
                continue
            guarded = (f"127.0.0.1:{port}" in cmd) or ("--user-data-dir" in cmd and "ClaudeGuard" in cmd)
            key = p.get("pid", "") + name
            if not guarded and key not in self._proc_warned:
                self._proc_warned.add(key)
                self.on_event("unmanaged", p)
            elif guarded:
                self._proc_warned.discard(key)
