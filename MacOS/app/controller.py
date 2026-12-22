# -*- coding: utf-8 -*-
"""防护控制器：引擎 + 守护 + 接管动作 + 本地接口状态。无 GUI 依赖。

所有耗时操作走后台线程；同一时刻只允许一个互斥操作（开关防护/扫描），
启动类动作（浏览器/桌面端/Code）不互斥但记录在案，供前端展示。
"""
from __future__ import annotations

import hashlib
import queue
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

import config as C
import discovery as D
import firewall as F
import launchers as L
import updater
from engine import Engine
from guardian import Guardian

VERSION = "1.1.1"


class Controller:
    def __init__(self, engine: Engine, notify=None):
        self.engine = engine
        self.notify = notify or (lambda title, body: None)
        self.cfg = C.load_config()
        self.events: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.guardian = Guardian(engine, lambda: self.cfg,
                                 lambda k, p: self.events.put((k, p)), self.stop_event)
        self.scan: dict = {}
        self.exit_info = {"ip": "", "loc": "", "status": "未启动"}
        self.busy = False
        self.busy_what = ""
        self.log_lines: list[str] = []
        self._lock = threading.Lock()
        self._launched: dict[str, dict] = {}   # kind -> {pid, at}
        self._proc_cache: tuple[float, list] = (0.0, [])
        self._fw_cache: dict = {"installed": [], "missing": []}
        self._fw_ts = 0.0
        self._update: dict = {"state": "idle"}
        self.guardian.start()
        self.log("Claude 安全卫士已启动（本地防护，不上传任何数据）")
        self.rescan()

    # ---------- 日志 ----------
    def log(self, msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self.log_lines.append(line)
        self.log_lines = self.log_lines[-400:]
        self.events.put(("log", line))

    # ---------- 后台执行 ----------
    def run_bg(self, fn, on_done=None, what="操作", exclusive=True):
        """exclusive=True 的操作互斥；启动类动作 exclusive=False。"""
        if exclusive:
            with self._lock:
                if self.busy:
                    raise RuntimeError(f"{self.busy_what}正在进行，请稍候")
                self.busy = True
                self.busy_what = what

        def worker():
            err = None
            result = None
            try:
                result = fn()
            except Exception as e:
                err = str(e)
            finally:
                if exclusive:
                    with self._lock:
                        self.busy = False
                        self.busy_what = ""
            self.events.put(("done", (on_done, result, err, what)))
            if err:
                self.log(f"{what}失败: {err}")
        threading.Thread(target=worker, daemon=True, name=what).start()

    def drain(self):
        """消费事件队列（由 GUI 轮询或接口调用）。"""
        out = []
        try:
            while True:
                kind, p = self.events.get_nowait()
                if kind == "done":
                    on_done, result, err, what = p
                    if err:
                        self.notify(f"{what}失败", err)
                    if on_done and not err:
                        try:
                            on_done(result)
                        except Exception as e:
                            self.log(f"回调异常: {e}")
                elif kind == "check":
                    self.exit_info.update(ip=p.get("ip", ""), loc=p.get("loc", ""),
                                          status="正常")
                elif kind == "drift":
                    self.exit_info["status"] = "IP漂移熔断"
                    self.log(f"⚠ 出口 IP 漂移已熔断: {p.get('old')} → {p.get('new')}，"
                             f"确认新 IP 可信后在界面点击「确认新出口 IP」恢复")
                    self.notify("出口 IP 发生变化", "已切断全部流量。静态出口不应换 IP，"
                                "请确认新 IP 可信后再恢复。")
                elif kind == "broken":
                    self.exit_info["status"] = "熔断"
                    self.log(f"⚠ 出口异常已熔断: {p.get('detail')}")
                    self.notify("断网保护已触发", "出口异常，已切断全部流量，防止真实 IP 泄露。")
                elif kind == "recovered":
                    self.exit_info["status"] = "正常"
                    self.log("出口已恢复，防护重新生效")
                elif kind == "check_fail":
                    pass
                elif kind == "update_done":
                    if p.get("has_update"):
                        self.log(f"检查完成：新版本 {p.get('latest')}，更新说明：{(p.get('notes') or '')[:120]}")
                elif kind == "update_err":
                    self.log(f"检查更新失败: {p.get('detail')}")
                elif kind == "unmanaged":
                    self.log(f"⚠ 未接管进程: {p.get('name')} (PID {p.get('pid')})，请通过本软件打开")
                elif kind == "error":
                    self.log(p.get("detail", "未知错误"))
                out.append((kind, p))
        except queue.Empty:
            pass
        return out

    # ---------- 状态 ----------
    def api_state(self):
        self.drain()
        if time.time() - self._fw_ts > 60:
            self._fw_ts = time.time()
            try:
                self._fw_cache = F.status()
            except Exception:
                pass
        procs = self.processes_cached()
        port = self.cfg.get("proxy_port", 17890)
        managed = {}
        for kind in ("desktop", "code", "chrome", "edge"):
            managed[kind] = self._kind_status(kind, procs, port)
        return {
            "running": self.engine.running(),
            "broken": self.guardian.broken,
            "busy": self.busy,
            "busy_what": self.busy_what,
            "exit": dict(self.exit_info),
            "scan": self.scan,
            "managed": managed,
            "unmanaged": [p for p in procs if not p.get("guarded")],
            "config": {k: v for k, v in self.cfg.items()
                       if k not in ("exit_proxy", "entry_proxy")},
            "proxy_masked": self._masked_proxies(),
            "proxy_edit": self._masked_proxies(),   # 回显脱敏：完整凭据不出接口
            "machine_id": self._machine_id(),
            "drift": self.guardian.drift,
            "armed": self.guardian.armed,
            "firewall": self._fw_cache,
            "shim_failed": (C.app_home() / "shim" / "guard-fail.flag").is_file(),
            "update": dict(self._update),
            "logs": self.log_lines[-80:],
            "version": VERSION,
            "core_ok": Path(self.engine.binary).is_file(),
        }

    @staticmethod
    def _machine_id() -> str:
        # Windows 版取 COMPUTERNAME；macOS 等效取主机名
        raw = f"{uuid.getnode()}|{socket.gethostname()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16].upper()

    def _masked_proxies(self):
        out = {"entry": "", "exit": ""}
        try:
            if self.cfg.get("entry_proxy"):
                out["entry"] = C.parse_proxy_url(self.cfg["entry_proxy"], allow_http=True).masked()
            if self.cfg.get("exit_proxy"):
                out["exit"] = C.parse_proxy_url(self.cfg["exit_proxy"], allow_http=False).masked()
        except ValueError:
            pass
        return out

    def processes_cached(self, max_age=8.0):
        now = time.time()
        ts, procs = self._proc_cache
        if now - ts > max_age:
            try:
                raw = D.running_claude_processes()
            except Exception:
                raw = []
            port = self.cfg.get("proxy_port", 17890)
            procs = []
            for p in raw:
                cmd = (p.get("command") or "").lower()
                name = (p.get("name") or "").lower()
                if name.startswith("node") and not any(
                    k in cmd for k in ("claude-code", "@anthropic-ai",
                                       ".local/bin/claude", "claude")
                ):
                    continue
                guarded = (f"127.0.0.1:{port}" in cmd) or (
                    "--user-data-dir" in cmd and "claudeguard" in cmd)
                kind = "code" if name.startswith("node") or "claude" == name else "desktop"
                if "chrome" in cmd:
                    kind = "chrome"
                elif "edge" in cmd or "edge" in name:
                    kind = "edge"
                procs.append({**p, "guarded": guarded, "kind": kind})
            self._proc_cache = (now, procs)
        return procs

    def _kind_status(self, kind, procs, port):
        exe = self.scan.get(kind)
        found = bool(exe.get("path") if isinstance(exe, dict) else exe)
        running = any(p["kind"] == kind for p in procs)
        guarded = any(p["kind"] == kind and p["guarded"] for p in procs)
        launched = kind in self._launched
        if guarded or (launched and self.engine.running()):
            state = "ok"
            text = "已接管"
        elif running:
            state = "bad"
            text = "未接管"
        elif found:
            state = "pending"
            text = "待启动"
        else:
            state = "uninstalled"
            text = "未安装"
        return {"found": found, "running": running, "guarded": guarded,
                "state": state, "text": text}

    # ---------- 动作 ----------
    def toggle(self):
        if self.engine.running():
            self.run_bg(self._stop, what="停止防护")
            return {"action": "stopping"}
        if not self.cfg.get("exit_proxy"):
            raise ValueError("请先在设置中填写静态出口代理地址")
        self.run_bg(self._start, what="开启防护")
        return {"action": "starting"}

    def _start(self):
        L.ensure_fetch_shim()   # 每次启动重写垫片，保证 fail-closed 逻辑最新
        self.engine.start(self.cfg.get("entry_proxy", ""), self.cfg["exit_proxy"],
                          int(self.cfg.get("proxy_port", 17890)),
                          int(self.cfg.get("control_port", 17891)),
                          bool(self.cfg.get("allow_lan", False)))
        self.exit_info["status"] = "自检中"
        self.log("防护已开启：先检后放（自检通过前流量全部拒绝），本地代理口已启用鉴权")
        return True

    def _stop(self):
        self.engine.stop()
        self.exit_info = {"ip": "", "loc": "", "status": "已停止"}
        self._launched.clear()
        return True

    def _auth(self) -> tuple[str, str]:
        return self.engine.proxy_auth_url(), self.engine.proxy_auth_pair()

    def rescan(self):
        self.run_bg(D.scan_all, self._scan_done, what="环境扫描")
        return {"action": "scanning"}

    def _scan_done(self, r):
        self.scan = r or {}

    def _need_running(self):
        if not self.engine.running():
            raise ValueError("请先启动防护")

    def open_browser(self, kind):
        self._need_running()
        exe = self.scan.get(kind)
        if not exe:
            raise ValueError(f"未找到 {kind}")
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        lang = self.cfg.get("lang", "en-US")
        auth_url, auth_pair = self._auth()

        def task():
            p = L.launch_browser(exe, kind, port, tz, lang,
                                 url="http://127.0.0.1:17892/leak.html",
                                 auth_url=auth_url, proxy_auth=auth_pair,
                                 local_api_port=17892)
            self._launched[kind] = {"pid": p.pid, "at": time.time()}
            return p.pid
        self.run_bg(task, lambda r: self.log(f"已启动隔离 {kind}"),
                    what=f"启动 {kind}", exclusive=False)
        return {"action": "launching"}

    def open_desktop(self):
        self._need_running()
        d = self.scan.get("desktop")
        if not d:
            raise ValueError("未找到 Claude 桌面端")
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        mode = self.cfg.get("desktop_mode", "isolated")
        auth_url, auth_pair = self._auth()

        def task():
            p = L.launch_desktop(d, port, tz, mode, auth_url=auth_url, proxy_auth=auth_pair)
            self._launched["desktop"] = {"pid": p.pid, "at": time.time()}
            return p.pid
        self.run_bg(task, lambda r: self.log(f"已接管 Claude 桌面端（{mode}）"),
                    what="接管桌面端", exclusive=False)
        return {"action": "launching"}

    def open_code(self, project=None):
        self._need_running()
        code = self.scan.get("code")
        if not code:
            raise ValueError("未找到 Claude Code，请先安装")
        proj = (project or "").strip()
        if not proj:
            ps = self.cfg.get("projects", [])
            proj = ps[0] if ps else ""
        if not proj or not Path(proj).is_dir():
            raise ValueError("请选择有效的项目目录")
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        auth_url, _ = self._auth()

        def task():
            p = L.launch_code_terminal(code, proj, port, tz, auth_url=auth_url)
            self._launched["code"] = {"pid": p.pid, "at": time.time()}
            return p.pid
        self.run_bg(task, lambda r: self.log(f"已在防护下打开 Claude Code: {proj}"),
                    what="启动 Claude Code", exclusive=False)
        return {"action": "launching"}

    def add_project(self, path):
        p = (path or "").strip()
        if not p or not Path(p).is_dir():
            raise ValueError("目录不存在")
        ps = self.cfg.get("projects", [])
        if p not in ps:
            ps.append(p)
            self.cfg["projects"] = ps
            C.save_config(self.cfg)
            self.log(f"已添加项目: {p}")
        return {"projects": ps}

    def remove_project(self, path):
        ps = self.cfg.get("projects", [])
        if path in ps:
            ps.remove(path)
            self.cfg["projects"] = ps
            C.save_config(self.cfg)
        return {"projects": ps}

    def write_shims(self):
        ps = self.cfg.get("projects", [])
        if not ps:
            raise ValueError("请先添加项目目录")
        auth_url, _ = self._auth()
        written = L.write_project_shims(ps, int(self.cfg.get("proxy_port", 17890)),
                                        self.cfg.get("timezone", "Asia/Tokyo"),
                                        auth_url=auth_url)
        if not auth_url:
            self.log("提示：防护未开启，脚本内代理无鉴权凭据；请在开启防护后重新生成")
        self.log(f"已生成 {len(written)} 个项目启动脚本")
        return {"written": written}

    def install_fetch_guard(self):
        node = self.scan.get("node")
        if not node:
            raise ValueError("未找到 Node.js")
        shim_dir = C.app_home() / "shim"
        shim_dir.mkdir(parents=True, exist_ok=True)

        def task():
            # macOS 下 npm 是可执行脚本本体，没有 npm.cmd 包装器
            npm = Path(node).parent / "npm"
            exe = str(npm) if npm.is_file() else "npm"
            r = subprocess.run([exe, "install", "global-agent", "undici",
                                "--prefix", str(shim_dir),
                                "--registry", "https://registry.npmmirror.com",
                                "--no-audit", "--no-fund"],
                               capture_output=True, text=True, timeout=180,
                               cwd=str(shim_dir))
            if r.returncode != 0:
                raise RuntimeError((r.stderr or r.stdout)[-300:])
            return True
        self.run_bg(task, lambda r: self.log("fetch 防绕过组件已安装"),
                    what="安装防绕过组件", exclusive=False)
        return {"action": "installing"}

    def reset_env(self):
        """清理本软件自建的隔离环境（浏览器档案 + Code 隔离配置）。
        绝不触碰用户原有 Claude 账号数据与日常浏览器档案。"""
        with self._lock:
            if self.busy:
                raise RuntimeError(f"{self.busy_what}正在进行，请稍候")
        if self.engine.running():
            raise ValueError("请先停止运行环境，并关闭由本软件打开的客户端窗口")
        base = C.profiles_dir().resolve()
        removed = 0
        targets = ["chrome", "edge", "claude-desktop", "claude-code-config"]
        for name in targets:
            p = (base / name).resolve()
            try:
                p.relative_to(base)   # 防越界：只允许清理隔离档案目录内
            except ValueError:
                continue
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
                if not p.exists():
                    removed += 1
        self._launched.clear()
        self.log(f"隔离环境已重置（清理 {removed} 项，未触碰原有 Claude 数据）")
        return {"removed": removed}

    # ---------- 在线更新 ----------
    def update_check(self):
        if self._update.get("state") in ("checking", "downloading"):
            raise RuntimeError("更新操作正在进行，请稍候")
        self._update = {"state": "checking"}
        self.log("正在检查更新（GitHub 更新通道，直连下载）…")

        def task():
            try:
                info = updater.check(VERSION)
            except Exception as e:
                self._update = {"state": "error", "error": str(e)[:200]}
                self.events.put(("update_err", {"detail": str(e)[:200]}))
                return
            self._update = {"state": "available" if info["has_update"] else "latest",
                            "info": info}
            self.events.put(("update_done", info))
            if info["has_update"]:
                self.log(f"发现新版本 {info['latest']}（当前 {VERSION}），可点击下载安装")
            else:
                self.log(f"已是最新版本 {VERSION}")
        self.run_bg(task, what="检查更新", exclusive=False)
        return {"action": "checking"}

    def update_install(self):
        st = self._update.get("state")
        if st != "available":
            raise RuntimeError("当前没有可用更新，请先检查更新")
        info = self._update["info"]

        def progress(pct):
            self._update["percent"] = round(pct, 1)

        def task():
            dest = Path(tempfile.gettempdir()) / ("ClaudeSafeGuard-" + info["latest"] + ".dmg")
            self._update["state"] = "downloading"
            self._update["percent"] = 0.0
            updater.download(info["url"], dest, progress)
            self._update["state"] = "ready"
            self._update["file"] = str(dest)
            self.log("安装包已下载，即将挂载镜像并安装到 Applications：请在弹窗中输入管理员密码确认升级，完成后重新打开本软件")
            self.notify("更新已就绪", "即将把新版本安装到 Applications 完成升级。\n"
                        "请先保存工作并关闭本软件，安装完成后重新打开。")
            if not updater.launch_installer(dest):
                # 自动安装失败：打开镜像，由用户自行把应用拖入 Applications
                self.notify("请手动完成安装", "自动安装未成功，已打开安装包镜像。\n"
                            "请把「Claude 安全卫士」拖入 Applications 文件夹，完成后重新打开本软件。")
                subprocess.Popen(["open", str(dest)])
            return str(dest)
        self.run_bg(task, what="下载更新", exclusive=False)
        return {"action": "downloading"}

    def accept_exit_ip(self):
        """用户确认漂移后的新出口 IP：重置基准并恢复放行。"""
        if not self.guardian.drift:
            raise ValueError("当前没有待确认的 IP 漂移")
        if not self.guardian.accept_drift():
            raise RuntimeError("恢复放行失败，请重试")
        self.log(f"已确认新出口 IP: {self.guardian.baseline_ip}，防护恢复")
        return {"accepted": self.guardian.baseline_ip}

    def firewall_install(self, include_browsers=False):
        specs = F.rule_specs(self.scan, self.engine.binary, bool(include_browsers))
        if not specs:
            raise ValueError("未能解析 Claude/Anthropic 服务地址，无法生成阻断路由")
        cmds = F.build_commands(specs)
        if not cmds:
            raise ValueError("未能解析 Claude/Anthropic 服务地址，无法生成阻断路由")
        if not F.run_elevated(cmds):
            raise RuntimeError("发起提权失败")
        self.log(f"已发起强制防护路由安装（{len(specs)} 条），请在系统弹窗中确认")
        self._fw_ts = 0.0
        return {"requested": [s["name"] for s in specs]}

    def firewall_remove(self):
        specs = [{"name": n} for n in self._fw_cache.get("installed", [])]
        cmds = F.build_commands(specs, remove=True)
        if not cmds:
            raise ValueError("没有可移除的防护路由")
        if not F.run_elevated(cmds):
            raise RuntimeError("发起提权失败")
        self.log("已发起强制防护路由移除，请在系统弹窗中确认")
        self._fw_ts = 0.0
        return {"requested": [F.rule_name(c.split("-blackhole", 1)[1].split()[0].split("/")[0])
                              for c in cmds if "-blackhole" in c]}

    def save_config(self, patch):
        cfg = dict(self.cfg)
        for k in ("entry_proxy", "exit_proxy", "timezone", "lang", "desktop_mode"):
            if k in patch:
                v = str(patch[k]).strip()
                # 界面回显为脱敏值：未改动的 :***@ 占位保留原凭据
                if k in ("entry_proxy", "exit_proxy") and ":***@" in v:
                    old = self.cfg.get(k, "")
                    if old and C.parse_proxy_url(old, allow_http=(k == "entry_proxy")).masked() == v:
                        continue
                    raise ValueError("凭据占位符不可编辑，请填写完整的新代理地址")
                cfg[k] = v
        for k in ("proxy_port", "control_port", "check_interval"):
            if k in patch:
                cfg[k] = int(patch[k])
        for k in ("fail_closed", "allow_lan"):
            if k in patch:
                cfg[k] = bool(patch[k])
        if cfg.get("exit_proxy"):
            C.parse_proxy_url(cfg["exit_proxy"], allow_http=False)
        if cfg.get("entry_proxy"):
            C.parse_proxy_url(cfg["entry_proxy"], allow_http=True)
        if not (1 <= cfg.get("proxy_port", 0) <= 65535):
            raise ValueError("代理端口无效")
        if cfg.get("proxy_port") == cfg.get("control_port"):
            raise ValueError("代理端口与控制端口不能相同")
        cfg["check_interval"] = max(15, cfg.get("check_interval", 45))
        self.cfg = cfg
        C.save_config(cfg)
        try:
            from engine import _harden_acl
            _harden_acl(C.config_path())
        except Exception:
            pass
        self.log("设置已保存")
        return {"saved": True}

    def api_actions(self):
        return {
            "toggle": lambda p: self.toggle(),
            "scan": lambda p: self.rescan(),
            "browser": lambda p: self.open_browser(p.get("kind", "chrome")),
            "desktop": lambda p: self.open_desktop(),
            "code": lambda p: self.open_code(p.get("project")),
            "add_project": lambda p: self.add_project(p.get("path")),
            "remove_project": lambda p: self.remove_project(p.get("path")),
            "shims": lambda p: self.write_shims(),
            "fetch_guard": lambda p: self.install_fetch_guard(),
            "save_config": lambda p: self.save_config(p),
            "reset_env": lambda p: self.reset_env(),
            "accept_exit_ip": lambda p: self.accept_exit_ip(),
            "update_check": lambda p: self.update_check(),
            "update_install": lambda p: self.update_install(),
            "firewall_install": lambda p: self.firewall_install(p.get("include_browsers")),
            "firewall_remove": lambda p: self.firewall_remove(),
        }

    def shutdown(self):
        self.stop_event.set()
        try:
            self.engine.stop()
        except Exception:
            pass
