# -*- coding: utf-8 -*-
"""深色主题图形界面（tkinter）。所有耗时操作走后台线程，UI 永不阻塞。"""
from __future__ import annotations

import queue
import subprocess
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import config as C
import discovery as D
import launchers as L
from engine import Engine
from guardian import Guardian

BG = "#0d1117"
PANEL = "#161b22"
LINE = "#21262d"
TXT = "#e6edf3"
SUB = "#8b949e"
GREEN = "#3fb950"
RED = "#f85149"
AMBER = "#d29922"
BLUE = "#58a6ff"
FONT = "PingFang SC"   # macOS 内置中文字体（原 Windows 版用微软雅黑）


class App:
    def __init__(self, engine: Engine, on_close_extra=None):
        self.engine = engine
        self.on_close_extra = on_close_extra
        self.cfg = C.load_config()
        self.events: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.guardian = Guardian(engine, lambda: self.cfg,
                                 lambda k, p: self.events.put((k, p)), self.stop_event)
        self.scan: dict = {}
        self.exit_info = {"ip": "", "loc": "", "status": "未启动"}
        self.busy = False
        self.log_lines: list[str] = []
        self.root = tk.Tk()
        self.root.title("Claude 安全卫士")
        self.root.geometry("820x680")
        self.root.minsize(720, 580)
        self.root.configure(bg=BG)
        self._style()
        self._build()
        self.guardian.start()
        self.root.after(150, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.log("Claude 安全卫士已启动（本地防护，不上传任何数据）")
        self.rescan()

    # ---------- 样式 ----------
    def _style(self):
        s = ttk.Style()
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=SUB,
                    padding=(18, 8), font=(FONT, 10))
        s.map("TNotebook.Tab", background=[("selected", BG)],
              foreground=[("selected", TXT)])
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=PANEL)
        s.configure("TLabel", background=BG, foreground=TXT, font=(FONT, 10))
        s.configure("Sub.TLabel", background=BG, foreground=SUB, font=(FONT, 9))
        s.configure("Card.TLabel", background=PANEL, foreground=TXT, font=(FONT, 10))
        s.configure("CardSub.TLabel", background=PANEL, foreground=SUB, font=(FONT, 9))
        s.configure("TButton", background="#238636", foreground="#fff",
                    font=(FONT, 10), padding=(14, 8), borderwidth=0)
        s.map("TButton", background=[("active", "#2ea043"), ("disabled", "#21262d")])
        s.configure("Sec.TButton", background=PANEL, foreground=TXT)
        s.map("Sec.TButton", background=[("active", LINE)])
        s.configure("Danger.TButton", background="#da3633", foreground="#fff")
        s.map("Danger.TButton", background=[("active", "#f85149")])
        s.configure("TEntry", fieldbackground=PANEL, foreground=TXT,
                    insertcolor=TXT, bordercolor=LINE, padding=6)
        s.configure("TCheckbutton", background=BG, foreground=TXT, font=(FONT, 10))
        s.map("TCheckbutton", background=[("active", BG)])
        s.configure("TRadiobutton", background=BG, foreground=TXT, font=(FONT, 10))
        s.map("TRadiobutton", background=[("active", BG)])
        s.configure("TCombobox", fieldbackground=PANEL, foreground=TXT,
                    background=PANEL, bordercolor=LINE)
        s.configure("Vertical.TScrollbar", background=PANEL, troughcolor=BG,
                    bordercolor=BG, arrowcolor=SUB)

    def _card(self, parent, title):
        outer = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        inner = tk.Frame(outer, bg=PANEL, padx=14, pady=12)
        inner.pack(fill="both", expand=True)
        tk.Label(inner, text=title, bg=PANEL, fg=SUB, font=(FONT, 9)).pack(anchor="w")
        val = tk.Label(inner, text="—", bg=PANEL, fg=TXT, font=(FONT, 10),
                       anchor="w", justify="left", wraplength=320)
        val.pack(anchor="w", pady=(4, 0), fill="x")
        return outer, val

    # ---------- 构建 ----------
    def _build(self):
        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=20, pady=(16, 4))
        tk.Label(head, text="🛡 Claude 安全卫士", bg=BG, fg=TXT,
                 font=(FONT, 16, "bold")).pack(side="left")
        tk.Label(head, text="本地防护 · 真实 IP 永不直连", bg=BG, fg=SUB,
                 font=(FONT, 9)).pack(side="left", padx=12)
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=16, pady=8)
        self.t_dash = ttk.Frame(self.nb)
        self.t_take = ttk.Frame(self.nb)
        self.t_cfg = ttk.Frame(self.nb)
        self.t_log = ttk.Frame(self.nb)
        self.nb.add(self.t_dash, text="  防护总览  ")
        self.nb.add(self.t_take, text="  接管  ")
        self.nb.add(self.t_cfg, text="  设置  ")
        self.nb.add(self.t_log, text="  日志  ")
        self._build_dash()
        self._build_take()
        self._build_cfg()
        self._build_log()

    def _build_dash(self):
        f = self.t_dash
        bar = tk.Frame(f, bg=PANEL, padx=18, pady=16)
        bar.pack(fill="x", padx=12, pady=12)
        left = tk.Frame(bar, bg=PANEL)
        left.pack(side="left", fill="x", expand=True)
        self.lbl_status = tk.Label(left, text="● 防护未开启", bg=PANEL, fg=SUB,
                                   font=(FONT, 15, "bold"))
        self.lbl_status.pack(anchor="w")
        self.lbl_exit = tk.Label(left, text="出口 IP：—    地区：—", bg=PANEL, fg=SUB,
                                 font=(FONT, 10))
        self.lbl_exit.pack(anchor="w", pady=(6, 0))
        self.btn_toggle = ttk.Button(bar, text="开启防护", command=self.toggle)
        self.btn_toggle.pack(side="right", padx=8)
        cards = tk.Frame(f, bg=BG)
        cards.pack(fill="x", padx=12)
        self.card_desktop = self._card(cards, "Claude 桌面端")
        self.card_code = self._card(cards, "Claude Code")
        self.card_chrome = self._card(cards, "Chrome")
        for i, (c, _) in enumerate((self.card_desktop, self.card_code, self.card_chrome)):
            c.grid(row=0, column=i, sticky="nsew", padx=6, pady=6)
            cards.columnconfigure(i, weight=1)
        feat = tk.Frame(f, bg=BG)
        feat.pack(fill="x", padx=18, pady=10)
        tk.Label(feat, text="防护能力", bg=BG, fg=SUB, font=(FONT, 10, "bold")).pack(anchor="w")
        feats = [
            "强制代理链：入口 → 静态出口，无直连兜底",
            "DNS 保护：fake-ip 远端解析，杜绝运营商泄露",
            "断网保护：出口失效自动熔断，宁断网不泄露",
            "WebRTC 保护：禁用非代理 UDP 旁路",
            "QUIC 禁用：堵 UDP 443 绕过通道",
            "环境隔离：浏览器独立档案 / Code 独立配置",
            "时区对齐：伪装出口时区，防风控矛盾",
            "进程守护：未接管 Claude 实例即时告警",
        ]
        grid = tk.Frame(feat, bg=BG)
        grid.pack(fill="x", pady=4)
        for i, t in enumerate(feats):
            tk.Label(grid, text="✓ " + t, bg=BG, fg=GREEN, font=(FONT, 9),
                     anchor="w").grid(row=i // 2, column=i % 2, sticky="w", padx=8, pady=2)
        tk.Label(f, text="提示：防护开启后，被接管程序若脱离代理将无法联网——这是防泄露设计，而非故障。",
                 bg=BG, fg=SUB, font=(FONT, 9), wraplength=720, justify="left").pack(
                     anchor="w", padx=18, pady=6)

    def _build_take(self):
        f = self.t_take
        tk.Label(f, text="环境扫描", bg=BG, fg=TXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        self.lbl_scan = tk.Label(f, text="扫描中…", bg=BG, fg=SUB, font=(FONT, 9),
                                 justify="left", anchor="w", wraplength=740)
        self.lbl_scan.pack(fill="x", padx=14)
        ttk.Button(f, text="重新扫描", style="Sec.TButton", command=self.rescan).pack(anchor="w", padx=14, pady=6)
        tk.Frame(f, bg=LINE, height=1).pack(fill="x", padx=14, pady=8)
        row = tk.Frame(f, bg=BG)
        row.pack(fill="x", padx=14)
        ttk.Button(row, text="接管 Claude 桌面端", command=self.open_desktop).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="隔离 Chrome", style="Sec.TButton",
                   command=lambda: self.open_browser("chrome")).pack(side="left", padx=8)
        ttk.Button(row, text="隔离 Edge", style="Sec.TButton",
                   command=lambda: self.open_browser("edge")).pack(side="left", padx=8)
        tk.Frame(f, bg=LINE, height=1).pack(fill="x", padx=14, pady=10)
        tk.Label(f, text="Claude Code 项目接管", bg=BG, fg=TXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=14)
        pr = tk.Frame(f, bg=BG)
        pr.pack(fill="x", padx=14, pady=6)
        self.var_project = tk.StringVar()
        tk.Entry(pr, textvariable=self.var_project, bg=PANEL, fg=TXT, insertbackground=TXT,
                 relief="flat", font=(FONT, 10)).pack(side="left", fill="x", expand=True, ipady=5)
        ttk.Button(pr, text="选择目录", style="Sec.TButton", command=self.add_project).pack(side="left", padx=6)
        br = tk.Frame(f, bg=BG)
        br.pack(fill="x", padx=14, pady=4)
        ttk.Button(br, text="在防护下打开 Claude Code", command=self.open_code).pack(side="left", padx=(0, 8))
        ttk.Button(br, text="生成项目启动脚本", style="Sec.TButton", command=self.write_shims).pack(side="left", padx=8)
        ttk.Button(br, text="安装 fetch 防绕过组件", style="Sec.TButton",
                   command=self.install_fetch_guard).pack(side="left", padx=8)
        self.lst = tk.Listbox(f, bg=PANEL, fg=TXT, selectbackground="#1f6feb",
                              relief="flat", height=6, font=(FONT, 9))
        self.lst.pack(fill="both", expand=True, padx=14, pady=8)
        self._refresh_projects()

    def _build_cfg(self):
        f = self.t_cfg
        pad = {"padx": 16, "pady": (10, 2)}
        self.var_entry = tk.StringVar(value=self.cfg.get("entry_proxy", ""))
        self.var_exit = tk.StringVar(value=self.cfg.get("exit_proxy", ""))
        self.var_tz = tk.StringVar(value=self.cfg.get("timezone", "Asia/Tokyo"))
        self.var_port = tk.StringVar(value=str(self.cfg.get("proxy_port", 17890)))
        self.var_interval = tk.StringVar(value=str(self.cfg.get("check_interval", 45)))
        self.var_fail = tk.BooleanVar(value=self.cfg.get("fail_closed", True))
        self.var_mode = tk.StringVar(value=self.cfg.get("desktop_mode", "isolated"))

        def entry(var, show=None):
            e = tk.Entry(f, textvariable=var, bg=PANEL, fg=TXT, insertbackground=TXT,
                         relief="flat", font=(FONT, 10), show=show or "")
            e.pack(fill="x", padx=16, ipady=5)
            return e
        tk.Label(f, text="本机入口代理（Clash 等，socks5:// 或 http://，可留空）",
                 bg=BG, fg=SUB, font=(FONT, 9)).pack(anchor="w", **pad)
        entry(self.var_entry)
        tk.Label(f, text="静态出口代理  socks5://用户:密码@主机:端口",
                 bg=BG, fg=SUB, font=(FONT, 9)).pack(anchor="w", **pad)
        entry(self.var_exit, show="•")
        r = tk.Frame(f, bg=BG)
        r.pack(fill="x", padx=16, pady=8)
        tk.Label(r, text="伪装时区", bg=BG, fg=SUB, font=(FONT, 9)).pack(side="left")
        cb = ttk.Combobox(r, textvariable=self.var_tz, width=22, values=[
            "Asia/Tokyo", "America/New_York", "America/Los_Angeles",
            "Europe/London", "Asia/Singapore", "Asia/Seoul"])
        cb.pack(side="left", padx=8)
        tk.Label(r, text="本地端口", bg=BG, fg=SUB, font=(FONT, 9)).pack(side="left", padx=(16, 4))
        tk.Entry(r, textvariable=self.var_port, width=7, bg=PANEL, fg=TXT,
                 insertbackground=TXT, relief="flat").pack(side="left", ipady=3)
        tk.Label(r, text="自检间隔(秒)", bg=BG, fg=SUB, font=(FONT, 9)).pack(side="left", padx=(16, 4))
        tk.Entry(r, textvariable=self.var_interval, width=5, bg=PANEL, fg=TXT,
                 insertbackground=TXT, relief="flat").pack(side="left", ipady=3)
        ttk.Checkbutton(f, text="出口失效时自动熔断（断网保护，强烈建议开启）",
                        variable=self.var_fail).pack(anchor="w", padx=16, pady=8)
        tk.Label(f, text="Claude 桌面端接管模式", bg=BG, fg=SUB, font=(FONT, 9)).pack(anchor="w", padx=16, pady=(8, 2))
        ttk.Radiobutton(f, text="隔离档案（推荐：独立环境，首次需重新登录）",
                        variable=self.var_mode, value="isolated").pack(anchor="w", padx=16)
        ttk.Radiobutton(f, text="原档案注入代理（沿用现有登录，仅加代理与加固参数）",
                        variable=self.var_mode, value="inplace").pack(anchor="w", padx=16)
        ttk.Button(f, text="保存设置", command=self.save_form).pack(anchor="w", padx=16, pady=14)

    def _build_log(self):
        f = self.t_log
        self.txt = tk.Text(f, bg="#010409", fg="#9da7b3", insertbackground=TXT,
                           relief="flat", wrap="word", font=("Consolas", 9), state="disabled")
        self.txt.pack(fill="both", expand=True, padx=12, pady=12)

    # ---------- 后台 ----------
    def log(self, msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self.log_lines.append(line)
        self.log_lines = self.log_lines[-200:]
        self.events.put(("log", line))

    # ---------- 本地接口 ----------
    def api_state(self):
        return {
            "running": self.engine.running(),
            "broken": self.guardian.broken,
            "exit": self.exit_info,
            "scan": self.scan,
            "config": {k: v for k, v in self.cfg.items()
                       if k not in ("exit_proxy", "entry_proxy")},
            "logs": self.log_lines[-60:],
        }

    def api_actions(self):
        return {
            "toggle": lambda p: (self.toggle() or {}),
            "scan": lambda p: (self.rescan() or {}),
            "browser": lambda p: (self.open_browser(p.get("kind", "chrome")) or {}),
            "desktop": lambda p: (self.open_desktop() or {}),
        }

    def run_bg(self, fn, on_done=None):
        if self.busy:
            self.log("有操作正在进行，请稍候…")
            return
        self.busy = True

        def worker():
            try:
                r = fn()
                self.events.put(("done", (on_done, r, None)))
            except Exception as e:
                self.events.put(("done", (on_done, None, str(e))))
        threading.Thread(target=worker, daemon=True).start()

    def rescan(self):
        self.run_bg(D.scan_all, self._scan_done)

    def _scan_done(self, r):
        self.scan = r or {}
        self._refresh_scan()

    # ---------- 动作 ----------
    def toggle(self):
        if self.engine.running():
            self.run_bg(self._stop, lambda r: None)
        else:
            self.save_form(silent=True)
            if not self.cfg.get("exit_proxy"):
                messagebox.showwarning("Claude 安全卫士", "请先在「设置」页填写静态出口代理地址。")
                self.nb.select(self.t_cfg)
                return
            self.run_bg(self._start, lambda r: None)

    def _start(self):
        self.engine.start(self.cfg.get("entry_proxy", ""), self.cfg["exit_proxy"],
                          int(self.cfg.get("proxy_port", 17890)),
                          int(self.cfg.get("control_port", 17891)),
                          bool(self.cfg.get("allow_lan", False)))
        self.exit_info["status"] = "自检中"
        return True

    def _stop(self):
        self.engine.stop()
        self.exit_info = {"ip": "", "loc": "", "status": "已停止"}
        return True

    def _need_running(self):
        if not self.engine.running():
            messagebox.showwarning("Claude 安全卫士", "请先开启防护。")
            return False
        return True

    def open_browser(self, kind):
        if not self._need_running():
            return
        exe = self.scan.get(kind)
        if not exe:
            messagebox.showwarning("Claude 安全卫士", f"未找到 {kind}。")
            return
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        self.run_bg(lambda: L.launch_browser(exe, kind, port, tz,
                                             self.cfg.get("lang", "en-US"),
                                             url="https://claude.ai/"),
                    lambda r: self.log(f"已启动隔离 {kind}"))

    def open_desktop(self):
        if not self._need_running():
            return
        d = self.scan.get("desktop")
        if not d:
            messagebox.showwarning("Claude 安全卫士", "未找到 Claude 桌面端。")
            return
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        mode = self.cfg.get("desktop_mode", "isolated")
        self.run_bg(lambda: L.launch_desktop(d, port, tz, mode),
                    lambda r: self.log(f"已接管 Claude 桌面端（{mode}）"))

    def open_code(self):
        if not self._need_running():
            return
        code = self.scan.get("code")
        if not code:
            messagebox.showwarning("Claude 安全卫士", "未找到 Claude Code。")
            return
        proj = self.var_project.get().strip()
        if not proj or not Path(proj).is_dir():
            messagebox.showwarning("Claude 安全卫士", "请选择有效的项目目录。")
            return
        port, tz = self.engine.proxy_port, self.cfg.get("timezone", "Asia/Tokyo")
        self.run_bg(lambda: L.launch_code_terminal(code, proj, port, tz),
                    lambda r: self.log(f"已在防护下打开 Claude Code: {proj}"))

    def add_project(self):
        d = filedialog.askdirectory(title="选择要接管的项目目录")
        if d:
            self.var_project.set(d)
            ps = self.cfg.get("projects", [])
            if d not in ps:
                ps.append(d)
                self.cfg["projects"] = ps
                C.save_config(self.cfg)
            self._refresh_projects()

    def write_shims(self):
        ps = self.cfg.get("projects", [])
        if not ps:
            messagebox.showinfo("Claude 安全卫士", "请先添加项目目录。")
            return
        written = L.write_project_shims(ps, int(self.cfg.get("proxy_port", 17890)),
                                        self.cfg.get("timezone", "Asia/Tokyo"))
        self.log(f"已生成 {len(written)} 个项目启动脚本")
        messagebox.showinfo("Claude 安全卫士", f"已为 {len(written)} 个项目生成「启动Claude安全版.command」。")

    def install_fetch_guard(self):
        node = self.scan.get("node")
        if not node:
            messagebox.showwarning("Claude 安全卫士", "未找到 Node.js。")
            return
        shim_dir = C.app_home() / "shim"
        shim_dir.mkdir(parents=True, exist_ok=True)

        def task():
            # macOS 下 npm 即目标可执行文件，没有 npm.cmd 包装器
            npm = Path(node).parent / "npm"
            exe = str(npm) if npm.is_file() else "npm"
            r = subprocess.run([exe, "install", "global-agent", "--prefix", str(shim_dir),
                                "--registry", "https://registry.npmmirror.com",
                                "--no-audit", "--no-fund"],
                               capture_output=True, text=True, timeout=180,
                               cwd=str(shim_dir))
            if r.returncode != 0:
                raise RuntimeError((r.stderr or r.stdout)[-300:])
            return True
        self.run_bg(task, lambda r: self.log("fetch 防绕过组件已安装"))

    # ---------- 刷新 ----------
    def save_form(self, silent=False):
        self.cfg["entry_proxy"] = self.var_entry.get().strip()
        self.cfg["exit_proxy"] = self.var_exit.get().strip()
        self.cfg["timezone"] = self.var_tz.get().strip() or "Asia/Tokyo"
        try:
            self.cfg["proxy_port"] = int(self.var_port.get())
        except ValueError:
            self.cfg["proxy_port"] = 17890
        try:
            self.cfg["check_interval"] = max(15, int(self.var_interval.get()))
        except ValueError:
            self.cfg["check_interval"] = 45
        self.cfg["fail_closed"] = bool(self.var_fail.get())
        self.cfg["desktop_mode"] = self.var_mode.get()
        C.save_config(self.cfg)
        if not silent:
            self.log("设置已保存")

    def _refresh_scan(self):
        s = self.scan

        def fmt(x):
            return (x.get("path") if isinstance(x, dict) else x) or "未找到"
        self.card_desktop[1].config(text=fmt(s.get("desktop")))
        self.card_code[1].config(text=fmt(s.get("code")))
        self.card_chrome[1].config(text=fmt(s.get("chrome")))
        self.lbl_scan.config(text=(
            f"Claude 桌面端：{fmt(s.get('desktop'))}\n"
            f"Claude Code：{fmt(s.get('code'))}\n"
            f"Chrome：{fmt(s.get('chrome'))}    Edge：{fmt(s.get('edge'))}\n"
            f"已有项目：{len(s.get('projects', []))} 个    "
            f"数据目录：{', '.join(s.get('data_dirs', [])) or '无'}"))
        if not self.var_project.get():
            for p in s.get("projects", []):
                if p.get("exists"):
                    self.var_project.set(p["path"])
                    break

    def _refresh_projects(self):
        self.lst.delete(0, "end")
        for p in self.cfg.get("projects", []):
            self.lst.insert("end", p)

    def _refresh_status(self):
        if self.engine.running():
            self.btn_toggle.config(text="停止防护", style="Danger.TButton")
            if self.guardian.broken:
                self.lbl_status.config(text="● 已熔断 · 出口异常，断网保护中", fg=RED)
            else:
                self.lbl_status.config(text="● 防护运行中 · 真实 IP 已隐藏", fg=GREEN)
        else:
            self.btn_toggle.config(text="开启防护", style="TButton")
            self.lbl_status.config(text="● 防护未开启", fg=SUB)
        self.lbl_exit.config(
            text=f"出口 IP：{self.exit_info.get('ip') or '—'}    "
                 f"地区：{self.exit_info.get('loc') or '—'}    "
                 f"状态：{self.exit_info.get('status', '—')}")

    def _poll(self):
        try:
            while True:
                kind, p = self.events.get_nowait()
                if kind == "log":
                    self.txt.config(state="normal")
                    self.txt.insert("end", p + "\n")
                    self.txt.see("end")
                    self.txt.config(state="disabled")
                elif kind == "done":
                    on_done, result, err = p
                    self.busy = False
                    if err:
                        self.log(f"操作失败: {err}")
                        messagebox.showerror("Claude 安全卫士", err)
                    if on_done:
                        on_done(result)
                elif kind == "check":
                    self.exit_info.update(ip=p.get("ip", ""), loc=p.get("loc", ""), status="正常")
                elif kind == "broken":
                    self.exit_info["status"] = "熔断"
                    self.log(f"⚠ 出口异常已熔断: {p.get('detail')}")
                elif kind == "recovered":
                    self.exit_info["status"] = "正常"
                    self.log("出口已恢复，防护重新生效")
                elif kind == "unmanaged":
                    self.log(f"⚠ 未接管进程: {p.get('name')} (PID {p.get('pid')})，请通过本软件打开")
                elif kind == "error":
                    self.log(p.get("detail", "未知错误"))
        except queue.Empty:
            pass
        self._refresh_status()
        self.root.after(300, self._poll)

    def _on_close(self):
        if self.engine.running():
            if not messagebox.askyesno("Claude 安全卫士",
                                       "防护正在运行。退出将停止防护，被接管程序可能失去保护。确定退出？"):
                return
        self.stop_event.set()
        try:
            self.engine.stop()
        except Exception:
            pass
        if self.on_close_extra:
            try:
                self.on_close_extra()
            except Exception:
                pass
        self.root.destroy()

    def run(self):
        self.root.mainloop()
