# -*- coding: utf-8 -*-
"""核心逻辑测试（macOS 移植版）：不触碰真实代理、不启动任何 Claude 程序。

标注说明：
- 凡是需要 macOS 运行时/系统命令/真实二进制的断言，统一用
  @unittest.skipIf(sys.platform != "darwin", ...) 跳过，只能在 Mac 上实测。
"""
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).parent.parent / "app"
sys.path.insert(0, str(APP))

import config as C
import discovery as D
import launchers as L
from engine import Engine, build_config

# mihomo 按 CPU 架构选择，无 .exe 后缀
BIN = APP / "bin" / ("mihomo-arm64" if platform.machine() == "arm64" else "mihomo-amd64")

NEEDS_MAC = unittest.skipIf(sys.platform != "darwin", "需要 macOS 运行时，请在 Mac 上执行")


class TestConfig(unittest.TestCase):
    def test_app_home_env(self):
        """CLAUDEGUARD_HOME 指定时优先使用它。"""
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("CLAUDEGUARD_HOME")
            os.environ["CLAUDEGUARD_HOME"] = d
            try:
                self.assertEqual(C.app_home(), Path(d) / C.APP_DIR_NAME)
            finally:
                if old is None:
                    os.environ.pop("CLAUDEGUARD_HOME", None)
                else:
                    os.environ["CLAUDEGUARD_HOME"] = old

    @NEEDS_MAC
    def test_app_home_default(self):
        """默认目录落在 ~/Library/Application Support，需在 Mac 上实测。"""
        old = os.environ.pop("CLAUDEGUARD_HOME", None)
        try:
            p = C.app_home()
            self.assertIn("Application Support", str(p))
            self.assertTrue(p.is_dir())
        finally:
            if old is not None:
                os.environ["CLAUDEGUARD_HOME"] = old

    def test_parse_socks5(self):
        s = C.parse_proxy_url("socks5://user:p%40ss@1.2.3.4:1080")
        self.assertEqual((s.scheme, s.host, s.port, s.username, s.password),
                         ("socks5", "1.2.3.4", 1080, "user", "p@ss"))

    def test_parse_socks5h(self):
        s = C.parse_proxy_url("socks5h://h.example:443")
        self.assertEqual(s.scheme, "socks5")
        self.assertFalse(s.has_auth)

    def test_parse_http(self):
        s = C.parse_proxy_url("http://127.0.0.1:7890")
        self.assertEqual(s.scheme, "http")

    def test_invalid(self):
        for bad in ("", "ftp://x:1", "socks5://host", "socks5://host:99999",
                    "socks5://u@host:1080", "socks5://host:1080/path"):
            with self.assertRaises(ValueError, msg=bad):
                C.parse_proxy_url(bad)

    def test_masked(self):
        s = C.parse_proxy_url("socks5://user:secret@1.2.3.4:1080")
        self.assertNotIn("secret", s.masked())


class TestEngineConfig(unittest.TestCase):
    def _cfg(self, entry=True):
        e = C.parse_proxy_url("socks5://127.0.0.1:7890") if entry else None
        x = C.parse_proxy_url("socks5://u:p@5.6.7.8:1080")
        return build_config(e, x, 17890, 17891, "secret123")

    def test_chain(self):
        t = self._cfg(True)
        self.assertIn('dialer-proxy: "ENTRY"', t)
        self.assertIn("MATCH,PROXY", t)

    def test_no_direct(self):
        for entry in (True, False):
            t = self._cfg(entry)
            self.assertNotIn("DIRECT", t)          # 无直连兜底
            self.assertIn("REJECT", t)             # 熔断选项存在
            self.assertIn("enhanced-mode: fake-ip", t)  # DNS 远端解析
            self.assertIn("127.0.0.1:17891", t)    # 控制口仅本机
            self.assertNotIn("0.0.0.0:17891", t)

    def test_auth_escaped(self):
        t = self._cfg(True)
        self.assertIn('username: "u"', t)
        self.assertIn('password: "p"', t)

    def test_local_auth(self):
        e = C.parse_proxy_url("socks5://127.0.0.1:7890")
        x = C.parse_proxy_url("socks5://5.6.7.8:1080")
        t = build_config(e, x, 17890, 17891, "s", auth="guard:abc123")
        self.assertIn("authentication:", t)
        self.assertIn('"guard:abc123"', t)
        t2 = build_config(e, x, 17890, 17891, "s")
        self.assertNotIn("authentication:", t2)


class TestHarden(unittest.TestCase):
    """macOS 权限收紧：等效原 Windows ACL 收紧调用，改用 chmod。"""

    @NEEDS_MAC
    def test_chmod_600(self):
        from engine import _harden_acl
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "config.yaml"
            f.write_text("x", encoding="utf-8")
            os.chmod(f, 0o644)
            _harden_acl(f)
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)


class TestGuardianLogic(unittest.TestCase):
    """漂移熔断 / 先检后放 / 恢复复核 —— 全部用替身，不产生网络流量。"""

    class FakeEngine:
        def __init__(self):
            self.proxy_port = 17890
            self.switch = []
            self._running = True

        def running(self):
            return self._running

        def break_switch(self, broken):
            self.switch.append(broken)

        def close_connections(self):
            pass

        def proxy_auth_pair(self):
            return "guard:x"

        def api(self, *a, **k):
            return {"delay": 100}

    def _guardian(self, monkey_results):
        import guardian as G
        eng = self.FakeEngine()
        events = []
        g = G.Guardian(eng, lambda: {"fail_closed": True, "check_interval": 15},
                       lambda k, p: events.append((k, p)), __import__("threading").Event())
        seq = list(monkey_results)
        G.check_exit = lambda port, auth="": seq.pop(0)
        return g, eng, events

    def setUp(self):
        import guardian as G
        self._orig_check = G.check_exit

    def tearDown(self):
        import guardian as G
        G.check_exit = self._orig_check

    def test_arm_then_drift(self):
        ok1 = {"ok": True, "ip": "1.1.1.1", "loc": "JP", "detail": ""}
        ok2 = {"ok": True, "ip": "2.2.2.2", "loc": "US", "detail": ""}
        g, eng, events = self._guardian([ok1, ok2])
        cfg = {"fail_closed": True}
        g._do_check(cfg)   # 首检：锁定基准并放行
        self.assertTrue(g.armed)
        self.assertEqual(g.baseline_ip, "1.1.1.1")
        self.assertIn(False, eng.switch)
        g._do_check(cfg)   # 漂移：熔断
        self.assertTrue(g.broken)
        self.assertIsNotNone(g.drift)
        self.assertEqual(g.drift["new"], "2.2.2.2")
        self.assertIn(("drift", {"old": "1.1.1.1", "new": "2.2.2.2"}), events)
        # 用户确认后恢复
        self.assertTrue(g.accept_drift())
        self.assertEqual(g.baseline_ip, "2.2.2.2")
        self.assertFalse(g.broken)
        self.assertIsNone(g.drift)

    def test_fail_closed_first_check(self):
        bad = {"ok": False, "ip": "", "loc": "", "detail": "x"}
        g, eng, events = self._guardian([bad])
        g._do_check({"fail_closed": True})
        self.assertTrue(g.broken)
        self.assertFalse(g.armed)
        self.assertIn(True, eng.switch)

    def test_recovery_recheck_rejects_drift(self):
        ok_old = {"ok": True, "ip": "1.1.1.1", "loc": "", "detail": ""}
        ok_new = {"ok": True, "ip": "9.9.9.9", "loc": "", "detail": ""}
        g, eng, events = self._guardian([ok_old, ok_new])
        g._do_check({"fail_closed": True})       # 基准 1.1.1.1
        g.broken = True                          # 模拟出口故障熔断
        eng.switch.clear()
        g._do_check({"fail_closed": True})       # delay 探测通过→复核发现漂移→重新熔断
        self.assertTrue(g.broken)
        self.assertIsNotNone(g.drift)
        self.assertEqual(eng.switch, [False, True])  # 临时放行后立即重新熔断


class TestFirewallRules(unittest.TestCase):
    """macOS 强制防护：按目标 IP 的 blackhole 路由，规则名保留 Block 标识。"""

    def setUp(self):
        import firewall as F
        self.F = F
        self._orig = F.resolve_ips
        F.resolve_ips = lambda: ["203.0.113.7", "198.51.100.9"]   # 避免测试期 DNS 解析

    def tearDown(self):
        self.F.resolve_ips = self._orig

    def test_specs_are_ip_based(self):
        F = self.F
        with tempfile.TemporaryDirectory() as d:
            core = Path(d) / "mihomo-arm64"
            core.write_bytes(b"x")
            specs = F.rule_specs({}, core)
            names = {s["name"] for s in specs}
            self.assertIn("ClaudeGuard-Block-blackhole:203.0.113.7", names)
            self.assertIn("ClaudeGuard-Block-blackhole:198.51.100.9", names)
            # 按 IP 阻断与程序无关，浏览器开关不改变清单
            self.assertEqual(names, {s["name"] for s in F.rule_specs({}, core, True)})

    def test_build_and_remove_commands(self):
        F = self.F
        specs = F.rule_specs({}, "x")
        cmds = F.build_commands(specs)
        self.assertTrue(all(c.startswith("route -q add -blackhole ") for c in cmds))
        self.assertTrue(any("203.0.113.7/32" in c for c in cmds))
        with tempfile.TemporaryDirectory() as d:
            old = F.app_home                 # firewall 模块直接引用了 app_home
            F.app_home = lambda: Path(d)
            try:
                F._save_state(["203.0.113.7"])
                rm = F.build_commands([{"name": s["name"]} for s in specs], remove=True)
                self.assertTrue(all(c.startswith("route -q delete -blackhole ") for c in rm))
                self.assertTrue(any("203.0.113.7/32" in c for c in rm))
                self.assertEqual(F._load_state(), ["203.0.113.7"])
            finally:
                F.app_home = old

    def test_name_ip_roundtrip(self):
        F = self.F
        self.assertEqual(F.ip_from_name("ClaudeGuard-Block-blackhole:1.2.3.4"), "1.2.3.4")
        self.assertEqual(F.ip_from_name("ClaudeGuard-Block-blackhole:1.2.3.4/32"), "1.2.3.4")
        self.assertEqual(F.ip_from_name("ClaudeGuard-AllowCore"), "")

    @NEEDS_MAC
    def test_status_reads_state(self):
        """状态查询会调用系统 route 命令，需在 Mac 上实测。"""
        F = self.F
        with tempfile.TemporaryDirectory() as d:
            old = F.app_home
            F.app_home = lambda: Path(d)
            try:
                F._save_state(["203.0.113.7"])
                st = F.status()
                self.assertIn("installed", st)
                self.assertIn("missing", st)
            finally:
                F.app_home = old


class TestUpdater(unittest.TestCase):
    def test_mac_manifest_override(self):
        import updater as U
        orig = U.fetch_manifest
        U.fetch_manifest = lambda: {
            "version": "9.9.9",
            "file": "ClaudeSafeGuard-9.9.9-x64.msi",
            "url": "https://example.invalid/a.msi",
            "size": 1,
            "mac": {"file": "ClaudeSafeGuard-9.9.9.dmg",
                    "url": "https://example.invalid/a.dmg",
                    "size": 42},
        }
        try:
            info = U.check("1.1.1")
            self.assertTrue(info["has_update"])
            self.assertEqual(info["file"], "ClaudeSafeGuard-9.9.9.dmg")
            self.assertTrue(info["url"].endswith(".dmg"))
            self.assertEqual(info["size"], 42)
        finally:
            U.fetch_manifest = orig

    def test_no_mac_section_keeps_top_level(self):
        import updater as U
        orig = U.fetch_manifest
        U.fetch_manifest = lambda: {"version": "1.1.1", "file": "a.dmg",
                                    "url": "https://example.invalid/a.dmg"}
        try:
            info = U.check("1.1.1")
            self.assertFalse(info["has_update"])
            self.assertEqual(info["file"], "a.dmg")
        finally:
            U.fetch_manifest = orig

    def test_cmp_ver(self):
        import updater as U
        self.assertEqual(U.cmp_ver("1.2.0", "1.10.0"), -1)
        self.assertEqual(U.cmp_ver("1.1.1", "1.1.1"), 0)
        self.assertEqual(U.cmp_ver("1.2", "1.1.9"), 1)

    @NEEDS_MAC
    def test_find_app_in_volume(self):
        """hdiutil 挂载与复制需在 Mac 上实测，这里只验证卷内应用查找。"""
        import updater as U
        with tempfile.TemporaryDirectory() as d:
            vol = Path(d)
            (vol / "Claude 安全卫士.app").mkdir()
            self.assertEqual(U._find_app(vol), vol / "Claude 安全卫士.app")
        with tempfile.TemporaryDirectory() as d:
            vol = Path(d)
            (vol / "Claude.app").mkdir()
            self.assertEqual(U._find_app(vol), vol / "Claude.app")


class TestFailClosedShim(unittest.TestCase):
    def test_shim_content(self):
        shim = L.ensure_fetch_shim()
        js = shim.read_text(encoding="utf-8")
        self.assertIn("setGlobalDispatcher", js)
        self.assertIn("ProxyAgent", js)
        self.assertIn("failClosed", js)
        self.assertNotIn("catch (e) {}", js.split("failClosed")[0])  # 不再静默吞错

    def test_shim_denies_without_proxy(self):
        """无代理环境变量时垫片必须禁止 fetch（用 node 实测，零外联）。"""
        node = shutil.which("node")
        if not node:
            self.skipTest("node 不可用")
        shim = L.ensure_fetch_shim()
        env = {k: v for k, v in os.environ.items() if "PROXY" not in k.upper()}
        code = (f'require(String.raw`{shim}`);'
                'fetch("https://example.invalid").then(()=>{console.log("BAD");process.exit(1)})'
                '.catch(e=>{console.log(String(e.message).includes("安全卫士")?"DENIED":"BAD");'
                'process.exit(0)});')
        r = subprocess.run([node, "-e", code], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30, env=env)
        self.assertIn("DENIED", r.stdout)


class TestEngineLifecycle(unittest.TestCase):
    """用哑出口(本机 closed 端口)验证进程管理与熔断开关，不产生真实外联。

    需要执行 macOS 版 mihomo 二进制，只能在 Mac 上跑。"""

    @NEEDS_MAC
    def test_start_break_stop(self):
        eng = Engine(BIN, lambda m: None)
        try:
            eng.start("", "socks5://127.0.0.1:1", 17990, 17991)
            self.assertTrue(eng.running())
            v = eng.api("GET", "/version")
            self.assertIn("version", v)
            # 默认选中 EXIT
            self.assertEqual(eng.api("GET", "/proxies/PROXY")["now"], "EXIT")
            # 熔断 → REJECT
            eng.break_switch(True)
            self.assertEqual(eng.api("GET", "/proxies/PROXY")["now"], "REJECT")
            self.assertFalse(eng.proxy_alive())
            # 恢复 → EXIT
            eng.break_switch(False)
            self.assertEqual(eng.api("GET", "/proxies/PROXY")["now"], "EXIT")
        finally:
            eng.stop()
        self.assertFalse(eng.running())

    @NEEDS_MAC
    def test_no_job_object(self):
        """Job Object 已移除，取而代之的是父进程看护线程。"""
        import engine as E
        import inspect
        self.assertFalse(hasattr(Engine, "_attach_job"))
        self.assertFalse(hasattr(Engine, "_close_job"))
        self.assertTrue(callable(E._start_parent_watchdog))


class TestSingleInstance(unittest.TestCase):
    """单实例锁改用 flock，Windows 上无该接口。"""

    @NEEDS_MAC
    def test_flock_single_instance(self):
        with tempfile.TemporaryDirectory() as d:
            old = C.app_home
            C.app_home = lambda: Path(d)
            try:
                import main as M
                self.assertTrue(M._single_instance())     # 首次拿到锁
                self.assertFalse(M._single_instance())    # 二次调用应失败
            finally:
                C.app_home = old


class TestDiscovery(unittest.TestCase):
    def test_scan_keys(self):
        s = D.scan_all()
        for k in ("desktop", "code", "chrome", "edge", "projects", "data_dirs"):
            self.assertIn(k, s)

    def test_mac_candidate_paths(self):
        """探测目标必须是 macOS 应用包内的可执行文件路径。"""
        src = (APP / "discovery.py").read_text(encoding="utf-8")
        self.assertIn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", src)
        self.assertIn("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", src)
        self.assertIn("/Applications/Claude.app/Contents/MacOS/Claude", src)
        self.assertNotIn("Program Files", src)

    @NEEDS_MAC
    def test_chrome_found(self):
        self.assertIsNotNone(D.find_chrome())

    @NEEDS_MAC
    def test_running_processes_shape(self):
        procs = D.running_claude_processes()
        for p in procs[:5]:
            self.assertIn("pid", p)
            self.assertIn("name", p)
            self.assertIn("command", p)


class TestLaunchers(unittest.TestCase):
    def test_flags(self):
        flags = L._browser_flags(Path("/Users/test/profile"), 17890, "en-US")
        joined = " ".join(flags)
        self.assertIn("--webrtc-ip-handling-policy=disable_non_proxied_udp", joined)
        self.assertIn("--disable-quic", joined)
        self.assertIn("--proxy-server=http://127.0.0.1:17890", joined)
        self.assertIn("--user-data-dir=", joined)
        self.assertIn("--host-resolver-rules=", joined)

    def test_flags_bypass_local(self):
        joined = " ".join(L._browser_flags(Path("/tmp/p"), 17890, "en-US", bypass_local=True))
        self.assertIn("--proxy-bypass-list=127.0.0.1,localhost", joined)

    def test_timezone_ext(self):
        with tempfile.TemporaryDirectory() as d:
            ext = L.ensure_timezone_extension(Path(d), "Asia/Tokyo")
            self.assertTrue((ext / "manifest.json").is_file())
            js = (ext / "tz.js").read_text(encoding="utf-8")
            self.assertIn("Asia/Tokyo", js)
            self.assertIn("getTimezoneOffset", js)
            self.assertIn("[native code]", js)   # toString 伪装
            self.assertIn("Proxy", js)

    def test_timezone_ext_auth(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            ext = L.ensure_timezone_extension(Path(d), "Asia/Tokyo", proxy_auth="guard:pw123")
            m = json.loads((ext / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn("webRequestAuthProvider", m["permissions"])
            bg = (ext / "bg.js").read_text(encoding="utf-8")
            self.assertIn("onAuthRequired", bg)
            self.assertIn("guard", bg)
            # 无凭据时不生成鉴权后台
            ext2 = L.ensure_timezone_extension(Path(d) / "p2", "Asia/Tokyo")
            m2 = json.loads((ext2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("permissions", m2)

    def test_shims(self):
        with tempfile.TemporaryDirectory() as d:
            written = L.write_project_shims([d], 17890, "Asia/Tokyo")
            self.assertEqual(len(written), 1)
            self.assertTrue(str(written[0]).endswith("启动Claude安全版.command"))
            text = Path(written[0]).read_text(encoding="utf-8")
            self.assertTrue(text.startswith("#!/bin/bash"))
            self.assertIn("export HTTPS_PROXY='http://127.0.0.1:17890'", text)
            self.assertIn("export CLAUDE_CONFIG_DIR=", text)
            self.assertIn("export NODE_OPTIONS=", text)
            self.assertIn('exec claude "$@"', text)

    @NEEDS_MAC
    def test_shims_executable(self):
        """可执行位需在真实 macOS 文件系统上验证。"""
        with tempfile.TemporaryDirectory() as d:
            written = L.write_project_shims([d], 17890, "Asia/Tokyo")
            mode = Path(written[0]).stat().st_mode
            self.assertEqual(mode & 0o111, 0o111)

    def test_code_terminal_uses_terminal_app(self):
        """接管终端改用 Terminal.app，并把代理变量写进 do script。"""
        src = (APP / "launchers.py").read_text(encoding="utf-8")
        self.assertIn('tell application "Terminal" to activate', src)
        self.assertIn("do script", src)
        self.assertNotIn("cmd" + ".exe", src)

    def test_proxy_env(self):
        env = L.proxy_env(17890, "Asia/Tokyo")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17890")
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1")
        self.assertEqual(env["CLAUDE_GUARD"], "1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
