# -*- coding: utf-8 -*-
"""核心逻辑测试：不触碰真实代理、不启动任何 Claude 程序。"""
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

BIN = APP / "bin" / "mihomo.exe"


class TestConfig(unittest.TestCase):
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
    def test_specs_and_commands(self):
        import firewall as F
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "claude.exe"
            exe.write_bytes(b"x")
            core = Path(d) / "mihomo.exe"
            core.write_bytes(b"x")
            scan = {"desktop": {"path": str(exe)}, "code": {"path": str(exe)},
                    "chrome": str(exe), "edge": str(exe)}
            specs = F.rule_specs(scan, core)
            names = {s["name"] for s in specs}
            self.assertIn("ClaudeGuard-AllowCore", names)
            self.assertIn("ClaudeGuard-BlockDesktop", names)
            self.assertIn("ClaudeGuard-BlockCode", names)
            self.assertNotIn("ClaudeGuard-BlockChrome", names)  # 默认不动浏览器
            specs2 = F.rule_specs(scan, core, include_browsers=True)
            self.assertIn("ClaudeGuard-BlockChrome", {s["name"] for s in specs2})
            cmds = F.build_commands(specs)
            self.assertTrue(any("action=block" in c for c in cmds))
            self.assertTrue(any("action=allow" in c for c in cmds))
            rm = F.build_commands(specs, remove=True)
            self.assertTrue(all("delete rule" in c for c in rm))

    def test_cmd_wrapper_not_blocked(self):
        import firewall as F
        with tempfile.TemporaryDirectory() as d:
            cmd = Path(d) / "claude.cmd"
            cmd.write_text("@echo off")
            specs = F.rule_specs({"code": {"path": str(cmd)}}, Path(d) / "none.exe")
            self.assertEqual(specs, [])   # .cmd 由 node 执行，不按程序阻断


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
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node 不可用")
        shim = L.ensure_fetch_shim()
        env = {k: v for k, v in __import__("os").environ.items()
               if "PROXY" not in k.upper()}
        code = (f'require(String.raw`{shim}`);'
                'fetch("https://example.invalid").then(()=>{console.log("BAD");process.exit(1)})'
                '.catch(e=>{console.log(String(e.message).includes("安全卫士")?"DENIED":"BAD");'
                'process.exit(0)});')
        r = subprocess.run([node, "-e", code], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30, env=env)
        self.assertIn("DENIED", r.stdout)


class TestEngineLifecycle(unittest.TestCase):
    """用哑出口(本机 closed 端口)验证进程管理与熔断开关，不产生真实外联。"""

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


class TestDiscovery(unittest.TestCase):
    def test_scan_keys(self):
        s = D.scan_all()
        for k in ("desktop", "code", "chrome", "edge", "projects", "data_dirs"):
            self.assertIn(k, s)

    def test_chrome_found(self):
        self.assertIsNotNone(D.find_chrome())


class TestLaunchers(unittest.TestCase):
    def test_flags(self):
        flags = L._browser_flags(Path("X:/profile"), 17890, "en-US")
        joined = " ".join(flags)
        self.assertIn("--webrtc-ip-handling-policy=disable_non_proxied_udp", joined)
        self.assertIn("--disable-quic", joined)
        self.assertIn("--proxy-server=http://127.0.0.1:17890", joined)
        self.assertIn("--user-data-dir=", joined)
        self.assertIn("--host-resolver-rules=", joined)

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
            text = Path(written[0]).read_text(encoding="gbk")
            self.assertIn("HTTP_PROXY=http://127.0.0.1:17890", text)
            self.assertIn("CLAUDE_CONFIG_DIR=", text)
            self.assertIn("NODE_OPTIONS=", text)

    def test_proxy_env(self):
        env = L.proxy_env(17890, "Asia/Tokyo")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17890")
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1")
        self.assertEqual(env["CLAUDE_GUARD"], "1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
