# -*- coding: utf-8 -*-
"""加固全链路实测：T2/T3/T6/T7/T8。
全部流量只到 127.0.0.1 哑服务；不启动任何 Claude 程序、不触碰账号、零真实外联。
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP = Path(__file__).parent.parent / "app"
sys.path.insert(0, str(APP))

import launchers as L
from engine import Engine, ENGINE_DIR, _harden_acl
from guardian import Guardian

BIN = APP / "bin" / "mihomo.exe"
NODE = r"C:\Program Files\nodejs\node.exe"
RESULTS = []


def report(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"ip": "203.0.113.7", "seen_auth": self.headers.get("X-Auth", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def http_via_proxy(port, auth_pair, url):
    """手工经 HTTP 代理发绝对 URI 请求（验证鉴权），返回 (status, body)。"""
    import base64
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    hdr = f"GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    if auth_pair:
        hdr += "Proxy-Authorization: Basic " + base64.b64encode(auth_pair.encode()).decode() + "\r\n"
    hdr += "Connection: close\r\n\r\n"
    s.sendall(hdr.encode())
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n")[0].decode(), body.decode(errors="replace")


def main():
    # ---------- 准备：哑出口(HTTP代理) + 哑目标 ----------
    echo_port = free_port()
    echo = ThreadingHTTPServer(("127.0.0.1", echo_port), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()

    exit_port = free_port()
    exit_py = (
        "import socket,threading\n"
        "def pipe(a,b):\n"
        "    try:\n"
        "        while True:\n"
        "            d=a.recv(65536)\n"
        "            if not d: break\n"
        "            b.sendall(d)\n"
        "    except OSError: pass\n"
        "    finally:\n"
        "        try: a.close()\n"
        "        except OSError: pass\n"
        "        try: b.close()\n"
        "        except OSError: pass\n"
        "def handle(c):\n"
        "    try:\n"
        "        c.recv(262); c.sendall(b'\\x05\\x00')\n"
        "        req=c.recv(512)\n"
        "        atyp=req[3]\n"
        "        if atyp==1: host=socket.inet_ntoa(req[4:8]); port=int.from_bytes(req[8:10],'big')\n"
        "        elif atyp==3:\n"
        "            n=req[4]; host=req[5:5+n].decode(); port=int.from_bytes(req[5+n:7+n],'big')\n"
        "        else: c.close(); return\n"
        f"        up=socket.create_connection(('127.0.0.1',{echo_port}),timeout=10)\n"
        "        c.sendall(b'\\x05\\x00\\x00\\x01'+socket.inet_aton('127.0.0.1')+port.to_bytes(2,'big'))\n"
        "        threading.Thread(target=pipe,args=(c,up),daemon=True).start()\n"
        "        pipe(up,c)\n"
        "    except OSError:\n"
        "        try: c.close()\n"
        "        except OSError: pass\n"
        "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
        f"s.bind(('127.0.0.1',{exit_port})); s.listen(16)\n"
        "print('EXIT_READY',flush=True)\n"
        "while True:\n"
        "    c,_=s.accept()\n"
        "    threading.Thread(target=handle,args=(c,),daemon=True).start()\n"
    )
    exit_proc = subprocess.Popen([sys.executable, "-c", exit_py], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True)
    assert exit_proc.stdout.readline().strip() == "EXIT_READY"

    proxy_port, control_port = free_port(), free_port()
    eng = Engine(BIN, lambda m: None)
    eng.start("", f"socks5://127.0.0.1:{exit_port}", proxy_port, control_port)
    pair = eng.proxy_auth_pair()
    auth_url = eng.proxy_auth_url()
    # 等待引擎监听就绪（消除启动竞态）
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=1):
                break
        except OSError:
            time.sleep(0.2)
    try:
        # ---------- T2: 本地代理口鉴权 ----------
        st_no, _ = http_via_proxy(proxy_port, "", f"http://127.0.0.1:{echo_port}/")
        st_ok, body = "", ""
        for _ in range(3):  # 首条链路建立可能慢，允许重试
            st_ok, body = http_via_proxy(proxy_port, pair, f"http://127.0.0.1:{echo_port}/")
            if "200" in st_ok and "203.0.113.7" in body:
                break
            time.sleep(0.5)
        report("T2 无凭据被拒(407)", "407" in st_no, st_no)
        report("T2 带凭据经双跳到达目标", "200" in st_ok and "203.0.113.7" in body, st_ok)

        # ---------- T3: 垫片 fail-closed / 强制代理 ----------
        shim = L.ensure_fetch_shim()
        node_code = (
            f"require(String.raw`{shim}`);"
            f"fetch('http://127.0.0.1:{echo_port}/').then(r=>r.json())"
            ".then(j=>{console.log('IP='+j.ip);process.exit(0)})"
            ".catch(e=>{console.log('ERR='+e.message);process.exit(1)});"
        )
        env = dict(os.environ, GUARD_PROXY_URL=auth_url, HTTPS_PROXY=auth_url,
                   HTTP_PROXY=auth_url, GLOBAL_AGENT_HTTP_PROXY=auth_url,
                   GLOBAL_AGENT_HTTPS_PROXY=auth_url,
                   GLOBAL_AGENT_NO_PROXY="", NO_PROXY="")
        r = subprocess.run([NODE, "-e", node_code], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30, env=env)
        report("T3 原生fetch经鉴权代理成功", "IP=203.0.113.7" in r.stdout, r.stdout.strip()[:120])
        # 损坏垫片依赖 → 必须拒绝联网
        nm = shim.parent / "node_modules"
        bak = shim.parent / "node_modules_bak"
        nm.rename(bak)
        try:
            r2 = subprocess.run([NODE, "-e", node_code], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=30, env=env)
            report("T3 垫片失效即拒绝直连", r2.returncode != 0 and "安全卫士" in r2.stdout,
                   r2.stdout.strip()[:120])
            flag = shim.parent / "guard-fail.flag"
            report("T3 失效标记落盘", flag.is_file())
        finally:
            bak.rename(nm)
            try:
                (shim.parent / "guard-fail.flag").unlink()
            except OSError:
                pass

        # ---------- T6: Job Object 看门狗 ----------
        watchdog_py = (
            "import sys,time;"
            f"sys.path.insert(0, r'{APP}');"
            "from engine import Engine;"
            f"e=Engine(r'{BIN}', lambda m: None);"
            f"e.start('', 'socks5://127.0.0.1:{exit_port}', {free_port()}, {free_port()});"
            "print('CHILD_PID='+str(e.proc.pid), flush=True);"
            "time.sleep(600)"
        )
        child = subprocess.Popen([sys.executable, "-c", watchdog_py],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        line = child.stdout.readline().strip()
        core_pid = int(line.split("=")[1])
        time.sleep(1.0)
        child.kill()   # 强杀父进程，模拟本软件崩溃
        child.wait(timeout=10)
        deadline = time.time() + 10
        core_dead = False
        while time.time() < deadline:
            chk = subprocess.run(["tasklist", "/FI", f"PID eq {core_pid}"],
                                 capture_output=True, text=True)
            if str(core_pid) not in chk.stdout:
                core_dead = True
                break
            time.sleep(0.5)
        report("T6 父进程死亡核心随之终止", core_dead, f"core_pid={core_pid}")

        # ---------- T7: 守护先检后放 + 漂移熔断（哑服务版） ----------
        import guardian as G
        events = []
        stop = threading.Event()
        g = Guardian(eng, lambda: {"fail_closed": True, "check_interval": 15},
                     lambda k, p: events.append((k, p)), stop)
        seq = [
            {"ok": True, "ip": "203.0.113.7", "loc": "TEST", "detail": ""},
            {"ok": True, "ip": "198.51.100.9", "loc": "TEST", "detail": ""},
        ]
        orig = G.check_exit
        G.check_exit = lambda port, auth="": seq.pop(0)
        try:
            eng.break_switch(True)
            g._do_check({"fail_closed": True})
            armed_ok = g.armed and eng.proxy_alive()
            report("T7 首检通过才放行", armed_ok)
            g._do_check({"fail_closed": True})
            report("T7 IP漂移立即熔断", g.broken and not eng.proxy_alive()
                   and g.drift == {"old": "203.0.113.7", "new": "198.51.100.9"})
            ok = g.accept_drift()
            report("T7 确认后恢复放行", ok and eng.proxy_alive() and g.baseline_ip == "198.51.100.9")
        finally:
            G.check_exit = orig
            stop.set()

        # ---------- 附加: ACL 收紧 ----------
        cfg = ENGINE_DIR / "config.yaml"
        r = subprocess.run(["icacls", str(cfg)], capture_output=True, text=True)
        lines = [ln.strip() for ln in r.stdout.splitlines()
                 if ":(" in ln]  # 只看 ACE 行
        user = os.environ.get("USERNAME", "")
        acl_ok = (len(lines) == 2
                  and all(("SYSTEM:" in ln) or (user + ":" in ln) for ln in lines))
        report("附加 config.yaml ACL已收紧", r.returncode == 0 and acl_ok,
               " | ".join(lines)[:150])

    finally:
        eng.stop()
        exit_proc.kill()
        echo.shutdown()

    # ---------- T8: toString 伪装（纯本地 node 验证） ----------
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        ext = L.ensure_timezone_extension(Path(d), "Asia/Tokyo")
        tz = ext / "tz.js"
        js = (
            f"require(String.raw`{tz}`);"
            "const a = Intl.DateTimeFormat.toString();"
            "const b = Date.prototype.getTimezoneOffset.toString();"
            "const c = new Intl.DateTimeFormat('en-US').resolvedOptions().timeZone;"
            "console.log(JSON.stringify({a,b,c}));"
        )
        r = subprocess.run([NODE, "-e", js], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30)
        try:
            o = json.loads(r.stdout.strip())
            ok = ("[native code]" in o["a"] and "[native code]" in o["b"]
                  and o["c"] == "Asia/Tokyo")
            report("T8 toString伪装+时区生效", ok, r.stdout.strip()[:150])
        except Exception:
            report("T8 toString伪装+时区生效", False, (r.stdout + r.stderr)[:200])

    fails = [n for n, ok, _ in RESULTS if not ok]
    print("\n==== 实测汇总: %d/%d 通过 ====" % (len(RESULTS) - len(fails), len(RESULTS)))
    if fails:
        print("失败项:", fails)
        sys.exit(1)
    print("VERIFY_OK")


if __name__ == "__main__":
    main()