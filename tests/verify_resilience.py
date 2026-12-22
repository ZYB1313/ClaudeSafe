# -*- coding: utf-8 -*-
"""韧性实测：断网 / 出口闪退 / IP 波动 / 核心闪退。

真实 mihomo 引擎 + 哑 SOCKS5 出口 + 哑回显服务，全部流量仅 127.0.0.1。
不启动任何 Claude 程序、不触碰账号、零真实外联。
场景：
  R1 出口进程被杀（模拟 Clash Verge 闪退）→ 必须熔断且经代理流量全断
  R2 出口以同 IP 恢复 → 自动复核放行
  R3 出口以新 IP 恢复（模拟 IP 波动）→ 漂移熔断，确认后才恢复
  R4 防护核心 mihomo 被杀（模拟本软件核心闪退）→ 代理口即死，无直连回退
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

import guardian as G
from engine import Engine

BIN = APP / "bin" / "mihomo.exe"
STATE = {"ip": "203.0.113.7"}
EVENTS: list[tuple[str, dict, float]] = []
RESULTS = []


def report(name, ok, detail=""):
    RESULTS.append((name, ok))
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
        body = json.dumps({"ip": STATE["ip"]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def http_via_proxy(port, auth_pair, url):
    """经入口代理发绝对 URI 请求（带鉴权），返回 (status, body)。"""
    import base64
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    hdr = f"GET {url} HTTP/1.1\r\nHost: probe.invalid\r\n"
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


def make_probe(echo_port):
    """替换 check_exit：真实经 mihomo 代理链访问哑回显（fake-ip→CONNECT→哑出口→echo）。
    验证的是引擎侧真实放行/拒绝行为，而非网络真实可达性。"""
    def probe(port, auth=""):
        try:
            st, body = http_via_proxy(port, auth, f"http://probe.invalid:{echo_port}/ip")
            if "200" in st:
                return {"ok": True, "ip": json.loads(body)["ip"], "loc": "TST", "detail": ""}
            return {"ok": False, "ip": "", "loc": "", "detail": f"HTTP {st}"}
        except Exception as e:
            return {"ok": False, "ip": "", "loc": "", "detail": type(e).__name__}
    return probe


def exit_code(exit_port, echo_port):
    return (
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
        "        if atyp==1: port=int.from_bytes(req[8:10],'big')\n"
        "        elif atyp==3:\n"
        "            n=req[4]; port=int.from_bytes(req[5+n:7+n],'big')\n"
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


def start_exit(exit_port, echo_port):
    p = subprocess.Popen([sys.executable, "-c", exit_code(exit_port, echo_port)], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    assert p.stdout.readline().strip() == "EXIT_READY"
    return p


def wait_event(kind, timeout=40, since=None):
    """只匹配 since 时刻之后新产生的事件，避免消费旧事件。"""
    base = since if since is not None else time.time()
    deadline = time.time() + timeout
    while time.time() < deadline:
        for item in list(EVENTS):
            k, payload, t = item
            if k == kind and t >= base:
                EVENTS.remove(item)
                return payload, t
        time.sleep(0.5)
    return None, None


def proxy_group_now(eng):
    try:
        return eng.api("GET", "/proxies/PROXY", timeout=3).get("now", "?")
    except Exception:
        return "DEAD"


def main():
    echo_port = free_port()
    echo = ThreadingHTTPServer(("127.0.0.1", echo_port), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()

    exit_port = free_port()
    proxy_port, control_port = free_port(), free_port()

    G.check_exit = make_probe(echo_port)  # 仅替换探测目标为哑链路，引擎行为真实

    eng = Engine(BIN, lambda m: None)
    # 哑出口不支持 TLS 测速握手，仅对恢复用的 delay 探测做等价模拟：
    # 出口 TCP 可连 = 健康（delay>0），不可连 = 故障。其余全部真实 mihomo 行为。
    _real_api = eng.api

    def _api(method, path, payload=None, timeout=4.0):
        if path.startswith("/proxies/EXIT/delay"):
            try:
                with socket.create_connection(("127.0.0.1", exit_port), timeout=2):
                    return {"delay": 120}
            except OSError:
                raise RuntimeError("exit down")
        return _real_api(method, path, payload, timeout)

    eng.api = _api
    stop = threading.Event()

    def on_event(kind, payload):
        EVENTS.append((kind, payload, time.time()))

    cfg = {"check_interval": 15, "fail_closed": True}
    g = G.Guardian(eng, lambda: cfg, on_event, stop)

    exit_proc = start_exit(exit_port, echo_port)
    eng.start("", f"socks5://127.0.0.1:{exit_port}", proxy_port, control_port)
    g.start()
    try:
        # ---- 基线：首检通过（先检后放） ----
        payload, _ = wait_event("check", 30)
        report("基线 首检通过并锁定基准 IP", payload is not None and payload.get("ip") == "203.0.113.7")
        report("基线 放行后 PROXY 组=EXIT", proxy_group_now(eng) == "EXIT")

        # ---- R1 出口闪退（模拟 Clash Verge 崩溃）----
        t0 = time.time()
        exit_proc.kill()
        exit_proc.wait()
        payload, t1 = wait_event("broken", 40)
        report("R1 出口死亡被检出并熔断", payload is not None)
        report("R1 熔断后 PROXY 组=REJECT", proxy_group_now(eng) == "REJECT")
        st, _ = http_via_proxy(proxy_port, eng.proxy_auth_pair(),
                               f"http://probe.invalid:{echo_port}/ip")
        report("R1 熔断期间经代理流量被拒", "200" not in st, st)
        if payload is not None:
            print(f"    （检出耗时 {t1 - t0:.1f}s，检测周期 {cfg['check_interval']}s）")

        # ---- R2 同 IP 恢复 ----
        exit_proc = start_exit(exit_port, echo_port)
        payload, _ = wait_event("recovered", 45)
        report("R2 出口恢复后自动复核放行", payload is not None and payload.get("ip") == "203.0.113.7")
        report("R2 恢复后 PROXY 组=EXIT", proxy_group_now(eng) == "EXIT")

        # ---- R3 出口 IP 波动 ----
        exit_proc.kill(); exit_proc.wait()
        payload, _ = wait_event("broken", 40)
        report("R3 再次断流仍熔断", payload is not None)
        STATE["ip"] = "198.51.100.24"          # 代理服务商换了落地 IP
        exit_proc = start_exit(exit_port, echo_port)
        payload, _ = wait_event("drift", 60)
        ok_drift = payload is not None and payload.get("old") == "203.0.113.7" \
            and payload.get("new") == "198.51.100.24"
        report("R3 新 IP 恢复触发漂移熔断", ok_drift, json.dumps(payload or {}))
        report("R3 漂移期间 PROXY 组=REJECT", proxy_group_now(eng) == "REJECT")
        st, _ = http_via_proxy(proxy_port, eng.proxy_auth_pair(),
                               f"http://probe.invalid:{echo_port}/ip")
        report("R3 漂移未确认时流量被拒", "200" not in st, st)
        ok_accept = g.accept_drift()
        report("R3 用户确认后恢复放行", ok_accept and proxy_group_now(eng) == "EXIT")
        st, body = http_via_proxy(proxy_port, eng.proxy_auth_pair(),
                                  f"http://probe.invalid:{echo_port}/ip")
        report("R3 确认后新 IP 成为基准", "200" in st and "198.51.100.24" in body, st)

        # ---- R4 防护核心自身闪退 ----
        eng.proc.kill()
        eng.proc.wait()
        leaked = False
        try:
            st, body = http_via_proxy(proxy_port, eng.proxy_auth_pair(),
                                      f"http://probe.invalid:{echo_port}/ip")
            leaked = "200" in st
        except OSError:
            pass  # 连接被拒 = 代理口已死，被防护流量无路可走（正确行为）
        report("R4 核心死亡后代理口即失效，无直连回退", not leaked)

        n_ok = sum(1 for _, ok in RESULTS if ok)
        print(f"\n==== 韧性实测汇总: {n_ok}/{len(RESULTS)} 通过 ====")
        print("RESILIENCE_OK" if n_ok == len(RESULTS) else "RESILIENCE_FAIL")
    finally:
        stop.set()
        g.join(timeout=5)
        try:
            eng.stop()
        except Exception:
            pass
        try:
            exit_proc.kill()
        except Exception:
            pass


if __name__ == "__main__":
    main()
