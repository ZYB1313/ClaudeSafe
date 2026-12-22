# -*- coding: utf-8 -*-
"""控制器冒烟测试（状态驱动，无固定计时）：
开启防护(哑出口) → 验证运行 → 竞态双击 → 停止 → 验证停止。
不触碰真实代理/Claude，不启动任何 Claude 程序。
"""
import json
import sys
import time
import urllib.request
from pathlib import Path

APP = Path(__file__).parent.parent / "app"
sys.path.insert(0, str(APP))

import config as C
from api import ApiServer
from controller import Controller
from engine import Engine

BIN = APP / "bin" / "mihomo.exe"

# 临时哑配置，避免污染用户真实配置；同时禁止写回
_orig_load = C.load_config
C.load_config = lambda: {
    **_orig_load(),
    "exit_proxy": "socks5://127.0.0.1:1",
    "entry_proxy": "",
    "proxy_port": 17990,
    "control_port": 17991,
    "fail_closed": False,   # 哑出口必然不可达，关闭熔断避免干扰冒烟
}
C.save_config = lambda cfg: None

engine = Engine(BIN, lambda m: None)
ctrl = Controller(engine)
engine.log = ctrl.log
api = ApiServer(ctrl.api_state, ctrl.api_actions(), port=17992)
api.start()
BASE = f"http://127.0.0.1:17992"
HDRS = {"X-Guard-Token": api.token, "Content-Type": "application/json"}


def call(path, payload=None):
    data = json.dumps(payload or {}).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=HDRS,
                                 method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def wait_state(pred, timeout=30, what="状态"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = call("/api/state")
        if pred(s):
            return s
        time.sleep(0.3)
    raise AssertionError(f"等待{what}超时")


try:
    # 等扫描完成（状态驱动）
    wait_state(lambda s: bool(s.get("scan")), what="环境扫描")

    # 开启防护
    r = call("/api/toggle", {})
    assert r["ok"], r
    # 竞态防护：开启过程中再次 toggle 应被拒绝而不是错乱
    r2 = call("/api/toggle", {})
    assert not r2["ok"] and "正在进行" in r2.get("error", ""), f"竞态未被拦截: {r2}"

    s = wait_state(lambda s: s["running"] and not s["busy"], what="引擎运行")
    assert s["running"], "引擎应已运行"

    # 停止防护
    r = call("/api/toggle", {})
    assert r["ok"], r
    s = wait_state(lambda s: not s["running"] and not s["busy"], what="引擎停止")
    assert not s["running"], "引擎应已停止"

    # 再次开启→停止，验证重复循环稳定
    call("/api/toggle", {})
    wait_state(lambda s: s["running"] and not s["busy"], what="二次运行")
    call("/api/toggle", {})
    wait_state(lambda s: not s["running"] and not s["busy"], what="二次停止")

    print("SMOKE_OK")
finally:
    ctrl.shutdown()
    api.stop()
print("SMOKE_DONE")
