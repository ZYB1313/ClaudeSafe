# -*- coding: utf-8 -*-
"""安全启动器：所有被接管程序一律带隔离参数 + 强制代理环境启动。

浏览器加固（Chrome/Edge/Claude 桌面端）：
- 独立 user-data-dir（环境隔离，不碰用户日常档案）
- --proxy-server 强制全部流量走本地防护代理（含 DNS 远端解析）
- --host-resolver-rules 排除本机直连解析
- --webrtc-ip-handling-policy=disable_non_proxied_udp（WebRTC 防泄露）
- --disable-quic（堵 UDP 443 旁路）
- 禁用后台联网/同步/域可靠性探测等易泄露通道
- 时区对齐扩展（伪装成出口时区，防时区-IP 矛盾风控）

Claude Code：
- CLAUDE_CONFIG_DIR 指向独立隔离配置目录（环境隔离）
- HTTP(S)_PROXY/ALL_PROXY 全量注入，NO_PROXY 仅本机
- NODE_OPTIONS 强制 global-agent 走代理（防 Node 原生 fetch 绕过环境变量）
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path

from config import app_home, profiles_dir

BROWSER_HARDEN_FLAGS = [
    "--disable-quic",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-domain-reliability",
    "--disable-breakpad",
    "--disable-component-update",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-session-crashed-bubble",
    "--metrics-recording-only",
]


def proxy_env(proxy_port: int, timezone: str, auth_url: str = "") -> dict:
    url = auth_url or f"http://127.0.0.1:{proxy_port}"
    env = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
              "http_proxy", "https_proxy", "all_proxy"):
        env[k] = url
    env["NO_PROXY"] = "localhost,127.0.0.1,::1"
    env["no_proxy"] = env["NO_PROXY"]
    env["TZ"] = timezone
    env["CLAUDE_GUARD"] = "1"
    return env


def _browser_flags(profile: Path, proxy_port: int, lang: str,
                   bypass_local: bool = False) -> list[str]:
    # bypass_local: 本机回环直连（仅用于打开本地检测页，回环流量不出机、无泄露面）
    bypass = "127.0.0.1,localhost" if bypass_local else "<-loopback>"
    return [
        f"--user-data-dir={profile}",
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        f"--proxy-bypass-list={bypass}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        f"--lang={lang}",
        f"--accept-lang={lang},en",
    ] + BROWSER_HARDEN_FLAGS


def ensure_timezone_extension(profile: Path, timezone: str,
                              proxy_auth: str = "") -> Path:
    """生成 MV3 防护扩展：时区对齐（MAIN world）+ 本地代理鉴权自动应答。
    proxy_auth 为 user:pass（本地代理口凭据，仅存于隔离档案扩展内）。"""
    ext = profile / "guard-timezone-ext"
    ext.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": "Guard Timezone Alignment",
        "version": "1.2",
        "manifest_version": 3,
        "description": "Align browser timezone with proxy exit timezone.",
        "content_scripts": [{
            "matches": ["<all_urls>"],
            "js": ["tz.js"],
            "run_at": "document_start",
            "world": "MAIN",
            "all_frames": True,
        }],
    }
    if proxy_auth:
        manifest["background"] = {"service_worker": "bg.js"}
        manifest["permissions"] = ["webRequest", "webRequestAuthProvider"]
        manifest["host_permissions"] = ["<all_urls>"]
        user, _, pwd = proxy_auth.partition(":")
        bg = (
            "const AUTH = { authCredentials: { username: %s, password: %s } };\n"
            "chrome.webRequest.onAuthRequired.addListener(\n"
            "  (details, cb) => {\n"
            "    if (details.isProxy && details.challenger &&\n"
            "        details.challenger.host === '127.0.0.1') { cb(AUTH); } else { cb({}); }\n"
            "  },\n"
            "  { urls: ['<all_urls>'] }, ['asyncBlocking']);\n"
        ) % (json.dumps(user), json.dumps(pwd))
        (ext / "bg.js").write_text(bg, encoding="utf-8")
    (ext / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    tz_js = """
(function () {
  const TZ = %s;
  try {
    // 原生痕迹隐藏：被替换的函数 toString() 仍返回 "function ...() { [native code] }"
    const nativeNames = new WeakMap();
    const markNative = (fn, name) => { try { nativeNames.set(fn, name); } catch (e) {} return fn; };
    const origToString = Function.prototype.toString;
    const cloakedToString = function () {
      if (nativeNames.has(this)) {
        return 'function ' + (nativeNames.get(this) || '') + '() { [native code] }';
      }
      return origToString.call(this);
    };
    markNative(cloakedToString, 'toString');
    Function.prototype.toString = cloakedToString;

    const OrigDTF = Intl.DateTimeFormat;
    const patchDTF = new Proxy(OrigDTF, {
      construct(target, args) {
        const opts = args[1] || {};
        if (!opts.timeZone) { args[1] = Object.assign({}, opts, { timeZone: TZ }); }
        return Reflect.construct(target, args);
      },
      apply(target, thisArg, args) {
        const opts = args[1] || {};
        if (!opts.timeZone) { args[1] = Object.assign({}, opts, { timeZone: TZ }); }
        return Reflect.apply(target, thisArg, args);
      },
    });
    markNative(patchDTF, 'DateTimeFormat');
    Intl.DateTimeFormat = patchDTF;
    const rto = OrigDTF.prototype.resolvedOptions;
    const patchedRto = function () {
      const r = rto.call(this);
      if (!this.__guardTzExplicit) { r.timeZone = TZ; }
      return r;
    };
    markNative(patchedRto, 'resolvedOptions');
    OrigDTF.prototype.resolvedOptions = patchedRto;
    const origGet = Date.prototype.getTimezoneOffset;
    const patchedGet = function () {
      try {
        const s = new OrigDTF('en-US', { timeZone: TZ, timeZoneName: 'longOffset' }).format(this);
        const m = s.match(/GMT([+-])(\\d{2}):(\\d{2})/);
        if (m) {
          const mins = parseInt(m[2], 10) * 60 + parseInt(m[3], 10);
          return m[1] === '+' ? -mins : mins;
        }
        if (/GMT$/.test(s.trim())) return 0;
      } catch (e) {}
      return origGet.call(this);
    };
    markNative(patchedGet, 'getTimezoneOffset');
    Date.prototype.getTimezoneOffset = patchedGet;
    for (const fn of ['toString', 'toTimeString', 'toDateString', 'toLocaleString',
                      'toLocaleDateString', 'toLocaleTimeString']) {
      const orig = Date.prototype[fn];
      const patched = function (...a) {
        if (fn.startsWith('toLocale') && a.length === 0) { a = [undefined, { timeZone: TZ }]; }
        if (fn.startsWith('toLocale') && a[1] && !a[1].timeZone) {
          a[1] = Object.assign({}, a[1], { timeZone: TZ });
        }
        return orig.apply(this, a);
      };
      markNative(patched, fn);
      Date.prototype[fn] = patched;
    }
  } catch (e) {}
})();
""" % json.dumps(timezone)
    (ext / "tz.js").write_text(tz_js, encoding="utf-8")
    return ext


def launch_browser(exe: str, name: str, proxy_port: int, timezone: str,
                   lang: str = "en-US", url: str | None = None,
                   extra_flags: list[str] | None = None,
                   auth_url: str = "", proxy_auth: str = "",
                   local_api_port: int = 0) -> subprocess.Popen:
    profile = profiles_dir() / name
    profile.mkdir(parents=True, exist_ok=True)
    ext = ensure_timezone_extension(profile, timezone, proxy_auth)
    args = [exe] + _browser_flags(profile, proxy_port, lang,
                                  bypass_local=bool(local_api_port))
    args.append(f"--load-extension={ext}")
    if extra_flags:
        args += extra_flags
    if url:
        args.append(url)
    return subprocess.Popen(args, env=proxy_env(proxy_port, timezone, auth_url),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def launch_desktop(desktop: dict, proxy_port: int, timezone: str,
                   mode: str = "isolated", auth_url: str = "",
                   proxy_auth: str = "") -> subprocess.Popen:
    """接管 Claude 桌面端（Chromium 内核）。isolated=独立档案（推荐）；inplace=沿用原档案注入代理。
    inplace 也注入完整加固参数（实测 T1 确认商店版为 Chromium 内核，参数有效）。"""
    exe = desktop["path"]
    if mode == "inplace":
        profile = profiles_dir() / "claude-desktop-inplace-ext"
        profile.mkdir(parents=True, exist_ok=True)
        ext = ensure_timezone_extension(profile, timezone, proxy_auth)
        args = [exe,
                f"--proxy-server=http://127.0.0.1:{proxy_port}",
                "--proxy-bypass-list=<-loopback>",
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                f"--load-extension={ext}",
                ] + BROWSER_HARDEN_FLAGS
        return subprocess.Popen(args, env=proxy_env(proxy_port, timezone, auth_url),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return launch_browser(exe, "claude-desktop", proxy_port, timezone,
                          url=None, extra_flags=["--new-window"],
                          auth_url=auth_url, proxy_auth=proxy_auth)


def ensure_fetch_shim() -> Path:
    """fail-closed 引导垫片：global-agent(http/https) + undici ProxyAgent(原生 fetch)。
    任一组件缺失或代理未配置 → 直接把 fetch/http 请求替换为抛错，拒绝直连。"""
    shim_dir = app_home() / "shim"
    shim_dir.mkdir(parents=True, exist_ok=True)
    bootstrap = shim_dir / "bootstrap.js"
    js = r"""
// Claude安全卫士 fail-closed 垫片：垫片失效时宁可断网也不直连
'use strict';
const fs = require('fs');
const path = require('path');
const PROXY = process.env.GUARD_PROXY_URL || process.env.HTTPS_PROXY || process.env.HTTP_PROXY || '';
const FLAG = path.join(__dirname, 'guard-fail.flag');
function failClosed(reason) {
  try { fs.writeFileSync(FLAG, new Date().toISOString() + ' ' + reason + '\n'); } catch (e) {}
  try { process.stderr.write('[安全卫士] 防绕过垫片失效(' + reason + ')，已禁止直连联网\n'); } catch (e) {}
  const deny = function () {
    return Promise.reject(new Error('[安全卫士] fetch 已被禁用：防绕过垫片失效，拒绝直连'));
  };
  try { globalThis.fetch = deny; } catch (e) {}
  for (const mod of ['http', 'https']) {
    try {
      const m = require(mod);
      const block = function () { throw new Error('[安全卫士] 网络请求已被禁用：防绕过垫片失效'); };
      m.request = block; m.get = block;
    } catch (e) {}
  }
}
if (!PROXY || PROXY.indexOf('127.0.0.1') === -1 && PROXY.indexOf('localhost') === -1) {
  failClosed('未检测到防护代理环境变量');
} else {
  try { fs.unlinkSync(FLAG); } catch (e) {}
  let ok = true;
  try {
    require(path.join(__dirname, 'node_modules', 'global-agent', 'bootstrap'));
  } catch (e) { ok = false; failClosed('global-agent 未安装或损坏: ' + e.message); }
  if (ok) {
    try {
      const undici = require(path.join(__dirname, 'node_modules', 'undici'));
      undici.setGlobalDispatcher(new undici.ProxyAgent({ uri: PROXY }));
    } catch (e) { ok = false; failClosed('undici 未安装或损坏: ' + e.message); }
  }
}
"""
    bootstrap.write_text(js, encoding="utf-8")
    return bootstrap


def launch_code_terminal(code: dict, project: str, proxy_port: int,
                         timezone: str, auth_url: str = "") -> subprocess.Popen:
    """打开接管终端：cd 到项目目录，注入全套代理与隔离环境变量。"""
    cfg_dir = profiles_dir() / "claude-code-config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    env = proxy_env(proxy_port, timezone, auth_url)
    url = auth_url or f"http://127.0.0.1:{proxy_port}"
    env["CLAUDE_CONFIG_DIR"] = str(cfg_dir)
    shim = ensure_fetch_shim()
    node_opts = env.get("NODE_OPTIONS", "")
    env["NODE_OPTIONS"] = (node_opts + f' --require "{shim}"').strip()
    env["GUARD_PROXY_URL"] = url
    env["GLOBAL_AGENT_HTTP_PROXY"] = url
    env["GLOBAL_AGENT_HTTPS_PROXY"] = url
    env["GLOBAL_AGENT_NO_PROXY"] = "localhost,127.0.0.1,::1"
    # Windows 版靠 start 继承当前环境；macOS 的 Terminal.app 不会继承 Popen 的 env，
    # 因此把 export 直接写进 do script 的命令行里（含凭据，仅在本机终端显示）。
    q_url = shlex.quote(url)
    shell_line = (
        f"cd {shlex.quote(project)} && "
        f"export HTTPS_PROXY={q_url} HTTP_PROXY={q_url} ALL_PROXY={q_url} "
        f"NO_PROXY='127.0.0.1,localhost' "
        f"TZ={shlex.quote(timezone)} CLAUDE_GUARD=1 "
        f"CLAUDE_CONFIG_DIR={shlex.quote(str(cfg_dir))} "
        f"GUARD_PROXY_URL={q_url} "
        f"GLOBAL_AGENT_HTTP_PROXY={q_url} GLOBAL_AGENT_HTTPS_PROXY={q_url} "
        f"GLOBAL_AGENT_NO_PROXY='localhost,127.0.0.1,::1' "
        f"NODE_OPTIONS={shlex.quote(env['NODE_OPTIONS'])} && "
        f"echo '[安全卫士] 代理与隔离环境已注入' && claude"
    )
    script = 'tell application "Terminal" to do script "%s"' % shell_line.replace('"', '\\"')
    return subprocess.Popen(
        ["osascript", "-e", 'tell application "Terminal" to activate', "-e", script],
        env=env, cwd=project,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_project_shims(projects: list[str], proxy_port: int, timezone: str,
                        auth_url: str = "") -> list[str]:
    """为每个已接管项目生成 启动Claude安全版.command（双击即在防护下运行 claude）。
    注意：脚本内的本地代理凭据每次启动防护都会轮换，请在防护开启后重新生成本脚本。"""
    cfg_dir = profiles_dir() / "claude-code-config"
    shim = ensure_fetch_shim()
    url = auth_url or f"http://127.0.0.1:{proxy_port}"
    written = []
    for proj in projects:
        p = Path(proj)
        if not p.is_dir():
            continue
        sh = p / "启动Claude安全版.command"
        content = f"""#!/bin/bash
# 由 Claude安全卫士 生成：在防护代理下启动 Claude Code
export HTTP_PROXY='{url}'
export HTTPS_PROXY='{url}'
export ALL_PROXY='{url}'
export NO_PROXY='localhost,127.0.0.1,::1'
export TZ='{timezone}'
export CLAUDE_CONFIG_DIR='{cfg_dir}'
export CLAUDE_GUARD=1
export GUARD_PROXY_URL='{url}'
export GLOBAL_AGENT_HTTP_PROXY='{url}'
export GLOBAL_AGENT_HTTPS_PROXY='{url}'
export GLOBAL_AGENT_NO_PROXY='localhost,127.0.0.1,::1'
export NODE_OPTIONS='--require "{shim}"'
cd "$(dirname "$0")" || exit 1
echo "[安全卫士] 请确认 Claude安全卫士 防护已开启，否则 Claude 将无法联网（这是防泄露设计）。"
exec claude "$@"
"""
        sh.write_text(content, encoding="utf-8", newline="\n")
        try:
            sh.chmod(0o755)   # .command 需要可执行位，双击才能在终端里跑起来
        except OSError:
            pass
        written.append(str(sh))
    return written
