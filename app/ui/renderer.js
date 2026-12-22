/* Claude 安全卫士 · 前端逻辑（1:1 复刻原软件交互结构，自用版无授权门） */
"use strict";

const TOKEN = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);

const state = {
  data: null,
  entered: false,
  gateTimer: null,
  pollTimer: null,
  pendingLaunch: new Set(),
  bannerTimer: null,
  lastLogs: "",
  lastUpState: "",
};

/* ---------- 基础工具 ---------- */
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

async function api(path, payload) {
  const opt = { headers: { "X-Guard-Token": TOKEN } };
  if (payload !== undefined) {
    opt.method = "POST";
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(payload || {});
  }
  const r = await fetch(path, opt);
  if (!r.ok) throw new Error("本地接口不可用（HTTP " + r.status + "）");
  return r.json();
}

async function act(name, payload) {
  const r = await api("/api/" + name, payload || {});
  if (!r.ok) throw new Error(r.error || "操作失败");
  return r.result;
}

function showConfirm(title, message) {
  return new Promise((resolve) => {
    const dlg = $("confirm-dialog");
    $("confirm-dialog-title").textContent = title;
    $("confirm-dialog-message").textContent = message;
    const done = (v) => {
      dlg.removeEventListener("close", onClose);
      dlg.close();
      resolve(v);
    };
    const onClose = () => done(false);
    $("confirm-accept").onclick = () => done(true);
    $("confirm-cancel").onclick = () => done(false);
    dlg.addEventListener("close", onClose);
    dlg.showModal();
  });
}

/* ---------- 顶部横幅（启动进度 / 错误提示） ---------- */
function banner(title, detail, percent, mode) {
  const b = $("update-banner");
  b.classList.remove("hidden", "is-ok", "is-error");
  if (mode === "ok") b.classList.add("is-ok");
  if (mode === "error") b.classList.add("is-error");
  $("update-banner-title").textContent = title;
  $("update-banner-detail").textContent = detail;
  $("update-banner-percent").textContent = Math.round(percent) + "%";
  $("update-progress-fill").style.width = Math.max(0, Math.min(100, percent)) + "%";
  $("update-banner-close").classList.toggle("hidden", mode !== "error");
}
function bannerHide() { $("update-banner").classList.add("hidden"); }
$("update-banner-close").onclick = bannerHide;

function bannerError(msg) {
  banner("操作失败", msg, 100, "error");
  clearTimeout(state.bannerTimer);
  state.bannerTimer = setTimeout(bannerHide, 8000);
}

/* ---------- 自检门（替代原授权门） ---------- */
const PREFLIGHT_ITEMS = [
  { key: "api", label: "本地控制接口", detail: "仅 127.0.0.1 · 令牌鉴权，不上传任何数据" },
  { key: "core", label: "防护核心组件", detail: "mihomo 代理核心（随安装包内置）" },
  { key: "exit", label: "静态出口代理", detail: "SOCKS5 静态出口，决定对外显示的 IP" },
];

function renderPreflight(d, apiOk) {
  const box = $("preflight-results");
  box.textContent = "";
  const results = {
    api: apiOk,
    core: !!(d && d.core_ok),
    exit: !!(d && d.proxy_masked && d.proxy_masked.exit),
  };
  for (const item of PREFLIGHT_ITEMS) {
    const row = el("div", "preflight-item");
    const copy = el("div", "preflight-copy");
    copy.appendChild(el("span", "preflight-label", item.label));
    copy.appendChild(el("span", "preflight-detail", item.detail));
    row.appendChild(copy);
    const ok = results[item.key];
    const st = el("span", "preflight-state " + (ok ? "ok" : (apiOk ? "bad" : "muted")),
      ok ? "就绪" : (apiOk ? "未就绪" : "等待"));
    row.appendChild(st);
    box.appendChild(row);
  }
  return results;
}

async function gateTick() {
  let d = null, apiOk = false;
  try { d = await api("/api/state"); apiOk = true; } catch (e) { /* 接口未就绪 */ }
  const r = renderPreflight(d, apiOk);

  const locked = apiOk && d && !d.core_ok;
  $("locked-panel").classList.toggle("hidden", !locked);
  $("preflight-panel").classList.toggle("hidden", locked);
  if (locked) {
    $("locked-message").textContent = "防护核心缺失，请重新安装本软件。";
    return;
  }

  const needSetup = apiOk && !r.exit;
  $("activation-form").classList.toggle("hidden", !needSetup);
  if (needSetup) {
    $("license-subtitle").textContent = "首次使用请填写静态出口代理，保存后自动进入客户端。";
  }
  if (apiOk && r.core && r.exit) enterClient(d);
}

function enterClient(d) {
  if (state.entered) return;
  state.entered = true;
  clearInterval(state.gateTimer);
  $("license-gate").classList.add("hidden");
  $("client-shell").classList.remove("hidden");
  document.documentElement.classList.add("client-active");
  document.body.classList.add("client-active");
  state.data = d;
  render(d);
  state.pollTimer = setInterval(poll, 1500);
  fitScroll();
}

$("refresh-license").onclick = () => gateTick();

$("activation-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const msg = $("activation-message");
  msg.classList.remove("progress");
  msg.textContent = "";
  try {
    const patch = { exit_proxy: f.exit_proxy.value.trim() };
    if (f.entry_proxy.value.trim()) patch.entry_proxy = f.entry_proxy.value.trim();
    if (f.timezone.value.trim()) patch.timezone = f.timezone.value.trim();
    await act("save_config", patch);
    msg.classList.add("progress");
    msg.textContent = "已保存，正在进入客户端…";
    gateTick();
  } catch (e) {
    msg.textContent = e.message;
  }
});

/* ---------- 主界面渲染 ---------- */
const TZ_NAMES = {
  "Asia/Tokyo": "日本东京（JST）",
  "Asia/Shanghai": "中国上海（CST）",
  "America/Denver": "美国丹佛（MST）",
  "America/Chicago": "美国芝加哥（CST）",
  "America/New_York": "美国纽约（EST）",
  "America/Los_Angeles": "美国洛杉矶（PST）",
  "Europe/London": "英国伦敦（GMT）",
  "Asia/Singapore": "新加坡（SGT）",
};

const KIND_META = {
  code: { name: "Claude Code", status: "status-code" },
  edge: { name: "Microsoft Edge", status: "status-edge" },
  chrome: { name: "Google Chrome", status: "status-chrome" },
  desktop: { name: "Claude 桌面客户端", status: "status-claude" },
};

function setBadge(node, cls, text) {
  node.className = node.className.replace(/\b(ok|warn|bad|pending)\b/g, "").trim();
  node.classList.add(cls);
  node.textContent = text;
}

function render(d) {
  state.data = d;
  $("app-version").textContent = " · 版本 " + (d.version || "1.0.0");

  /* 工具栏：运行环境 */
  const runtime = $("status-runtime");
  runtime.className = "toolbar-state " + (d.busy ? "pending" : d.running ? (d.broken ? "bad" : "ok") : "pending");
  runtime.textContent = d.busy ? (d.busy_what || "处理中") : d.running ? (d.broken ? "已熔断" : d.armed ? "运行中" : "自检中") : "已停止";
  $("start").classList.toggle("hidden", d.running);
  $("stop").classList.toggle("hidden", !d.running);
  $("start").disabled = d.busy;
  $("stop").disabled = d.busy;

  /* 工具栏：四个客户端 */
  for (const kind of Object.keys(KIND_META)) {
    const m = d.managed[kind] || { state: "pending", text: "检测中" };
    const chip = $(KIND_META[kind].status);
    chip.className = "toolbar-state " + m.state;
    chip.textContent = m.text;
    const btn = $(kind === "desktop" ? "claude" : kind);
    btn.classList.toggle("is-busy", state.pendingLaunch.has(kind));
    btn.disabled = state.pendingLaunch.has(kind);
  }

  /* 启动横幅 */
  if (d.busy && /防护/.test(d.busy_what || "")) {
    const pct = Math.min(90, ((Date.now() - (state.busyStart || Date.now())) / 120) );
    if (!state.busyStart) state.busyStart = Date.now();
    banner("正在" + d.busy_what, "防护核心启动中，全程本地操作…", pct, "");
  } else if (state.busyStart) {
    state.busyStart = 0;
    banner(d.running ? (d.armed ? "运行环境已就绪" : "核心已启动 · 出口自检中") : "运行环境已停止",
      d.running ? (d.armed ? "全部流量强制走静态代理链" : "自检通过前流量全部拒绝（先检后放）") : "防护已关闭", 100, "ok");
    clearTimeout(state.bannerTimer);
    state.bannerTimer = setTimeout(bannerHide, 1600);
  }

  /* 日志控制台 */
  const logs = (d.logs || []).join("\n") || "暂无日志";
  if (logs !== state.lastLogs) {
    state.lastLogs = logs;
    const pre = $("startup-log");
    pre.textContent = logs;
    pre.scrollTop = pre.scrollHeight;
  }
  const st = $("startup-status");
  st.textContent = d.busy ? (d.busy_what + "…") : d.running ? "运行中" : "就绪";
  st.className = "small " + (d.broken ? "startup-status-error" : d.running ? "startup-status-ok" : "");

  /* 总览条 */
  const projects = d.config.projects || [];
  $("workspace-count").textContent = projects.length + " 个";
  const sel = $("active-workspace");
  const cur = sel.value;
  sel.textContent = "";
  if (!projects.length) {
    sel.appendChild(new Option("尚未添加项目 · 点击右侧管理项目", ""));
  } else {
    for (const p of projects) sel.appendChild(new Option(p, p));
    if (projects.includes(cur)) sel.value = cur;
  }
  $("workspace-container-path").textContent = sel.value
    ? "本机路径：" + sel.value
    : "本机路径直接挂载，无容器";
  $("timezone-display").textContent = TZ_NAMES[d.config.timezone] || d.config.timezone || "-";
  $("machine-id").textContent = d.machine_id || "读取中…";

  /* 在线更新状态 */
  const up = d.update || { state: "idle" };
  const upBadge = $("status-update");
  const upChanged = up.state !== state.lastUpState;
  state.lastUpState = up.state;
  upBadge.classList.remove("hidden", "ok", "bad", "pending");
  if (up.state === "available") { upBadge.classList.add("ok"); upBadge.textContent = "新 v" + (up.info && up.info.latest || ""); }
  else if (up.state === "downloading") { upBadge.classList.add("pending"); upBadge.textContent = (up.percent || 0) + "%"; if (upChanged) banner("正在下载更新", "安装包下载中…", up.percent || 0, ""); }
  else if (up.state === "ready") { upBadge.classList.add("ok"); upBadge.textContent = "待安装"; if (upChanged) banner("更新已就绪", "已启动系统安装向导，请在弹窗中确认升级，完成后重新打开本软件", 100, "ok"); }
  else if (up.state === "latest") { upBadge.classList.add("ok"); upBadge.textContent = "最新"; }
  else if (up.state === "error") { upBadge.classList.add("bad"); upBadge.textContent = "失败"; }
  else { upBadge.classList.add("hidden"); }

  /* 代理与出口 */
  const chip = $("license-proxy");
  chip.textContent = d.running ? (d.broken ? "已熔断" : "已连接") : (d.proxy_masked.exit ? "待启动" : "未配置");
  const chipDot = document.querySelector(".connection-chip i");
  if (chipDot) chipDot.style.background = d.running && !d.broken ? "var(--ok)" : d.broken ? "var(--bad)" : "var(--muted)";

  const summary = $("network-summary");
  if (!d.running) setBadge(summary, "pending", "未启动");
  else if (d.broken) setBadge(summary, "bad", "已熔断 · 断网保护");
  else if (d.exit && d.exit.status === "正常") setBadge(summary, "ok", "出口可用");
  else setBadge(summary, "warn", "自检中");

  renderProxyRows(d);
  renderServices(d);
  renderRisk(d);
  renderClientProxy(d);
  fitScroll();
}

function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(() => {});
  }
}

const COPY_SVG = '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>';

function renderProxyRows(d) {
  const box = $("proxy");
  box.textContent = "";
  const port = d.config.proxy_port || 17890;
  const rows = [
    { label: "本机代理", value: "127.0.0.1:" + port, copy: "127.0.0.1:" + port },
    { label: "静态出口", value: d.proxy_masked.exit || "未配置", mono: true },
    { label: "入口代理", value: d.proxy_masked.entry || "未配置（直连出口）", mono: true },
    { label: "Claude 出口", value: d.exit && d.exit.ip ? d.exit.ip : "启动运行环境后检测出口 IP", mono: true, small: !(d.exit && d.exit.ip) },
    { label: "出口位置", value: d.exit && d.exit.loc ? d.exit.loc : "—" },
    { label: "自检状态", value: d.exit && d.exit.status ? d.exit.status : "未启动" },
  ];
  for (const r of rows) {
    const row = el("div", "row");
    row.appendChild(el("span", "label", r.label));
    if (r.copy) {
      const inline = el("span", "port-inline");
      const v = el("span", "value mono", r.value);
      inline.appendChild(v);
      const btn = el("button", "copy-button");
      btn.type = "button";
      btn.title = "复制地址";
      btn.innerHTML = COPY_SVG;
      btn.onclick = () => copyText(r.copy);
      inline.appendChild(btn);
      row.appendChild(inline);
    } else {
      const v = el("span", "value" + (r.mono ? " mono" : "") + (r.small ? " small" : ""), r.value);
      row.appendChild(v);
    }
    box.appendChild(row);
  }
}

function firewallBadge(d) {
  const fw = d.firewall || { installed: [], missing: [] };
  const blocks = fw.installed.filter((n) => n.indexOf("Block") !== -1);
  if (blocks.length) return ["ok", "已启用 " + blocks.length + " 条"];
  return ["warn", "未安装"];
}

function firewallAction(d) {
  const fw = d.firewall || { installed: [], missing: [] };
  const blocks = fw.installed.filter((n) => n.indexOf("Block") !== -1);
  return blocks.length
    ? { label: "移除规则", action: "firewall_remove", confirm: "将移除本软件安装的防火墙出站阻断规则（需系统弹窗确认）。移除后 Claude 程序恢复直连能力，建议仅在排障时使用。\n\n确认移除吗？" }
    : { label: "安装规则", action: "firewall_install", confirm: "将安装系统防火墙出站阻断规则（需管理员弹窗确认）：\n· Claude 桌面端 / 原生 CLI 禁止直连，只能经防护代理联网\n· 防护核心显式放行\n不影响 Chrome/Edge 日常使用。\n\n确认安装吗？" };
}

function renderServices(d) {
  const box = $("services");
  box.textContent = "";
  const services = [
    {
      name: "防护核心", badge: d.running ? ["ok", "运行中"] : ["pending", "已停止"],
      detail: "本机入口 127.0.0.1:" + (d.config.proxy_port || 17890) + " · 全流量强制代理，无直连兜底",
    },
    {
      name: "断网保护", badge: d.config.fail_closed ? ["ok", "已启用"] : ["warn", "已关闭"],
      detail: "出口异常自动熔断，宁可断网也不泄露真实 IP",
    },
    {
      name: "DNS 防泄露", badge: ["ok", "已启用"],
      detail: "fake-ip 模式 · 域名全部经代理远端解析",
    },
    {
      name: "WebRTC / QUIC", badge: ["ok", "已启用"],
      detail: "禁用非代理 UDP 与 QUIC 旁路，堵住泄露通道",
    },
    {
      name: "本地代理鉴权", badge: d.running ? ["ok", "已启用"] : ["pending", "待启动"],
      detail: "代理口随机凭据，防本机其他程序借道泄露出口",
    },
    {
      name: "防火墙强制防护", badge: firewallBadge(d),
      detail: "系统级出站阻断：Claude 程序绕过代理也无法直连",
      action: firewallAction(d),
    },
    {
      name: "fetch 防绕过垫片", badge: d.shim_failed ? ["bad", "已失效"] : ["ok", "强制模式"],
      detail: d.shim_failed
        ? "垫片组件缺失，Claude Code 联网已被拒绝；请在环境设置中重装防绕过组件"
        : "垫片失效即拒绝联网（fail-closed），原生 fetch 也走代理",
    },
  ];
  for (const s of services) {
    const b = el("div", "service-box");
    const head = el("div", "service-head");
    head.appendChild(el("span", null, s.name));
    const badge = el("span", "badge " + s.badge[0], s.badge[1]);
    head.appendChild(badge);
    b.appendChild(head);
    b.appendChild(el("div", "small", s.detail));
    if (s.action) {
      const btn = el("button", "secondary small-button", s.action.label);
      btn.type = "button";
      btn.onclick = async () => {
        const ok = await showConfirm("防火墙强制防护", s.action.confirm);
        if (!ok) return;
        try { await act(s.action.action, {}); setTimeout(poll, 1500); }
        catch (e) { bannerError(e.message); }
      };
      b.appendChild(btn);
    }
    box.appendChild(b);
  }
}

function renderRisk(d) {
  const box = $("risk");
  box.textContent = "";
  let score = 0, label = "未启动", cls = "muted", type = "未知", typeCls = "muted";
  let hint = "启动运行环境后检测出口 IP";
  if (d.running && d.drift) {
    score = 5; label = "IP 漂移"; cls = "bad"; type = "漂移熔断"; typeCls = "bad";
    hint = "出口 IP 由 " + d.drift.old + " 变为 " + d.drift.new +
      "，已切断全部流量。确认新 IP 可信后再恢复。";
  } else if (d.running && d.broken) {
    score = 12; label = "已熔断"; cls = "bad"; type = "断网保护"; typeCls = "warn";
    hint = "出口异常已切断全部流量，恢复前会重新核对出口 IP";
  } else if (d.running && d.exit && d.exit.ip && d.exit.status === "正常") {
    score = 96; label = "低风险"; cls = "ok"; type = "静态出口"; typeCls = "ok";
    hint = "本地防护评估 · 双源自检通过 · 无直连兜底";
  } else if (d.running) {
    score = 60; label = "自检中"; cls = "warn"; type = "静态出口"; typeCls = "muted";
    hint = "正在经代理核对出口 IP（双源交叉验证）";
  }
  const head = el("div", "risk-head");
  head.appendChild(el("span", "risk-title", "IP 风险"));
  head.appendChild(el("span", "risk-type " + typeCls, type));
  box.appendChild(head);

  const line = el("div", "score-line");
  const scoreNode = el("div", "score " + cls);
  scoreNode.textContent = String(score);
  const unit = el("small", null, " /100");
  scoreNode.appendChild(unit);
  line.appendChild(scoreNode);
  line.appendChild(el("span", "score-label " + cls, label));
  box.appendChild(line);

  const bar = el("div", "bar");
  const fill = el("i");
  fill.style.width = score + "%";
  bar.appendChild(fill);
  box.appendChild(bar);
  box.appendChild(el("div", "risk-hint", hint));
  if (d.running && d.drift) {
    const btn = el("button", "primary small-button", "确认新出口 IP 并恢复");
    btn.type = "button";
    btn.onclick = async () => {
      const ok = await showConfirm("确认出口 IP 漂移",
        "出口 IP 已从 " + d.drift.old + " 变为 " + d.drift.new +
        "。\n静态出口正常情况下不应换 IP。请先向代理商核实新 IP 属于你的静态出口，" +
        "确认无误后再恢复，否则可能接入他人出口。\n\n确认新 IP 可信并恢复防护吗？");
      if (!ok) return;
      try { await act("accept_exit_ip", {}); poll(); }
      catch (e) { bannerError(e.message); }
    };
    box.appendChild(btn);
  }
}

function renderClientProxy(d) {
  const grid = $("client-proxy-grid");
  grid.textContent = "";
  let anyBad = false, anyGuarded = false, anyRunning = false;
  for (const kind of ["code", "edge", "chrome", "desktop"]) {
    const m = d.managed[kind] || { state: "pending", text: "检测中", found: false, running: false, guarded: false };
    if (m.state === "bad") anyBad = true;
    if (m.guarded) anyGuarded = true;
    if (m.running) anyRunning = true;

    const item = el("div", "client-proxy-item" + (m.state === "bad" ? " is-bad" : ""));
    const head = el("div", "client-proxy-item-head");
    head.appendChild(el("span", "client-proxy-name", KIND_META[kind].name));
    const badgeCls = m.state === "uninstalled" ? "pending" : m.state;
    head.appendChild(el("span", "badge " + badgeCls, m.text));
    item.appendChild(head);

    let detail;
    if (m.guarded) detail = "已通过静态代理转发，环境隔离已生效。";
    else if (m.running) detail = "检测到未走静态代理的实例，请关闭后通过客户端按钮重新打开。";
    else if (m.found) detail = "尚未启动，请从上方按钮启动。";
    else detail = "未检测到安装。";
    item.appendChild(el("div", "client-proxy-detail", detail));

    if (m.state === "bad") {
      const fix = el("button", "client-proxy-fix", "重新接入静态代理");
      fix.type = "button";
      fix.onclick = () => relaunch(kind);
      item.appendChild(fix);
    }
    grid.appendChild(item);
  }
  const sum = $("client-proxy-summary");
  if (!d.running) setBadge(sum, "pending", "待启动");
  else if (anyBad) setBadge(sum, "bad", "存在未接管实例");
  else if (anyGuarded) setBadge(sum, "ok", "已接管");
  else if (anyRunning) setBadge(sum, "warn", "检测中");
  else setBadge(sum, "pending", "空闲，联网时将自动走代理");
}

/* ---------- 动作 ---------- */
async function poll() {
  try {
    const d = await api("/api/state");
    render(d);
  } catch (e) { /* 瞬时失败忽略，下一轮重试 */ }
}

async function launch(kind) {
  if (state.pendingLaunch.has(kind)) return;
  state.pendingLaunch.add(kind);
  if (state.data) render(state.data);
  try {
    if (kind === "code") {
      const project = $("active-workspace").value;
      if (!project) {
        openProjects("请先添加并选择一个项目目录，再启动 Claude Code。");
        return;
      }
      await act("code", { project });
    } else if (kind === "desktop") {
      await act("desktop", {});
    } else {
      await act("browser", { kind });
    }
  } catch (e) {
    bannerError(e.message);
  } finally {
    setTimeout(() => {
      state.pendingLaunch.delete(kind);
      if (state.data) render(state.data);
    }, 2500);
  }
}

async function relaunch(kind) {
  const ok = await showConfirm("重新接入静态代理",
    "检测到 " + KIND_META[kind].name + " 存在未走静态代理的实例。\n请先手动关闭该实例，确认后将通过安全卫士重新打开并接入静态代理。\n\n确认重新打开吗？");
  if (ok) launch(kind);
}

$("start").onclick = async () => {
  try { state.busyStart = Date.now(); await act("toggle", {}); poll(); }
  catch (e) { state.busyStart = 0; bannerError(e.message); }
};
$("stop").onclick = async () => {
  const ok = await showConfirm("停止运行环境",
    "将停止本机防护代理与出口自检。已打开的隔离客户端会失去代理链路（防泄露设计下将无法联网）。\n\n确认停止吗？");
  if (!ok) return;
  try { state.busyStart = Date.now(); await act("toggle", {}); poll(); }
  catch (e) { state.busyStart = 0; bannerError(e.message); }
};

$("code").onclick = () => launch("code");
$("edge").onclick = () => launch("edge");
$("chrome").onclick = () => launch("chrome");
$("claude").onclick = () => launch("desktop");

$("leak-check").onclick = async () => {
  try {
    await act("browser", { kind: "chrome" });
    banner("正在打开隔离浏览器", "将在防护链路下打开泄露检测页", 60, "");
    clearTimeout(state.bannerTimer);
    state.bannerTimer = setTimeout(bannerHide, 2600);
  } catch (e) { bannerError(e.message); }
};

$("update-check").onclick = async () => {
  const up = (state.data && state.data.update) || { state: "idle" };
  try {
    if (up.state === "available") {
      const info = up.info || {};
      const ok = await showConfirm("安装更新 v" + (info.latest || ""),
        "更新说明：\n" + (info.notes || "（无说明）") +
        "\n\n将下载安装包并启动系统安装向导（需管理员确认）。\n建议先关闭本软件再完成安装。更新下载走系统直连（GitHub），不经过防护代理。\n\n确认现在安装吗？");
      if (!ok) return;
      await act("update_install", {});
    } else if (up.state !== "checking" && up.state !== "downloading") {
      await act("update_check", {});
    }
    poll();
  } catch (e) { bannerError(e.message); }
};

$("toggle-startup-log").onclick = () => {
  $("startup-console").classList.toggle("hidden");
  fitScroll();
};
$("copy-startup-log").onclick = () => copyText(state.lastLogs);

$("check-client-proxy").onclick = async () => {
  try { await act("scan", {}); setTimeout(poll, 800); }
  catch (e) { bannerError(e.message); }
};

$("reset-claude-config").onclick = async () => {
  const ok = await showConfirm("重置 Claude 环境",
    "将停止运行环境，并删除本软件创建的隔离浏览器档案、Claude Code 隔离配置目录及其缓存、书签、扩展。\n不会触碰你本机原有的 Claude 账号与日常浏览器数据。\n请先关闭由本软件打开的客户端窗口。\n\n确认清理吗？");
  if (!ok) return;
  try {
    const r = await act("reset_env", {});
    banner("隔离环境已重置", "已清理 " + (r.removed || 0) + " 项隔离数据，原有 Claude 账号未受影响", 100, "ok");
    clearTimeout(state.bannerTimer);
    state.bannerTimer = setTimeout(bannerHide, 3000);
    poll();
  } catch (e) { bannerError(e.message); }
};

/* ---------- 环境设置 ---------- */
$("check-update").onclick = () => {
  const d = state.data;
  if (!d) return;
  const f = $("settings-form");
  f.exit_proxy.value = (d.proxy_edit && d.proxy_edit.exit) || "";
  f.entry_proxy.value = (d.proxy_edit && d.proxy_edit.entry) || "";
  f.timezone.value = d.config.timezone || "Asia/Tokyo";
  f.desktop_mode.value = d.config.desktop_mode || "isolated";
  f.fetch_guard.checked = false;
  $("settings-message").textContent = "";
  $("settings-dialog").showModal();
};
$("settings-cancel").onclick = () => $("settings-dialog").close();
$("settings-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const msg = $("settings-message");
  msg.textContent = "";
  try {
    await act("save_config", {
      exit_proxy: f.exit_proxy.value.trim(),
      entry_proxy: f.entry_proxy.value.trim(),
      timezone: f.timezone.value.trim() || "Asia/Tokyo",
      desktop_mode: f.desktop_mode.value,
    });
    if (f.fetch_guard.checked) {
      await act("fetch_guard", {});
    }
    $("settings-dialog").close();
    poll();
  } catch (e) { msg.textContent = e.message; }
});

/* ---------- 管理项目 ---------- */
function openProjects(message) {
  $("projects-message").textContent = message || "";
  renderProjects();
  $("projects-dialog").showModal();
}
$("choose-workspace").onclick = () => openProjects("");
$("projects-close").onclick = () => $("projects-dialog").close();

function renderProjects() {
  const d = state.data;
  const box = $("projects-list");
  box.textContent = "";
  const projects = (d && d.config.projects) || [];
  if (!projects.length) {
    box.appendChild(el("div", "small", "尚未接管任何项目。"));
  }
  for (const p of projects) {
    const row = el("div", "preflight-item");
    const copy = el("div", "preflight-copy");
    copy.appendChild(el("span", "preflight-detail", p));
    row.appendChild(copy);
    const btn = el("button", "secondary small-button", "移除");
    btn.type = "button";
    btn.onclick = async () => {
      try { await act("remove_project", { path: p }); await poll(); renderProjects(); }
      catch (e) { $("projects-message").textContent = e.message; }
    };
    row.appendChild(btn);
    box.appendChild(row);
  }
  const known = ((d && d.scan && d.scan.projects) || []).filter(
    (x) => x.exists && !projects.includes(x.path));
  if (known.length) {
    box.appendChild(el("div", "small", "检测到本机 Claude 已有项目，可一键接管："));
    for (const x of known) {
      const row = el("div", "preflight-item");
      const copy = el("div", "preflight-copy");
      copy.appendChild(el("span", "preflight-detail", x.path));
      row.appendChild(copy);
      const btn = el("button", "secondary small-button", "接管");
      btn.type = "button";
      btn.onclick = async () => {
        try { await act("add_project", { path: x.path }); await poll(); renderProjects(); }
        catch (e) { $("projects-message").textContent = e.message; }
      };
      row.appendChild(btn);
      box.appendChild(row);
    }
  }
}

$("projects-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const msg = $("projects-message");
  msg.textContent = "";
  try {
    await act("add_project", { path: f.path.value.trim() });
    f.path.value = "";
    await poll();
    renderProjects();
  } catch (e) { msg.textContent = e.message; }
});

$("projects-shims").onclick = async () => {
  const msg = $("projects-message");
  try {
    const r = await act("shims", {});
    msg.classList.add("progress");
    msg.textContent = "已生成 " + (r.written || []).length + " 个项目启动脚本（启动Claude安全版.cmd）";
  } catch (e) {
    msg.classList.remove("progress");
    msg.textContent = e.message;
  }
};

/* ---------- 滚动适配（与原软件一致） ---------- */
function fitScroll() {
  if (!state.entered) return;
  const shell = $("client-shell");
  const need = shell.scrollHeight > window.innerHeight - 4;
  document.documentElement.classList.toggle("window-scrollable", need);
  document.body.classList.toggle("window-scrollable", need);
}
window.addEventListener("resize", fitScroll);

/* ---------- 启动 ---------- */
gateTick();
state.gateTimer = setInterval(() => { if (!state.entered) gateTick(); }, 3000);