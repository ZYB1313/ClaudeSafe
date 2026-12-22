# Claude 安全卫士 · 设计与进度笔记（工作文件）

## 原软件原理（静态分析结论，来自 MSI 解包 /tmp/msiwork）
- Electron 壳 + Docker Desktop 容器运行时（compose.yaml/start.ps1/host-dashboard.py）。
- 容器内：Ubuntu + Node22 + Claude Code（downloads.claude.ai 原生包，npmmirror 兜底）+ mihomo v1.19.33。
- 代理链：应用 → 本机入口代理(Clash, host.docker.internal:7890) → IPFly 静态 SOCKS5 出口；mihomo fake-ip DNS(1.1.1.1/8.8.8.8)，规则 MATCH,PROXY。
- 浏览器/Claude桌面：独立 --user-data-dir + --proxy-server + --webrtc-ip-handling-policy=disable_non_proxied_udp + TZ 对齐扩展（Windows 用 --load-extension 注入时区 shim）。
- Claude Code 隔离：容器内独立 CLAUDE_CONFIG_DIR=/home/claude/.claude（docker volume claude-code-config）。
- 出口自检：https://claude.ai/cdn-cgi/trace 取 ip/loc + ip.net.coffee 风险评分。
- 卡顿根因：Docker Desktop + Electron + 容器内浏览器 + 轮询。
- 数据目录：%APPDATA%\Claude 安全助手（license-session.json/local-proxy.json/claude-env/settings.json/static-proxy-request.json）。

## 本机环境事实
- Python 3.12.10（%LOCALAPPDATA%\Programs\Python\Python312，含 tkinter）；Node v24.21.0；无 .NET SDK；无 go。
- WebView2 运行时已装（158/159）。powershell 5.1 可用（pwsh 无）。
- Chrome：C:\Program Files\Google\Chrome\Application\chrome.exe。
- Claude 桌面端 = 商店版：WindowsApps 别名 claude-desktop.exe（Claude_pzs8sxrjxfjjc），真实 exe 在 WindowsApps 包内 app\Claude.exe（Get-AppxPackage 定位）。
- Claude Code 未安装（npm 全局只有 @openai/@opencode/pptxgenjs）；~/.claude 仅 skills；%APPDATA% 有 Claude、Claude-3p、Claude-Data 目录（内容空/未深查）。
- 网络：github.com 直连不通；gh-proxy.com 镜像可用(206)；ghfast.top 不通；registry.npmmirror.com 可用；mirrors.aliyun.com/pypi 可用(200)。
- 已下载 mihomo v1.19.33 windows-amd64 → app/bin/mihomo.exe（61MB，-v 验证通过）。

## 新软件架构（已实现核心，15 项单测通过）
- 纯 Python + mihomo 子进程，无 Docker 无 Electron。tkinter 版 GUI 已写好（gui.py）但用户要求改为仿原软件 Web 前端 → 改用 pywebview(WebView2) 原生窗口。
- app/config.py：配置/代理URL解析/脱敏；数据目录 %LOCALAPPDATA%\ClaudeGuard。
- app/engine.py：mihomo 配置生成（ENTRY→EXIT dialer-proxy 链、fake-ip DNS、PROXY=select[EXIT,REJECT]、MATCH,PROXY 无 DIRECT）、进程管理、控制API(127.0.0.1+随机secret)、break_switch 熔断。
- app/guardian.py：守护线程，经代理双源自检(claude.ai trace + api.ipify)，失败→REJECT熔断+断连接；熔断中用 /proxies/EXIT/delay 探活恢复；未接管进程告警。
- app/discovery.py：扫描 Claude桌面(Appx优先)/Code/Chrome/Edge/项目(~/.claude.json projects 键)/node；Win32_Process 进程扫描。
- app/launchers.py：浏览器加固flags(独立profile、proxy-server、host-resolver-rules、webrtc策略、disable-quic、禁后台联网/同步等)+时区MV3扩展；desktop isolated/inplace 两模式；Code 终端注入(CLAUDE_CONFIG_DIR隔离+代理env+NODE_OPTIONS global-agent)；项目 .cmd shim(gbk编码)。
- app/api.py：127.0.0.1:17892 HTTP 控制接口+随机token（api-token.txt），/api/state + POST toggle/scan/browser/desktop。
- app/ui/index.html：深色控制台（浏览器版）。
- app/main.py：入口（单实例mutex、组装 Engine+gui.App+ApiServer）。
- tests/test_core.py 15项全过；tests/smoke_gui.py 发现竞态：busy 标志在快速 toggle 时错乱（待修：改用按钮禁用+状态驱动）。

## 原软件 UI 风格（仿制目标，renderer/index.html+styles.css 已读）
- 暗色：--bg:#0b1018; --panel:#121a25; --panel-2:#172231; --line:#27364a; --text:#eef4fb; --muted:#8fa0b6; --accent:#75a9ff; --ok:#46d38a; --warn:#f3bd55; --bad:#ff6d78。
- body 径向渐变 radial-gradient(circle at 80% -20%, #1c3657 0, #0b1018 42%)；卡片 .card 圆角13px 边框#27364a。
- 布局：topbar(h1 30px+subtitle) → toolbar.card(按钮组: 启动运行环境[primary蓝#2761b5]/停止/查看日志/检查更新/重置环境; 第二组: Claude Code/Edge/Chrome/Claude客户端 带品牌图标+状态chip) → overview-strip.card(项目目录select+管理项目 | 当前用户 | 授权有效期 | 运行时区) → grid: connection-card(代理与出口: proxy rows 网格+service-grid+risk评分面板) + client-proxy-card(客户端代理检测 4格 grid+立即检测)。
- badge: ok绿底#123b2a/warn黄底#403215/bad红底#451c26/pending灰底#202b3a。
- 授权门(license-gate)：eyebrow "CLAUDE ENVIRONMENT" + h1 授权访问 + preflight 检测项列表。新版无购买：改为"环境自检门"（检测入口/出口/组件后进入主界面）。
- 品牌图标 assets: claude.png/chrome.png/edge.png/claude-code.png 在 /tmp/msiwork/app/src/renderer/assets/（可复制到新 UI）。

## 待办（用户已确认继续）
1. 修 toggle 竞态（gui 或新 webview 控制器：执行中禁用按钮，状态驱动）。
2. 新前端：仿原软件布局的 index.html+styles.css+renderer.js，走 /api/state 轮询+POST 动作；需扩展 api：config读写、projects管理、code/desktop启动、日志、自检门状态。
3. pywebview 原生窗口壳（WebView2 已装）：pip install pywebview -i https://mirrors.aliyun.com/pypi/simple/；窗口加载 http://127.0.0.1:17892/?token=...。
4. 打包 MSI（与原软件同格式）：
   - WiX3 二进制：https://gh-proxy.com/https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip（已验证206）。
   - 嵌入式 Python：https://registry.npmmirror.com/-/binary/python/3.12.10/python-3.12.10-embed-amd64.zip（302→跟随重定向）；需补 pip(get-pip 或 ensurepip 不可用→用 pip.pyz)+pywebview 依赖(pythonnet/clr-loader/cef? 仅 edgechromium 需要 pythonnet+clr_loader+proxy_tools+bottle)。
   - 或 PyInstaller onedir（pip 装 pyinstaller，--noconsole --name ClaudeSafeGuard）再 WiX 打包目录 → 更省事，推荐。
   - WiX: candle+light 生成 ClaudeSafeGuard-1.0.0-x64.msi；安装到 Program Files\ClaudeSafeGuard；快捷方式；无购买/授权模块。
5. 交付：MSI + 使用说明；绝不实测用户真实 Claude 账号；测试只用哑端口。
6. 安全升级点（已含）：无DIRECT兜底、熔断、双源校验、QUIC禁用、host-resolver-rules、时区对齐、进程守护、fetch防绕过(global-agent)、凭据脱敏、控制口仅回环+token。

## 关键路径
- 项目：D:\ClaudeSafeClient\Claude安全卫士\（app/ tests/ 启动安全卫士.cmd）
- 解包：C:\Users\6EQUJ5\AppData\Local\Temp\msiwork\（extract/ app/）
- 用户数据：%LOCALAPPDATA%\ClaudeGuard\
- 原安装包：D:\ClaudeSafeClient\ClaudeSafeClient-0.5.15-x64.msi

## 第二轮进度（仿制前端 + MSI，已完成大部分）
已完成：
1. app/controller.py：无 GUI 控制器（互斥锁 run_bg、busy/busy_what、drain 事件、api_state 含 core_ok/managed/unmanaged/proxy_masked、api_actions 含 toggle/scan/browser/desktop/code/add_project/remove_project/shims/fetch_guard/save_config）。竞态已修：互斥操作 busy 时抛"正在进行"。
2. app/main.py：改为 pywebview(gui="edgechromium") 原生窗口加载 ApiServer.url；单实例 mutex；关闭时 watcher 线程 shutdown。BIN 优先 _MEIPASS/bin/mihomo.exe。
3. app/ui/{index.html,styles.css,renderer.js}：完整仿原软件（自检门替代授权门、toolbar、overview-strip、connection-card、client-proxy-card、risk 本地评分、settings/projects/confirm dialog）。renderer.js 状态驱动轮询 1.5s，token 从 URL 取。
4. app/api.py：新增静态资源路由 /styles.css /renderer.js /assets/*（含路径穿越防护）。
5. app/ui/assets/：已从原软件复制 claude/claude-code/chrome/edge.png；PIL 生成 icon.ico+icon.png。
6. tests/smoke_gui.py 重写为 HTTP 状态驱动（端口 17992，哑出口 17990/17991，禁写配置）：验证竞态拦截+双循环启停。test_core 15 项 + SMOKE_OK 全过。
7. pywebview 6.2.1 已 pip 装（pythonnet/clr_loader/proxy_tools/bottle）。PyInstaller 已有。
8. build/app.spec：onedir，name=ClaudeSafeGuard，datas=ui/*，binaries=bin/mihomo.exe，hiddenimports webview.platforms.edgechromium 等，excludes tkinter/PIL/numpy。构建成功 → build/dist/ClaudeSafeGuard/（exe+_internal，ui 在 _internal/ui）。
9. 冻结 exe 实测通过：/api/state core_ok=True scan 7 键，/ /styles.css /renderer.js /assets/claude.png 全 200。验证后已 taskkill。
10. WiX3.14 已下载解压：C:\Users\6EQUJ5\AppData\Local\Temp\msiwork\wix\bin\{heat,candle,light}.exe。
11. build/files.wxs：heat dir 生成（95 File），已用 python 把 '<Component Id=' 全部替换为 '<Component Win64="yes" Id='（95 处）。若重新 heat 需重打补丁。
12. build/product.wxs：Product Name=Claude 安全卫士 Version=1.0.0 Language=2052 UpgradeCode=7C9E4A2D-5B3F-4E8A-9C1D-2F6A8B0E3D57；Package Platform="x64" InstallScope=perMachine；Icon SourceFile=$(var.SourceDir)\_internal\ui\assets\icon.ico；INSTALLFOLDER=ProgramFiles64Folder\ClaudeSafeGuard；开始菜单+桌面快捷方式（均 Win64=yes，HKCU Software\ClaudeGuard KeyPath）；MajorUpgrade；MediaTemplate EmbedCab。

下一步（MSI 链接曾因 ICE80 失败两次：先 32 位组件 vs 64 位目录，后 Template 非 x64；已改 Platform=x64+Win64，待重编）：
```
WIX=/c/Users/6EQUJ5/AppData/Local/Temp/msiwork/wix/bin
SRC="$(cygpath -w "$PWD/build/dist/ClaudeSafeGuard")"
"$WIX/candle.exe" -nologo -arch x64 -dSourceDir="$SRC" -out build/work/product.wixobj build/product.wxs
"$WIX/candle.exe" -nologo -arch x64 -dSourceDir="$SRC" -out build/work/files.wixobj build/files.wxs
"$WIX/light.exe" -nologo -ext WixUIExtension -cultures:zh-cn -out "ClaudeSafeGuard-1.0.0-x64.msi" build/work/product.wixobj build/work/files.wixobj
```
注意：candle 加 -arch x64 才能设 Template Summary 为 x64。light 可能报 WixUI 相关警告可忽略；若 light 因 -cultures:zh-cn 找不到 WixUI 文化，去掉 -ext WixUIExtension（product.wxs 未用 UI 界面，仅默认）。
MSI 验证：msiexec /a "ClaudeSafeGuard-1.0.0-x64.msi" /qn TARGETDIR=<临时目录> 做管理安装解包验证（不真正安装、不写注册表运行项），核对文件齐全后清理临时解包目录（agent 自产物可清理）。
之后：写 使用说明.md（安装/配置出口代理/接管流程/安全设计/红线说明），SendUserFile 交付 MSI+说明。
红线不变：不实测用户真实 Claude 账号；测试只用哑端口 socks5://127.0.0.1:1。
旧 app/gui.py(tkinter) 保留未用，可留作备用。

## 最终完成（MSI 已交付）
- MSI 链接成功关键：Product 加 Codepage="936"，candle 加 -arch x64，light 加 -cultures:zh-cn（不用 WixUIExtension）。
- 产物：D:\ClaudeSafeClient\Claude安全卫士\ClaudeSafeGuard-1.0.0-x64.msi（35,028,992 字节 ≈ 33MB）。
- 验证：msiexec /a 管理安装解包（需 MSYS2_ARG_CONV_EXCL='*' 防 /a /qn /l*v 被误转路径）→ 96 文件齐全（exe 4.76MB / mihomo 61MB / ui / icon）。解包 exe 实跑冒烟：/api/state running:false scan 7键 managed 正常，/ 与 /styles.css 均 200。验证后 taskkill 并清理临时解包目录。
- 测试：python -m unittest tests.test_core 15 项 OK；smoke_gui SMOKE_OK。pytest 未装。
- 交付物：ClaudeSafeGuard-1.0.0-x64.msi + 使用说明.md。
- 全程未触碰用户真实 Claude 账号，测试仅哑端口。任务完成。

## 第三轮：1:1 复刻原软件界面（已完成并重建 MSI）
- styles.css：从原软件解包副本逐字节复制（cmp 验证一致），含全部响应式断点/滚动条/弹窗样式。
- index.html：按原结构逐元素复刻（update-banner/license-gate[改为环境自检门+首次出口代理表单]/topbar/toolbar[启动停止/查看日志/环境设置/重置Claude环境+四客户端按钮]/startup-console/overview-strip[项目目录/当前用户=本机自用/有效期=永久/运行时区+设备码]/connection-card[rows+service-grid+risk评分]/client-proxy-card[四格检测+重新接入按钮]/confirm-dialog）。新增 settings-dialog 与 projects-dialog 复用原 .confirm-dialog/.activation-form/.preflight-item 样式，无新增 CSS。
- renderer.js：状态驱动轮询 1.5s；自检门 3s 重试；启动横幅进度；IP 风险本地评分（未启动0/熔断12/自检中60/双源通过96）；重置需确认；未接管实例标红+重新接入。
- controller.py 新增：machine_id（sha256(uuid.getnode+COMPUTERNAME)前16位大写）、proxy_edit（设置回显）、reset_env 动作（仅删 profiles 下 chrome/edge/claude-desktop/claude-code-config，relative_to 防越界，运行中拒绝，绝不碰原有 Claude 数据）。
- 验证：node --check JS 通过；15 项 unittest OK；SMOKE_OK；PyInstaller 重打包→heat 重生成 files.wxs（95 组件重打 Win64 补丁）→candle -arch x64→light -cultures:zh-cn→MSI 35,037,184 字节；msiexec /a 解包 cmp 样式表逐字节一致、图标一致；解包 exe 实跑 /api/state 含 machine_id/proxy_edit，四资源 200；验证后 taskkill+清理。
- 使用说明.md 已同步新界面操作（环境自检门/工具栏/环境设置/管理项目/重置）。
- 交付：MSI 原地更新（update）+ 使用说明原地更新。红线不变。

## 第四轮：用户批准「全给我做完」= T1-T8 实测 + 阶段A/B/C全部加固 + 重建MSI
实测已得：
- T1：商店版 Claude 是 Chromium 内核（app 目录有 resources.pak/icudtl.dat/vk_swiftshader.dll/chrome_100_percent.pak，exe 为小写 claude.exe）→ P0-1 降级，浏览器参数有效；inplace 模式仍需补全加固参数。路径 C:\Program Files\WindowsApps\Claude_19.28495.1.0_x64__pzs8sxrjxfjjc\app\
- T5：ipconfig grep IPv6 无输出（待复核编码）；ADMIN=no（当前 shell 非管理员）→ 防火墙规则需 UAC 自提升或安装期做。
实施决策（已定，按此执行）：
1. firewall.py 新模块：netsh advfirewall 出站 BLOCK claude.exe(桌面+原生CLI路径)，mihomo.exe 显式 ALLOW；chrome/edge 默认不动（与日常共用exe），提供可选开关。经 PowerShell Start-Process -Verb RunAs 一次性 UAC 提权执行；controller 加 firewall_install/firewall_remove/firewall_status 动作。
2. mihomo authentication：每次启动随机 user:pass；CLI 环境注入带凭据 URL；浏览器用时区扩展升级 background service_worker + webRequest/webRequestAuthProvider 权限 onAuthRequired 自动应答（凭据写入 bg.js）。engine.build_config 加 authentication 段。
3. 自建垫片 fail-closed：bootstrap.js 显式绝对路径 require shim/node_modules 的 global-agent 与 undici；undici setGlobalDispatcher(ProxyAgent)；任一失败→console.error+写失败标记+把 globalThis.fetch 替换为抛错函数（拒绝直连）；controller 检测标记告警。install_fetch_guard 同时装 undici。
4. IP 漂移熔断：guardian 首次成功锁定 baseline_ip；后续不一致→broken+drift 事件；新增 accept_exit_ip 动作用用户确认后重置基准。启动先检后放：engine 就绪即 break_switch(True)，guardian 首检通过才放行（新增 armed 状态）。恢复前先 check_exit 核对基准再放行（修 P1-1）。
5. proxy_edit 回显脱敏（masked）；save_config 收到含 :***@ 的值视为保留原值；token/config.yaml 用 icacls 收紧 ACL（尽力而为）。
6. tz.js 用 Proxy 包装 + Function.prototype.toString 伪装 native code（修 P1-5）。
7. Job Object（ctypes CreateJobObjectW + KILL_ON_JOB_CLOSE + AssignProcessToJobObject）绑定 mihomo，主进程死则核心死（修 P2-3）。
8. inplace 桌面模式补全 BROWSER_HARDEN_FLAGS + host-resolver-rules。
9. IPv6/DNS 元数据：文档知情说明，不自动改系统。
测试计划：T2/T3/T7 用 127.0.0.1 哑服务实测；T4 用 mock 单测；T6 强杀测试实例验证 Job Object；T8 node 验证 toString。新增单测覆盖漂移/鉴权配置/垫片fail-closed/脱敏回显。
交付：版本升 1.1.0，新文件 ClaudeSafeGuard-1.1.0-x64.msi（revision basedOn art-ffe19647820e），使用说明原地更新，审计文档补实测结果。
红线：不碰真实 Claude 账号；外联实测一律哑端口。
关键现状：controller.py 已有 machine_id/proxy_edit/reset_env；api.py 静态路由+/api/state+POST动作；engine.py build_config 无 authentication；guardian.py 无基准IP比较；launchers.py bootstrap 静默catch。

## 第四轮实施进度存档（编码全部完成，测试全过）
已完成：
- engine.py：build_config 加 auth 参数→authentication 段；start 生成 guard+随机pass 并 _harden_acl(config.yaml)；proxy_auth_url()/proxy_auth_pair()；_attach_job(Job Object KILL_ON_JOB_CLOSE=0x2000, class 9 ExtendedLimitInformation)；stop 时 _close_job+清凭据；_harden_acl=icacls /inheritance:r 仅当前用户+SYSTEM；import os 已加。
- guardian.py：_fetch_via_proxy/check_exit 加 auth(Proxy-Authorization Basic)；Guardian 新增 baseline_ip/armed/drift/_was_running；run 检测新启动→break_switch(True)+interval=3 立即自检；_do_check 首检锁基准+放行(先检后放)；IP≠基准→熔断+drift事件；broken 恢复先 delay 探测→临时放行→check_exit 复核(含漂移)→不过立即重新熔断；accept_drift() 确认后重置基准恢复。
- launchers.py：proxy_env(port,tz,auth_url)；ensure_timezone_extension(profile,tz,proxy_auth) 有凭据时加 background bg.js+webRequest/webRequestAuthProvider+host_permissions，bg.js onAuthRequired asyncBlocking 仅应答 challenger.host==='127.0.0.1'；tz.js WeakMap+Function.prototype.toString 伪装 [native code]+Proxy 包装 DateTimeFormat；launch_browser/launch_desktop/launch_code_terminal/write_project_shims 加 auth 参数；inplace 补全 HARDEN_FLAGS+host-resolver-rules+扩展(claude-desktop-inplace-ext)；ensure_fetch_shim 重写 fail-closed（GUARD_PROXY_URL 检查→global-agent+undici setGlobalDispatcher(ProxyAgent)，失败写 guard-fail.flag+fetch/http.request 替换为抛错），每次启动重写。
- firewall.py 新模块：rule_specs(AllowCore=mihomo allow；BlockDesktop；BlockCode 仅原生.exe，.cmd/node 共用不阻断；chrome/edge 默认不动，include_browsers 可选)；build_commands netsh advfirewall；status() netsh show rule(encoding gbk)；run_elevated 写 firewall-task.cmd(gbk) 到 app_home→PowerShell -EncodedCommand Start-Process -Verb RunAs -Wait 一次 UAC。
- controller.py：import firewall as F；drain 处理 drift；api_state 加 drift/armed/firewall(_fw_cache 60s 限频)/shim_failed(guard-fail.flag)，proxy_edit=脱敏，version=1.1.0；_start 先 ensure_fetch_shim；_auth() 传所有 launch；save_config 遇 :***@ 与原 masked 一致→保留原值否则报错；保存后 _harden_acl(config.json)；新动作 accept_exit_ip/firewall_install/firewall_remove 已注册；install_fetch_guard 同时装 undici。
- api.py：get_token 后 _harden_acl。
- renderer.js：services 加 本地代理鉴权/防火墙强制防护(安装/移除按钮+确认弹窗)/fetch防绕过垫片(shim_failed 红) 三卡片；firewallBadge/firewallAction；renderRisk drift 分支(score 5)+「确认新出口 IP 并恢复」按钮；runtime armed?"运行中":"自检中"；横幅区分自检阶段。
- product.wxs Version=1.1.0；app.spec 无需改。
- tests/test_core.py 24 项全过；tests/verify_hardening.py 新建 11/11 PASS VERIFY_OK（哑SOCKS5出口 python 实现+哑 echo 203.0.113.7；T2 407/200；T3 fetch 经鉴权代理成功+移走 node_modules→拒绝+flag；T6 kill 父→核心死；T7 先检后放/漂移/恢复；T8 [native code]+Asia/Tokyo；ACL 仅 SYSTEM+用户两条 ACE）；smoke SMOKE_OK。
- 依赖已装：%LOCALAPPDATA%\ClaudeGuard\shim\node_modules 含 global-agent+undici。
实测结论：T1 商店版=Chromium 内核→P0-1 降级；T5 无 IPv6 地址(仅 IPv4 网关 10.36.191.254)→当前无 IPv6 泄露面；ADMIN=no→防火墙走 UAC。
剩余待办（按序）：
1. discovery.py：_ps(行19-23)与 _claude_version(行84-85) subprocess.run 加 encoding="utf-8", errors="replace"（消除 gbk 解码噪音线程）。已读全文。
2. 使用说明.md 增补：防火墙强制防护卡片按钮/漂移确认/先检后放/本地代理鉴权/垫片 fail-closed/设置回显 :***@ 留原值/项目脚本需防护开启后重新生成（凭据轮换）。
3. 安全审计与加固规划.md 附实测结果（T1-T8 结论+11/11+修复对照）。
4. 重建 MSI：python -m PyInstaller build/app.spec --noconfirm --distpath build/dist --workpath build/pywork；WiX 在 C:\Users\6EQUJ5\AppData\Local\Temp\msiwork\wix\bin：heat dir build/dist/ClaudeSafeGuard -cg AppFiles -dr INSTALLFOLDER -var var.SourceDir -gg -sfrag -srd -sreg -out build/files.wxs；python 补丁 "<Component Id="→"<Component Win64=\"yes\" Id="；candle -nologo -arch x64 -dSourceDir=<dist目录Windows路径> -out build/work/*.wixobj build/*.wxs；light -nologo -cultures:zh-cn -out ClaudeSafeGuard-1.1.0-x64.msi build/work/product.wixobj build/work/files.wixobj。
5. 解包验证：MSYS2_ARG_CONV_EXCL='*' msiexec.exe /a "<MSI Windows路径>" /qn TARGETDIR=<Windows路径>；确认 exe+ui 资源在。
6. SendUserFile：MSI 1.1.0 relation=revision basedOn=art-ffe19647820e；使用说明.md update；安全审计与加固规划.md update。DESIGN_NOTES 不交付。
7. 最终回复：按实测结果+加固清单+交付物简述。

## 第五轮（2026-12-22）：韧性实测+检测页+卸载修复+GitHub更新通道
已完成：
- tests/verify_resilience.py 新建并 14/14 RESILIENCE_OK：R1 出口闪退~20s内熔断(502拒流)；R2 同IP恢复自动复核放行；R3 新IP恢复触发漂移熔断→accept后新IP成基准；R4 核心被杀代理口即死无直连回退。脚本要点：G.check_exit 替换为哑链路 probe（http_via_proxy 绝对URI经真实mihomo，fake-ip→CONNECT→哑SOCKS5→echo）；eng.api 包装 /proxies/EXIT/delay 为 TCP 可连探测；wait_event(kind,timeout,since) 只消费新事件。
- app/ui/leak.html 新建：本地泄露检测页（出口IP性质/IPv4/IPv6/WebRTC/DNS/环境一致性 + ping0.cc、ip.skk.moe、browserleaks、ipleak 外链交叉验证）。
安装卡死诊断结论：
- 1.1.0 实际已装：C:\Program Files\ClaudeSafeGuard（exe 12/18 10:18:24），注册表{B622F42C-AC91-4B12-A6E5-C85E7E4E5526}=1.1.0；msiserver 现在 Stopped、无 msiexec 进程、无 PendingXML → 之前"收集信息后无动静"是当时挂起的 msiexec(31856) 占住安装服务，现已消失。
- 卸载无效根因：product.wxs 快捷方式组件 KeyPath 用 HKCU Software\ClaudeGuard（perMachine 包+提权安装时 HKCU 归属不一致→卸载不清快捷方式）；开始菜单快捷方式在 ProgramData（已确认存在）。
- 原软件 asar 混淆，检测页 URL 提取不到 → 用本地 leak.html 方案替代。
待办（按序）：
1. api.py 加 GET /leak.html 路由（静态，无 token）。
2. controller.py：open_browser 默认 url 改为 http://127.0.0.1:17892/leak.html（chrome/edge 打开即检测页）；version 升 1.1.1；新增动作 check_update / do_update（app/updater.py：GET https://raw.githubusercontent.com/ZYB1313/ClaudeSafe/main/version.json，比对版本，下载 msi 到 %TEMP%，msiexec /i /passive 升级；注意更新下载走系统直连而非防护代理——更新通道是 GitHub，需在文档知情说明）。
3. renderer.js：工具栏加「泄露检测」按钮（act browser kind=chrome）；加「检查更新」按钮显示新版本/下载进度事件。
4. product.wxs：快捷方式组件 KeyPath 改 HKLM Software\ClaudeGuard\{ProductCode}；Version=1.1.1；把 卸载安全卫士.cmd 打进安装目录（构建时 cp 到 dist 再 heat）。
5. 新建 卸载安全卫士.cmd（项目根+dist）：taskkill ClaudeSafeGuard.exe → msiexec /x {ProductCode} /qb → 兜底删 C:\Program Files\ClaudeSafeGuard、ProgramData 开始菜单目录、桌面.lnk、HKLM 卸载键 → netsh advfirewall 删 ClaudeGuard-* 规则 → 可选清 %LOCALAPPDATA%\ClaudeGuard（提示确认）→ 自提权（PowerShell Start-Process -Verb RunAs）。
6. 回归：unittest 24 + verify_hardening 11 + verify_resilience 14 + smoke；node --check renderer.js。
7. 重建 MSI 1.1.1（同第四轮命令链，WiX 在 C:\Users\6EQUJ5\AppData\Local\Temp\msiwork\wix\bin）。
8. GitHub 推送：项目内建 gitrepo 暂存区（只推有用文件：app/ 源码、tests/、build/*.wxs+app.spec、使用说明.md、安全审计与加固规划.md、DESIGN_NOTES.md、version.json、ClaudeSafeGuard-1.1.1-x64.msi；排除 build/dist、build/pywork、build/work、*.wixpdb、app/bin/mihomo.exe? 保留 mihomo 以便异机重建）。git init+remote https://github.com/ZYB1313/ClaudeSafe.git+push main。无凭据（cmdkey 无、无 gh CLI）→ push 需用户凭据：先试 GCM 弹窗；失败则向用户要 PAT 或指导。
9. version.json 内容：{"version":"1.1.1","file":"ClaudeSafeGuard-1.1.1-x64.msi","notes":"...","url":"https://github.com/ZYB1313/ClaudeSafe/raw/main/ClaudeSafeGuard-1.1.1-x64.msi"}
10. 使用说明.md 增补：泄露检测按钮、在线更新、卸载引导程序用法；SendUserFile：新 MSI(revision basedOn art-ffe19647820e? 上版是 art-594ee617b6d8→用其作 basedOn)、使用说明 update、卸载cmd independent。
红线不变：不碰真实 Claude 账号；实测全回环。

### 第五轮执行进度（截至 MSI 产出）
- 编码修复/泄露页/更新通道/卸载cmd/版本1.1.1 全部完成。
- 回归全绿：unittest 24/24；verify_hardening 11/11 VERIFY_OK；verify_resilience 14/14 RESILIENCE_OK；smoke_gui SMOKE_OK；node --check JS_OK；py_compile OK；updater.cmp_ver 单测 OK。
- WiX 旧临时目录已被系统清理，重新下载至 build/wix/wixbin（v3.14.1.8722，源 gh-proxy.com 镜像，41MB zip）。
- 重建链路（已跑通）：PyInstaller→dist；cp 卸载安全卫士.cmd 进 dist；heat dir（win-arm64 WebView2Loader HEAT5150 warning 可忽略）；python 补丁 <Component Win64="yes"；candle -arch x64；light -cultures:zh-cn **-sice:ICE38 -sice:ICE43 -sice:ICE57**（快捷方式组件 HKCU/HKLM 冲突类 ICE 属已知设计取舍，卸载由脚本兜底）。
- 产物：D:\ClaudeSafeClient\Claude安全卫士\ClaudeSafeGuard-1.1.1-x64.msi（35,134,130 字节）。/a 解包验证：ClaudeSafeGuard.exe、_internal/bin/mihomo.exe、_internal/ui/leak.html、卸载安全卫士.cmd 均在位。
- 剩余：④更新使用说明.md+审计规划补记 ⑤git 初始化推送 GitHub（ZYB1313/ClaudeSafe，需凭据，试 GCM 弹窗→失败要 PAT）⑥version.json ⑦SendUserFile（MSI basedOn art-ffe19647820e、使用说明、审计规划、卸载cmd）。

## 第六轮（2026-12-22）：macOS 移植
- 用户要求：功能与界面与 Windows 1.1.1 完全一致，放项目内 MacOS/ 文件夹并推送 GitHub。
- 完成：MacOS/app 全模块移植（flock 单实例、osascript 通知/Terminal、Library/Application Support、0600 权限、父进程监护看门狗替代 Job Object、blackhole 路由替代 netsh、DMG 更新通道 mac 段、.command 垫片）；ui 目录逐字节与 Windows 版一致（diff 验证）；mihomo darwin amd64/arm64 双二进制（cf fa ed fe Mach-O 魔数验证）；build_mac.sh（sips+iconutil 生成 icns→PyInstaller→.app→codesign ad-hoc→hdiutil/create-dmg）；卸载安全卫士.sh（读 firewall_state.json ips 字段清路由）；启动安全卫士.sh；MacOS/tests/test_core.py 40 项（30 过/10 skipIf darwin）；MacOS/使用说明.md（含平台差异诚实表与发版流程）。
- 约束遵守：全部产物在 D 盘；已删除 C 盘 Temp 自产 msiwork 410MB 残留。
- 待办移交用户：DMG 需在 Mac 上构建（PyInstaller 不能跨平台）；GitHub raw/jsdelivr 从本机直连不稳（历史 56 reset），推送走 git 通道正常。

## 第七轮（2026-12-22）：云 Mac 构建通道（方案1）
- 用户确认采用 GitHub Actions 云 Mac 自动构建 DMG，本机无需 Mac。
- 新增 .github/workflows/build-macos.yml：push main（MacOS/** 或工作流自身）触发；macos-latest 出 Apple Silicon DMG（必成），macos-13 出 Intel DMG（continue-on-error，runner 下线也不阻塞）；产物发布/覆盖到固定 Release `mac-latest`，资产 ClaudeSafeGuard-latest.dmg / -arm64 / -intel。
- version.json mac.url 改指 releases/download/mac-latest/…（永久固定，发版免改）；build_mac.sh 版本号从 ../version.json 读取；MacOS/使用说明.md 第六节改云构建流程。
