#!/bin/bash
# Claude 安全卫士 · macOS 卸载引导程序
# 用法：在终端执行  bash 卸载安全卫士.sh  （会提示输入管理员密码用于清理 blackhole 路由）
set -u
APP="/Applications/Claude 安全卫士.app"
DATA="$HOME/Library/Application Support/ClaudeGuard"
STATE="$DATA/firewall_state.json"

echo "[1/5] 结束防护进程…"
pkill -x ClaudeSafeGuard 2>/dev/null || true
pkill -f "bin/mihomo-" 2>/dev/null || true
sleep 1

echo "[2/5] 清理 Claude 域名 blackhole 路由（需管理员密码）…"
if [ -f "$STATE" ]; then
  IPS=$(python3 - "$STATE" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    print(" ".join((d.get("ips") or d.get("blocked_ips") or []) if isinstance(d,dict) else d))
except Exception: print("")
PY
)
  if [ -n "$IPS" ]; then
    CMDS=""; for ip in $IPS; do CMDS="$CMDS route -q delete -blackhole $ip/32;"; done
    osascript -e "do shell script \"$CMDS true\" with administrator privileges" 2>/dev/null \
      || echo "  (路由清理失败或已被系统回收，可忽略)"
  fi
else
  echo "  (无路由记录，跳过)"
fi

echo "[3/5] 删除应用程序…"
if [ -d "$APP" ]; then
  sudo test -w /Applications 2>/dev/null && rm -rf "$APP" \
    || osascript -e "do shell script \"rm -rf '$APP'\" with administrator privileges"
  echo "  已删除 $APP"
else
  echo "  未找到 $APP（可能拖拽安装在其他位置，请手动删除后重跑）"
fi

echo "[4/5] 删除数据目录（配置/隔离档案/日志/凭据）…"
rm -rf "$DATA" && echo "  已删除 $DATA"

echo "[5/5] 清理残留…"
rm -f "$HOME/Desktop/Claude 安全卫士"* 2>/dev/null || true
find "$HOME/Library/Preferences" -name "com.claudeguard.*" -delete 2>/dev/null || true
TMPDMG=$(ls -1 "${TMPDIR:-/tmp}"/ClaudeSafeGuard-*.dmg 2>/dev/null || true)
[ -n "$TMPDMG" ] && rm -f $TMPDMG && echo "  已清理更新残留安装包"

echo ""
echo "卸载完成。隔离浏览器档案与配置已随数据目录一并清除；你的 Chrome/Claude 原始数据从未被本软件改动。"
