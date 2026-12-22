#!/bin/bash
# Claude 安全卫士 · macOS 源码直接运行（开发/调试用，正式用户请用 .app）
cd "$(dirname "$0")/app"
python3 -m pip install --user pywebview >/dev/null 2>&1 || true
python3 main.py
