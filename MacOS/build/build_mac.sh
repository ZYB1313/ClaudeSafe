#!/bin/bash
# Claude 安全卫士 · macOS 打包脚本（本机 Mac 或 GitHub Actions 云 Mac 执行，产出 ClaudeSafeGuard-<版本>.dmg）
# 依赖：python3（3.10+）、pip；可选 create-dmg（无则自动回退 hdiutil）
set -euo pipefail
cd "$(dirname "$0")/.."          # MacOS/ 目录
VERSION=$(python3 -c "import json;print(json.load(open('../version.json'))['version'])")
APPNAME="Claude 安全卫士.app"
OUT="ClaudeSafeGuard-${VERSION}.dmg"

echo "==> 1/5 安装构建依赖"
python3 -m pip install --user --upgrade pyinstaller pywebview

echo "==> 2/5 生成图标 icon.icns（由 app/ui/assets/icon.png 转换）"
mkdir -p build/icon.iconset
sips -z 16 16     app/ui/assets/icon.png --out build/icon.iconset/icon_16x16.png      >/dev/null
sips -z 32 32     app/ui/assets/icon.png --out build/icon.iconset/icon_16x16@2x.png   >/dev/null
sips -z 32 32     app/ui/assets/icon.png --out build/icon.iconset/icon_32x32.png      >/dev/null
sips -z 64 64     app/ui/assets/icon.png --out build/icon.iconset/icon_32x32@2x.png   >/dev/null
sips -z 128 128   app/ui/assets/icon.png --out build/icon.iconset/icon_128x128.png    >/dev/null
sips -z 256 256   app/ui/assets/icon.png --out build/icon.iconset/icon_128x128@2x.png >/dev/null
sips -z 256 256   app/ui/assets/icon.png --out build/icon.iconset/icon_256x256.png    >/dev/null
sips -z 512 512   app/ui/assets/icon.png --out build/icon.iconset/icon_256x256@2x.png >/dev/null
sips -z 512 512   app/ui/assets/icon.png --out build/icon.iconset/icon_512x512.png    >/dev/null
cp app/ui/assets/icon.png build/icon.iconset/icon_512x512@2x.png
iconutil -c icns build/icon.iconset -o build/icon.icns

echo "==> 3/5 PyInstaller 打包（onedir）"
python3 -m PyInstaller build/app.spec --noconfirm --distpath build/dist --workpath build/pywork

echo "==> 4/5 组装 .app"
rm -rf "build/${APPNAME}"
mkdir -p "build/${APPNAME}/Contents/MacOS" "build/${APPNAME}/Contents/Resources"
cp build/dist/ClaudeSafeGuard/ClaudeSafeGuard "build/${APPNAME}/Contents/MacOS/ClaudeSafeGuard"
cp -R build/dist/ClaudeSafeGuard/_internal "build/${APPNAME}/Contents/Resources/_internal"
cp build/icon.icns "build/${APPNAME}/Contents/Resources/icon.icns" 2>/dev/null || true
cat > "build/${APPNAME}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Claude 安全卫士</string>
  <key>CFBundleDisplayName</key><string>Claude 安全卫士</string>
  <key>CFBundleExecutable</key><string>ClaudeSafeGuard</string>
  <key>CFBundleIdentifier</key><string>com.claudeguard.safeclient</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>icon.icns</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

echo "==> 5/5 打 DMG（ad-hoc 签名，本机/自用直接可用）"
codesign --force --deep --sign - "build/${APPNAME}" 2>/dev/null || echo "  (codesign 跳过)"
rm -f "build/${OUT}"
if command -v create-dmg >/dev/null 2>&1; then
  create-dmg --volname "Claude 安全卫士" --app-drop-link 600 180 \
    "build/${OUT}" "build/${APPNAME}" || true
else
  hdiutil create -volname "Claude 安全卫士" -srcfolder "build/${APPNAME}" \
    -ov -format UDZO "build/${OUT}"
fi
echo "==> 完成：$(pwd)/build/${OUT}"
echo "提示：分发到其他 Mac 首次打开需 右键→打开（未经 Apple 公证）；"
echo "      或执行 xattr -dr com.apple.quarantine \"/Applications/${APPNAME}\""
