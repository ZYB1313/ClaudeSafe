@echo off
rem ============================================================
rem  Claude 安全卫士 · 卸载引导程序
rem  双击运行：自动申请管理员权限，彻底移除程序、快捷方式、
rem  防火墙规则，并可选清理本地防护数据。
rem ============================================================
setlocal EnableDelayedExpansion
title Claude 安全卫士 - 卸载

net session >nul 2>&1
if errorlevel 1 (
  echo 正在申请管理员权限，请在弹窗中点击"是"...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo [1/5] 停止运行中的程序与防护核心...
taskkill /f /im ClaudeSafeGuard.exe >nul 2>&1
taskkill /f /im mihomo.exe >nul 2>&1
timeout /t 2 /nobreak >nul

echo [2/5] 调用 Windows Installer 卸载...
set MSIUN=
for /f "delims=" %%i in ('powershell -NoProfile -Command "Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' ^| ForEach-Object { $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($p.DisplayName -eq 'Claude 安全卫士' -and $p.UninstallString) { $p.UninstallString } }"') do set MSIUN=%%i
if not "!MSIUN!"=="" (
  !MSIUN! /qb /norestart
) else (
  echo     未找到安装包注册信息，跳过标准卸载。
)

echo [3/5] 清理残留文件与快捷方式...
rmdir /s /q "C:\Program Files\ClaudeSafeGuard" >nul 2>&1
del /f /q "%PUBLIC%\Desktop\Claude 安全卫士.lnk" >nul 2>&1
del /f /q "%USERPROFILE%\Desktop\Claude 安全卫士.lnk" >nul 2>&1
rmdir /s /q "%ProgramData%\Microsoft\Windows\Start Menu\Programs\Claude 安全卫士" >nul 2>&1
rmdir /s /q "%LOCALAPPDATA%\Programs\ClaudeSafeGuard" >nul 2>&1
powershell -NoProfile -Command "Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName -eq 'Claude 安全卫士' } | ForEach-Object { Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue }" >nul 2>&1
reg delete "HKLM\SOFTWARE\ClaudeGuard" /f >nul 2>&1
reg delete "HKCU\SOFTWARE\ClaudeGuard" /f >nul 2>&1

echo [4/5] 移除防火墙出站规则...
netsh advfirewall firewall delete rule name=ClaudeGuard-AllowCore >nul 2>&1
netsh advfirewall firewall delete rule name=ClaudeGuard-BlockDesktop >nul 2>&1
netsh advfirewall firewall delete rule name=ClaudeGuard-BlockCode >nul 2>&1
netsh advfirewall firewall delete rule name=ClaudeGuard-BlockChrome >nul 2>&1
netsh advfirewall firewall delete rule name=ClaudeGuard-BlockEdge >nul 2>&1

echo [5/5] 本地防护数据目录（配置/代理凭据/隔离档案）
set DELDATA=N
set /p DELDATA=    是否一并删除 %LOCALAPPDATA%\ClaudeGuard ？输入 Y 删除，其他键跳过: 
if /i "!DELDATA!"=="Y" rmdir /s /q "%LOCALAPPDATA%\ClaudeGuard" >nul 2>&1

echo.
echo 卸载完成。桌面与开始菜单快捷方式已清除，可安全删除本卸载脚本。
echo 若发现程序仍能打开，请重启电脑后再运行一次本脚本。
pause
endlocal
