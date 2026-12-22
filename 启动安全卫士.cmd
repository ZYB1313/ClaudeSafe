@echo off
rem Claude 安全卫士 · 启动器
cd /d "%~dp0app"
where pythonw >nul 2>nul
if %errorlevel%==0 (
  start "" pythonw main.py
  goto :eof
)
where python >nul 2>nul
if %errorlevel%==0 (
  start "Claude安全卫士" python main.py
  goto :eof
)
echo 未找到 Python 3.10+，请先安装 Python 并勾选 Add to PATH。
pause
