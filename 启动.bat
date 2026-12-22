@echo off
cd /d "%~dp0"
title 威胁分析工作平台

echo.
echo ============================================
echo   威胁分析工作平台  正在启动
echo ============================================
echo.

where python >nul 2>nul
if errorlevel 1 (
  echo [错误] 没找到 python 命令，请先安装 Python 3 并加入 PATH。
  echo.
  pause
  exit /b 1
)

echo 启动后请用浏览器打开：  http://127.0.0.1:5000
echo 停止服务：关闭本窗口，或按 Ctrl + C
echo.

python run.py

echo.
echo 服务已退出。
pause
