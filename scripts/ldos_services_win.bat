@echo off
setlocal
REM 在 CMD 或 Cursor 中双击/执行：转发到 PowerShell 脚本
cd /d "%~dp0\.."
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ldos_services.ps1" %*
exit /b %ERRORLEVEL%
