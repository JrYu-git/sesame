@echo off
rem 双击或从 CMD 运行；参数透传给 uninstall_task.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall_task.ps1" %*
exit /b %errorlevel%
