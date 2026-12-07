@echo off
rem Double-click to create/update the CampusNet desktop shortcut.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0create_shortcut.ps1"
echo.
pause
