@echo off
rem 双击打开图形控制台；不弹出黑色命令行窗口
cd /d "%~dp0"
where pythonw.exe >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw.exe "%~dp0run.py" gui
) else (
    start "" python.exe "%~dp0run.py" gui
)
