@echo off
rem CampusNet GUI launcher: double-click this file or use the desktop shortcut.
setlocal
cd /d "%~dp0"

set "RUN=%~dp0run.py"
if not exist "%RUN%" (
    echo [CampusNet] run.py not found next to this launcher.
    pause
    exit /b 2
)

rem Prefer the py launcher: it avoids the Microsoft Store pythonw alias.
where pyw.exe >nul 2>nul
if not errorlevel 1 (
    py -3.13 -c "import sys" >nul 2>nul
    if not errorlevel 1 (
        start "" /D "%~dp0" pyw.exe -3.13 "%RUN%" gui
        exit /b 0
    )
    start "" /D "%~dp0" pyw.exe -3 "%RUN%" gui
    exit /b 0
)

where pythonw.exe >nul 2>nul
if not errorlevel 1 (
    start "" /D "%~dp0" pythonw.exe "%RUN%" gui
    exit /b 0
)

where python.exe >nul 2>nul
if not errorlevel 1 (
    start "" /D "%~dp0" python.exe "%RUN%" gui
    exit /b 0
)

echo [CampusNet] Python was not found.
echo Install Python 3.9+ and enable "Add Python to PATH", then try again.
pause
exit /b 2
