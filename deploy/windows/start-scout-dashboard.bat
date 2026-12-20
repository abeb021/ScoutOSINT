@echo off
setlocal
rem Start the registered ScoutOSINT scheduled task and open the local dashboard.
rem Registration: powershell -ExecutionPolicy Bypass -File "%~dp0register-scout-task.ps1"

set "TASK_NAME=ScoutOSINT"
set "SCOUT_URL=http://127.0.0.1:8765/"

schtasks /Query /TN "%TASK_NAME%" >nul 2>&1
if errorlevel 1 (
    echo ScoutOSINT task "%TASK_NAME%" is not registered.
    echo Run: powershell -ExecutionPolicy Bypass -File "%~dp0register-scout-task.ps1"
    echo Or run this script directly: powershell -ExecutionPolicy Bypass -File "%~dp0serve-scout.ps1"
    exit /b 1
)

schtasks /Run /TN "%TASK_NAME%" >nul
if errorlevel 1 (
    echo Failed to start ScoutOSINT task "%TASK_NAME%".
    exit /b 1
)

if /I "%~1"=="--no-browser" (
    echo ScoutOSINT task started.
) else (
    timeout /t 2 /nobreak >nul
    start "" "%SCOUT_URL%"
)
exit /b 0
