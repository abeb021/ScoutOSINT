@echo off
setlocal
rem Stop the ScoutOSINT scheduled task without killing unrelated Python processes.

set "TASK_NAME=ScoutOSINT"

schtasks /Query /TN "%TASK_NAME%" >nul 2>&1
if errorlevel 1 (
    echo ScoutOSINT task "%TASK_NAME%" is not registered.
    exit /b 0
)

schtasks /End /TN "%TASK_NAME%" >nul
if errorlevel 1 (
    echo ScoutOSINT task "%TASK_NAME%" could not be stopped (it may not be running).
    exit /b 0
)

echo ScoutOSINT task "%TASK_NAME%" stopped.
exit /b 0
