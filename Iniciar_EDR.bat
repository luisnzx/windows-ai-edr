@echo off
cd /d "%~dp0"
if exist "dist\windows-ai-edr.exe" (
    start "" "dist\windows-ai-edr.exe"
    exit /b 0
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\bootstrap_and_run.ps1" %*
