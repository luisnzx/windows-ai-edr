$ErrorActionPreference = "Stop"
$baseDir = Split-Path -Parent $PSScriptRoot
Push-Location $baseDir

try {
    .\.venv\Scripts\pyinstaller.exe `
        --noconfirm `
        --clean `
        --onefile `
        --windowed `
        --uac-admin `
        --name windows-ai-edr `
        --icon "assets\logo.ico" `
        --add-data "knowledge_base;knowledge_base" `
        --add-data "scripts\sysmon_config.xml;scripts" `
        --add-data "assets\logo.ico;assets" `
        gui.py

    if (Test-Path ".env") {
        Copy-Item ".env" "dist\.env" -Force
    }
    Write-Host "Ejecutable generado en: $baseDir\dist\windows-ai-edr.exe" -ForegroundColor Green
} finally {
    Pop-Location
}
