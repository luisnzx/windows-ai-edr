$ErrorActionPreference = "Stop"
$baseDir = Split-Path -Parent $PSScriptRoot
$exePath = Join-Path $baseDir "dist\windows-ai-edr.exe"
$pythonw = Join-Path $baseDir ".venv\Scripts\pythonw.exe"

if (Test-Path $exePath) {
    Start-Process -FilePath $exePath -WindowStyle Hidden
    Write-Host "Windows AI EDR iniciado en segundo plano (EXE)." -ForegroundColor Green
} elseif (Test-Path $pythonw) {
    Start-Process -FilePath $pythonw -ArgumentList "`"$baseDir\main.py`" --mode etw" -WindowStyle Hidden -WorkingDirectory $baseDir
    Write-Host "Windows AI EDR iniciado en segundo plano (pythonw)." -ForegroundColor Green
} else {
    Write-Host "No se encontró el .exe ni .venv\Scripts\pythonw.exe." -ForegroundColor Red
}
