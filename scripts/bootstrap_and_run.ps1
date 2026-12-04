param(
    [switch]$Cli,
    [string]$Mode = ""
)

$ErrorActionPreference = "Stop"
$baseDir = Split-Path -Parent $PSScriptRoot
Push-Location $baseDir

try {
    if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
        Copy-Item ".env.example" ".env"
    }

    $venvPython = Join-Path $baseDir ".venv\Scripts\python.exe"
    $venvPythonw = Join-Path $baseDir ".venv\Scripts\pythonw.exe"

    if (-not (Test-Path $venvPython)) {
        $pyCmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pyCmd) {
            Write-Host "Python no detectado. Instalando Python automáticamente con winget..." -ForegroundColor Yellow
            winget install Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
        }
        Write-Host "Preparando entorno automático (.venv) por primera vez..." -ForegroundColor Cyan
        python -m venv .venv
        & $venvPython -m pip install --upgrade pip -q
        & $venvPython -m pip install -r requirements.txt
    }

    if ($Cli) {
        if ($Mode) {
            & $venvPython main.py --mode $Mode
        } else {
            & $venvPython main.py
        }
    } else {
        if (Test-Path $venvPythonw) {
            Start-Process -FilePath $venvPythonw -ArgumentList "`"$baseDir\gui.py`"" -WorkingDirectory $baseDir
        } else {
            & $venvPython gui.py
        }
    }
} finally {
    Pop-Location
}
