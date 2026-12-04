Get-Process -Name "windows-ai-edr" -ErrorAction SilentlyContinue | Stop-Process -Force
Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%windows-ai-edr%main.py%'" -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Write-Host "Windows AI EDR en segundo plano detenido." -ForegroundColor Yellow
