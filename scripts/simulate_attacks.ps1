param(
    [ValidateSet("powershell-b64", "ransomware-entropy", "c2-test")]
    [string]$Attack = "powershell-b64"
)

$baseDir = Split-Path -Parent $PSScriptRoot
$watchDir = Join-Path $baseDir "sandbox_watch"
New-Item -ItemType Directory -Path $watchDir -Force | Out-Null

switch ($Attack) {
    "powershell-b64" {
        Write-Host "[SIMULACION SEGURA] Lanzando PowerShell con -EncodedCommand inofensivo..." -ForegroundColor Yellow
        $plain = "Write-Output 'Simulacion EDR segura'; Start-Sleep -Seconds 20"
        $bytes = [System.Text.Encoding]::Unicode.GetBytes($plain)
        $b64 = [Convert]::ToBase64String($bytes)
        Start-Process powershell -ArgumentList "-NoProfile -EncodedCommand $b64"
        Write-Host "Proceso lanzado. Observa la consola de Windows AI EDR (lo detectara y congelara)." -ForegroundColor Cyan
    }
    "ransomware-entropy" {
        Write-Host "[SIMULACION SEGURA] Creando 12 archivos de alta entropia en $watchDir..." -ForegroundColor Yellow
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        $buf = New-Object byte[] 4096
        1..12 | ForEach-Object {
            $rng.GetBytes($buf)
            $file = Join-Path $watchDir "doc_$_.locked"
            [System.IO.File]::WriteAllBytes($file, $buf)
        }
        Write-Host "Ráfaga completada. El detector de entropía debería disparar T1486." -ForegroundColor Cyan
    }
    "c2-test" {
        Write-Host "[SIMULACION SEGURA] Abriendo conexión TCP temporal desde PowerShell hacia example.com:80..." -ForegroundColor Yellow
        $script = '$c = New-Object System.Net.Sockets.TcpClient("example.com", 80); Start-Sleep -Seconds 15; $c.Close()'
        Start-Process powershell -ArgumentList "-NoProfile -Command `"$script`""
        Write-Host "Conexión abierta durante 15s. El sensor debería detectar T1071." -ForegroundColor Cyan
    }
}
