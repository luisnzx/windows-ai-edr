# Conexión Saliente Sospechosa desde LOLBin (Posible C2)

technique_id: T1071
action: suspend_and_block_ip

## Descripción
Técnica *Application Layer Protocol*. Un binario de scripting o administración (`powershell.exe`, `cmd.exe`, `wscript.exe`) mantiene una conexión TCP saliente hacia una IP externa, patrón típico de *Command & Control (C2)* o *reverse shell*.

## Indicadores de Compromiso (IoC)
- Socket `ESTABLISHED` o `SYN_SENT` desde un LOLBin hacia una IP pública no estándar.

## Respuesta Recomendada
1. Congelar el proceso y registrar IP/puerto remoto en el informe forense.
2. Bloquear la IP saliente en Windows Defender Firewall si se confirma actividad maliciosa.
