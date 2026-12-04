# Ejecución de PowerShell Ofuscado (Base64 / EncodedCommand)

technique_id: T1059.001
action: suspend_and_inspect_tree

## Descripción
Los atacantes utilizan `powershell.exe` con parámetros `-EncodedCommand` (`-enc`), `FromBase64String`, `-WindowStyle Hidden` o `Invoke-Expression` (`IEX`) para ocultar scripts maliciosos en memoria sin tocar el disco.

## Indicadores de Compromiso (IoC)
- Uso de `-enc` / `-EncodedCommand` con cadenas Base64 largas.
- Proceso padre inusual como `winword.exe`, `excel.exe`, `mshta.exe` o un navegador.

## Respuesta Recomendada
1. Congelar (`suspend`) el proceso inmediatamente para evitar que siga ejecutando payloads.
2. Capturar el árbol de linaje completo y decodificar el comando Base64 para análisis forense.
