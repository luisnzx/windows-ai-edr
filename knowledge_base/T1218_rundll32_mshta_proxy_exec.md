# Ejecución Proxy mediante Binarios del Sistema (Rundll32 / Mshta)

technique_id: T1218
action: suspend_and_inspect_tree

## Descripción
Técnica *System Binary Proxy Execution*. Uso de `mshta.exe`, `rundll32.exe` o `regsvr32.exe` para ejecutar JavaScript/VBScript remoto o DLLs arbitrarias camufladas bajo procesos confiables de Windows.

## Indicadores de Compromiso (IoC)
- `mshta.exe` con argumentos `javascript:`, `vbscript:` o `http://`.
- `rundll32.exe` cargando archivos desde `AppData`, `Temp` o rutas de usuario.

## Respuesta Recomendada
1. Suspender el proceso y revisar qué proceso padre lo invocó.
2. Extraer la URL o ruta de la DLL para análisis forense.
