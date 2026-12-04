# Abuso de LOLBins para Descarga (Certutil / Bitsadmin)

technique_id: T1105
action: suspend_and_block_network

## Descripción
Técnica *Ingress Tool Transfer* mediante binarios legítimos firmados por Microsoft (**LOLBAS**) como `certutil.exe -urlcache -split -f http://...` o `bitsadmin.exe /transfer` para descargar malware saltándose controles básicos.

## Indicadores de Compromiso (IoC)
- `certutil.exe` invocando `-urlcache` o `-split` con URLs externas.
- Conexiones HTTP/HTTPS salientes desde binarios de administración del sistema.

## Respuesta Recomendada
1. Suspender el proceso antes de que complete la descarga.
2. Revisar la URL/IP destino y bloquearla en el firewall si no pertenece a un dominio corporativo.
