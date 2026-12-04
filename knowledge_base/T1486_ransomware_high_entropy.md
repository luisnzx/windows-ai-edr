# Cifrado Masivo de Archivos / Ransomware (Alta Entropía)

technique_id: T1486
action: isolate_and_kill_writer

## Descripción
Técnica *Data Encrypted for Impact*. Un proceso ransomware cifra archivos de usuario a gran velocidad. Los archivos cifrados presentan una **entropía de Shannon >= 7.2 bits/byte** frente a ~4.5 de documentos normales.

## Indicadores de Compromiso (IoC)
- Ráfaga de >= 8 archivos creados o modificados en pocos segundos con entropía >= 7.0.
- Renombrado masivo de extensiones (`.locked`, `.enc`, `.crypt`).

## Respuesta Recomendada
1. Congelar el proceso escritor de inmediato para frenar la propagación del cifrado.
2. Alertar al operador y aislar la carpeta afectada antes de reanudar o eliminar el proceso.
