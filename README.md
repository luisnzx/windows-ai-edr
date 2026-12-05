# Windows AI EDR — Guardián Autónomo de Procesos, Entropía y Red

Mini-EDR inteligente para **Windows** inspirado en **eBPF/Tetragon + ETW + RAG + MCP**. Detecta amenazas en tiempo real mediante **grafos de linaje de procesos**, **entropía de Shannon** (anti-ransomware) y **búsqueda semántica (RAG)** sobre fichas de **MITRE ATT&CK / LOLBAS**, congelando procesos sospechosos antes de matarlos y generando informes forenses automáticos.

![Windows AI EDR - Monitor](docs/screenshot_monitor.jpg)

## Doble Modo (Userspace y ETW/Sysmon)

- **Modo `userspace` (por defecto, sin admin)**: Usa `psutil` + `watchdog` para vigilar procesos de tu usuario, líneas de comandos ofuscadas, conexiones salientes de LOLBins y ráfagas de cifrado por entropía en `sandbox_watch/`.
- **Modo `etw` (Admin + Sysmon)**: Lee eventos XML estructurados de **Sysmon / ETW** (`Microsoft-Windows-Sysmon/Operational`, Event IDs `1, 3, 8, 10, 11, 12-14, 22`) y vigila en tiempo real las carpetas configuradas (`WATCH_DIR` y `EXTRA_WATCH_DIRS`, por defecto `Downloads`). Detecta ejecución desde rutas de riesgo sin firma digital, suplantación de binarios del sistema, inyección de hilos (`CreateRemoteThread`), acceso a `lsass.exe`, persistencia en Registro/`Startup`, consultas DNS sospechosas, conexiones C2 y nuevos instaladores/scripts descargados.

## Puesta en marcha

### Opción rápida (1 clic, sin instalar nada manualmente)
Descarga el repo (o el `.exe` si compilas una release) y haz doble clic en **`Iniciar_EDR.bat`**.
El lanzador se encarga automáticamente de crear `.env`, preparar Python/`.venv` si falta y abrir la interfaz gráfica (y si eliges modo `etw` sin tener Sysmon, la propia app te ofrece instalarlo en un clic).

Si prefieres lanzarlo en terminal sin interfaz:
```powershell
.\Iniciar_EDR.bat -Cli -Mode userspace
```

### Opción manual (terminal o configuración paso a paso)

1. Copia la configuración:
   ```powershell
   copy .env.example .env
   ```
   *(Opcional: en `.env` puedes ajustar `EXTRA_WATCH_DIRS` para vigilar más carpetas o poner `AUTO_SUSPEND=false` si prefieres solo alertas sin congelar procesos).*
2. Crea entorno virtual e instala dependencias (Python 3.10+):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Si vas a usar el modo `etw` en tu PC** (en PowerShell **como Administrador**, solo la primera vez):
   ```powershell
   winget install Microsoft.Sysinternals.Sysmon --accept-package-agreements --accept-source-agreements
   sysmon64.exe -accepteula -i .\scripts\sysmon_config.xml
   ```
4. Arranca el EDR como prefieras:
   ```powershell
   # En terminal (sin administrador):
   python main.py --mode userspace

   # En terminal (con administrador y Sysmon):
   python main.py --mode etw

   # Con interfaz gráfica (incluye chat con Gemini/OpenAI/Local y botones Congelar/Reanudar/Matar):
   python gui.py

   # En segundo plano (envía alertas a Discord/Telegram e incidents/):
   .\scripts\run_background.ps1
   ```
5. **(Opcional) Generar el `.exe` portable**:
   ```powershell
   .\scripts\build_exe.ps1
   ```
   Esto crea `dist\windows-ai-edr.exe` con la interfaz gráfica y elevación automática de Administrador. Los procesos ordinarios del sistema y navegadores en rutas legítimas están protegidos para no bloquearse por error.
4. En otra terminal, lanza una simulación segura de ataque:
   ```powershell
   .\scripts\simulate_attacks.ps1 -Attack powershell-b64
   .\scripts\simulate_attacks.ps1 -Attack ransomware-entropy
   .\scripts\simulate_attacks.ps1 -Attack c2-test
   ```

## Servidor MCP incluido
Puedes conectar cualquier cliente MCP (Claude Desktop, Cursor, Antigravity) ejecutando `python mcp_server.py` para exponer las herramientas `get_process_tree`, `check_file_entropy`, `search_mitre_knowledge`, `freeze_process`, `unfreeze_process` y `terminate_process`.

Consulta el manual completo en [docs/MANUAL.md](docs/MANUAL.md).
