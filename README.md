# Windows AI EDR — Guardián Autónomo de Procesos, Entropía y Red

Mini-EDR inteligente para **Windows** inspirado en **eBPF/Tetragon + ETW + RAG + MCP**. Detecta amenazas en tiempo real mediante **grafos de linaje de procesos**, **entropía de Shannon** (anti-ransomware) y **búsqueda semántica (RAG)** sobre fichas de **MITRE ATT&CK / LOLBAS**, congelando procesos sospechosos antes de matarlos y generando informes forenses automáticos.

## Doble Modo (Funciona sin Administrador)

- **Modo `userspace` (por defecto, sin admin)**: Usa `psutil` + `watchdog` para vigilar procesos de tu usuario, líneas de comandos ofuscadas, conexiones salientes de LOLBins y ráfagas de cifrado por entropía en `sandbox_watch/`.
- **Modo `etw` (Admin / PC personal / VM)**: Lee eventos de **Sysmon / ETW** (`Microsoft-Windows-Sysmon/Operational`).

## Puesta en marcha

1. Copia la configuración:
   ```powershell
   copy .env.example .env
   ```
2. Crea entorno virtual e instala dependencias (Python 3.10+):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Arranca el EDR:
   ```powershell
   python main.py --mode userspace
   ```
4. En otra terminal, lanza una simulación segura de ataque:
   ```powershell
   .\scripts\simulate_attacks.ps1 -Attack powershell-b64
   .\scripts\simulate_attacks.ps1 -Attack ransomware-entropy
   .\scripts\simulate_attacks.ps1 -Attack c2-test
   ```

## Servidor MCP incluido
Puedes conectar cualquier cliente MCP (Claude Desktop, Cursor, Antigravity) ejecutando `python mcp_server.py` para exponer las herramientas `get_process_tree`, `check_file_entropy`, `search_mitre_knowledge`, `freeze_process`, `unfreeze_process` y `terminate_process`.

Consulta el manual completo en [docs/MANUAL.md](docs/MANUAL.md).
