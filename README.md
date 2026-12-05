# Windows AI EDR

**English** | [Español](README.es.md)

Real-time threat monitor and mini-EDR for **Windows** inspired by **eBPF/Tetragon + ETW + RAG + MCP**. Detects suspicious scripts, ransomware activity, and hidden outbound connections using **process lineage graphs**, **Shannon entropy**, and **local semantic search (RAG)** over **MITRE ATT&CK / LOLBAS** playbooks — freezing suspicious processes before termination and generating forensic reports.

![Windows AI EDR - Monitor](docs/screenshot_monitor.jpg)

## Dual Telemetry Mode

- **Userspace mode (default, no Admin required):** Uses `psutil` + `watchdog` to monitor new processes, obfuscated command lines, outbound LOLBin connections, and high-entropy encryption bursts.
- **ETW / Sysmon mode (Admin + Sysmon):** Parses structured XML events from `Microsoft-Windows-Sysmon/Operational` (Event IDs `1, 3, 8, 10, 11, 12-14, 22`) and watches user folders (`WATCH_DIR` and `EXTRA_WATCH_DIRS`, defaulting to `Downloads`). Detects untrusted-path unsigned binaries, system binary masquerading, `CreateRemoteThread` injection, `lsass.exe` access, Registry/`Startup` persistence, suspicious DNS queries, C2 connections, and newly dropped installers/scripts.

## Quick Start

### 1-Click Launch (no manual setup)
Download or clone the repository and double-click **`Iniciar_EDR.bat`**.
It automatically sets up `.env`, creates `.venv` if needed, installs dependencies, and opens the desktop GUI (with built-in **EN / ES** language switch, live AI assistant, and 1-click Sysmon installation for ETW mode).

To run in CLI mode from PowerShell:
```powershell
.\Iniciar_EDR.bat -Cli -Mode userspace
```

### Manual Setup (CLI / Custom)

1. Copy the environment template:
   ```powershell
   copy .env.example .env
   ```
   *(Optional: configure `EXTRA_WATCH_DIRS`, `AUTO_SUSPEND=false`, `LLM_PROVIDER=gemini|openai`, or `DISCORD_WEBHOOK_URL` in `.env`).*
2. Create a virtual environment and install dependencies (Python 3.10+):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. *(Optional for ETW mode)* Install Sysmon in an **Administrator** PowerShell:
   ```powershell
   winget install Microsoft.Sysinternals.Sysmon --accept-package-agreements --accept-source-agreements
   sysmon64.exe -accepteula -i .\scripts\sysmon_config.xml
   ```
4. Start the EDR:
   ```powershell
   # Desktop GUI (EN / ES + live AI assistant):
   python gui.py

   # CLI (no Admin):
   python main.py --mode userspace

   # CLI (Admin + Sysmon):
   python main.py --mode etw

   # Background mode (alerts via Discord/Telegram & incidents/):
   .\scripts\run_background.ps1
   ```
5. Test with safe attack simulations in a second terminal:
   ```powershell
   .\scripts\simulate_attacks.ps1 -Attack powershell-b64
   .\scripts\simulate_attacks.ps1 -Attack ransomware-entropy
   .\scripts\simulate_attacks.ps1 -Attack c2-test
   ```

## Included MCP Server
Connect any MCP-compatible client (Claude Desktop, Cursor, Antigravity) by running `python mcp_server.py` to expose `get_process_tree`, `check_file_entropy`, `search_mitre_knowledge`, `freeze_process`, `unfreeze_process`, and `terminate_process`.

Full documentation (Spanish): [docs/MANUAL.md](docs/MANUAL.md).
