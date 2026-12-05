# Windows AI EDR

**English** | [Español](README.es.md)

Lightweight Windows EDR combining Sysmon/ETW event parsing, user-space process monitoring, Shannon entropy ransomware detection, and local MITRE ATT&CK / LOLBAS lookup.

![Windows AI EDR - Monitor](docs/screenshot_monitor.jpg)

## Modes

- **Userspace (`--mode userspace`):** Polls new processes with `psutil`, checks LOLBin command lines and outbound sockets, and watches folders with `watchdog` for high-entropy write bursts. Runs without administrator rights.
- **ETW / Sysmon (`--mode etw`):** Reads structured XML events from `Microsoft-Windows-Sysmon/Operational` via `wevtutil.exe` (Event IDs `1, 3, 8, 10, 11, 12-14, 22`) and monitors `WATCH_DIR` + `Downloads` for unsigned droppers and double-extension payloads. Requires administrator rights and Sysmon.

## Features

- Extracts parent-child process trees and maps processes back to their originating application path.
- Decodes PowerShell `-EncodedCommand` UTF-16LE payloads automatically.
- Freezes suspicious processes (`suspend`) before termination while keeping browsers and signed system binaries allowlisted.
- Local TF-IDF / ChromaDB lookup against `knowledge_base/` MITRE ATT&CK notes, with optional Gemini or OpenAI triage.
- Saves Markdown incident reports to `incidents/` and sends alerts to Discord or Telegram webhooks.
- Includes an MCP server (`mcp_server.py`) exposing `get_process_tree`, `check_file_entropy`, `search_mitre_knowledge`, `freeze_process`, `unfreeze_process`, and `terminate_process`.

## Setup

Double-click `Iniciar_EDR.bat` to create `.env`, set up `.venv`, and open the GUI, or install manually:

```powershell
copy .env.example .env
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Optional Sysmon setup (run as Administrator):

```powershell
winget install Microsoft.Sysinternals.Sysmon --accept-package-agreements --accept-source-agreements
sysmon64.exe -accepteula -i .\scripts\sysmon_config.xml
```

Run:

```powershell
python gui.py
python main.py --mode userspace
python main.py --mode etw
```

Run tests:

```powershell
python -m unittest discover -s tests -v
```

Safe attack simulations (second terminal):

```powershell
.\scripts\simulate_attacks.ps1 -Attack powershell-b64
.\scripts\simulate_attacks.ps1 -Attack ransomware-entropy
.\scripts\simulate_attacks.ps1 -Attack c2-test
```

## License

[MIT](LICENSE)
