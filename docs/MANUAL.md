# Manual Técnico: Windows AI EDR

## 1. Diagrama de Arquitectura

```mermaid
flowchart LR
    subgraph Sensor["1. Telemetría Windows"]
        U["Sensor User-Space\n(psutil + Watchdog - Sin Admin)"]
        K["Sensor ETW / Sysmon\n(Modo Admin / VM)"]
    end

    subgraph Core["2. Motor de Correlación"]
        G["Grafo de Linaje\n(Padre -> Hijo -> Red)"]
        E["Entropía de Shannon\n(Detección Ransomware >= 7.2)"]
    end

    subgraph AI["3. Cerebro AIOps + MCP"]
        RAG["RAG MITRE ATT&CK / LOLBAS\n(ChromaDB + fallback TF-IDF)"]
        LLM["Triaje IA\n(Local / Gemini / OpenAI)"]
        MCP["MCP Server\n(mcp_server.py)"]
    end

    subgraph Resp["4. Respuesta Forense"]
        S["Congelación Preventiva\n(proc.suspend)"]
        R["Informe .md en incidents/\n+ Discord / Telegram"]
    end

    Sensor --> Core --> AI --> Resp
    MCP <--> Core
    MCP <--> RAG
```

---

## 2. Qué hace cada módulo

| Archivo | Función |
| :--- | :--- |
| [main.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/main.py) | Punto de entrada CLI (`--mode userspace` o `--mode etw`). |
| [edr/sensor_userspace.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/sensor_userspace.py) | Detecta LOLBins con flags sospechosos, padres anómalos (Office -> PowerShell), conexiones externas y ráfagas de alta entropía. |
| [edr/sensor_etw.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/sensor_etw.py) | Lee eventos de Sysmon/ETW en equipos con privilegios de administrador. |
| [edr/process_graph.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/process_graph.py) | Reconstruye el árbol completo padre-hijo y sockets abiertos de un PID. |
| [edr/entropy.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/entropy.py) | Calcula la entropía de Shannon (`0.0` a `8.0`) para detectar cifrado masivo. |
| [edr/rag_mitre.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/rag_mitre.py) | Indexa `knowledge_base/*.md` en ChromaDB (con respaldo TF-IDF) para mapear el evento a MITRE ATT&CK. |
| [edr/responder.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/edr/responder.py) | Congela (`suspend`) el proceso sospechoso, guarda el informe forense y notifica a Discord/Telegram. |
| [mcp_server.py](file:///c:/Users/luinugcuc/Desktop/apps/windows-ai-edr/mcp_server.py) | Expone el EDR como servidor **Model Context Protocol (MCP)**. |
