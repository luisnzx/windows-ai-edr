import json
import logging
from datetime import datetime, timezone
from typing import Dict, Optional

import httpx

from config import GEMINI_API_KEY, KNOWLEDGE_DIR, LLM_PROVIDER, OPENAI_API_KEY
from edr.process_graph import ProcessGraph
from edr.rag_mitre import MitreMatch, MitreRAG
from edr.responder import notify_channels, save_forensic_report, suspend_process
from edr.sensor_userspace import TelemetryEvent

logger = logging.getLogger("edr-agent")


class EDRAgent:
    def __init__(self):
        self.rag = MitreRAG(KNOWLEDGE_DIR)
        self.graph = ProcessGraph()

    def _triage_with_llm(
        self, event: TelemetryEvent, tree_text: str, match: MitreMatch
    ) -> Optional[Dict[str, str]]:
        prompt = (
            "Eres un analista Blue-Team / EDR experto en Windows. Analiza este evento y responde "
            "SOLO en JSON válido con claves: verdict (malicious|suspicious|benign), "
            "mitre_technique, explanation, recommendation.\n\n"
            f"Evento: {event.event_type} ({event.severity})\n"
            f"Proceso: {event.process_name} (PID {event.pid})\n"
            f"Cmdline: {event.cmdline}\n"
            f"Detalles: {event.details}\n\n"
            f"Árbol de procesos:\n{tree_text}\n\n"
            f"Ficha RAG ({match.technique_id} - {match.title}):\n{match.content[:1200]}"
        )
        try:
            if LLM_PROVIDER == "gemini" and GEMINI_API_KEY:
                url = (
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                    f"gemini-2.0-flash:generateContent?key={GEMINI_API_KEY}"
                )
                r = httpx.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json"},
                    },
                    timeout=15.0,
                )
                r.raise_for_status()
                return json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])

            if LLM_PROVIDER == "openai" and OPENAI_API_KEY:
                r = httpx.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                        "response_format": {"type": "json_object"},
                    },
                    timeout=15.0,
                )
                r.raise_for_status()
                return json.loads(r.json()["choices"][0]["message"]["content"])
        except Exception as exc:
            logger.warning("Fallo LLM (%s), usando triaje RAG local: %s", LLM_PROVIDER, exc)
        return None

    def handle_event(self, event: TelemetryEvent) -> None:
        logger.warning(
            "[ALERTA %s] %s (PID %d) -> %s",
            event.severity.upper(),
            event.process_name,
            event.pid,
            event.details,
        )

        # 1. Congelación preventiva inmediata si aplica
        action_status = suspend_process(event.pid)

        # 2. Capturar árbol de procesos + conexiones
        lineage = self.graph.snapshot_lineage(event.pid) if event.pid > 0 else []
        tree_text = self.graph.format_tree(lineage)

        # 3. Consulta RAG sobre MITRE ATT&CK / LOLBAS
        rag_query = f"{event.event_type} {event.process_name} {event.cmdline} {event.details}"
        matches = self.rag.query(rag_query, top_k=1)
        best = matches[0] if matches else MitreMatch(
            filename="unknown.md",
            technique_id="T1059",
            title="Ejecución sospechosa",
            recommended_action="suspend_and_alert",
            score=0.0,
            content="Revisar proceso y árbol de ejecución.",
        )

        # 4. Triaje con LLM o motor heurístico local
        llm_res = self._triage_with_llm(event, tree_text, best)
        if llm_res:
            verdict = llm_res.get("verdict", "suspicious")
            explanation = llm_res.get("explanation", event.details)
            recommendation = llm_res.get("recommendation", best.recommended_action)
        else:
            verdict = "malicious" if event.severity == "critical" else "suspicious"
            explanation = f"{event.details} (Coincidencia RAG: {best.technique_id} - {best.title}, score={best.score})"
            recommendation = best.recommended_action

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        report_md = (
            f"# Informe Forense Windows AI EDR - {event.event_type}\n"
            f"- **Fecha**: {ts}\n"
            f"- **Veredicto**: `{verdict.upper()}`\n"
            f"- **Técnica MITRE (RAG)**: `{best.technique_id}` - {best.title} (score: `{best.score}`)\n"
            f"- **Proceso**: `{event.process_name}` (PID `{event.pid}`)\n"
            f"- **Línea de comandos**: `{event.cmdline}`\n"
            f"- **Acción ejecutada**: {action_status}\n"
            f"- **Análisis**: {explanation}\n"
            f"- **Recomendación**: `{recommendation}`\n\n"
            f"## Árbol de Linaje de Procesos\n```text\n{tree_text}\n```\n"
        )

        report_path = save_forensic_report(f"{best.technique_id}_{event.event_type}", report_md)
        channels = notify_channels(f"{best.technique_id} - {event.process_name}", report_md)

        print("\n" + "=" * 70)
        print(report_md)
        print(f"Informe guardado en: {report_path} | Notificado: {channels}")
        print("=" * 70 + "\n")
