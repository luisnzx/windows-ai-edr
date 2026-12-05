import base64
import json
import logging
import re
from datetime import datetime, timezone
import time
from typing import Callable, Dict, Optional, Set

import httpx

from config import (
    GEMINI_API_KEY,
    KNOWLEDGE_DIR,
    LLM_PROVIDER,
    OPENAI_API_KEY,
    load_user_settings,
    save_user_settings,
)
from edr.process_graph import ProcessGraph
from edr.rag_mitre import MitreMatch, MitreRAG
from edr.responder import notify_channels, resume_process, save_forensic_report, suspend_process
from edr.sensor_userspace import TelemetryEvent

logger = logging.getLogger("edr-agent")


def _decode_encoded_powershell(cmdline: str) -> str:
    m = re.search(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})", cmdline, re.IGNORECASE)
    if not m:
        return ""
    try:
        raw = base64.b64decode(m.group(1))
        decoded = raw.decode("utf-16-le", errors="replace").strip()
        return decoded[:800]
    except Exception:
        return ""


class EDRAgent:
    def __init__(self, on_alert: Optional[Callable[[Dict], None]] = None):
        self.rag = MitreRAG(KNOWLEDGE_DIR)
        self.graph = ProcessGraph()
        self.on_alert = on_alert
        saved = load_user_settings()
        self.llm_provider = (saved.get("llm_provider") or LLM_PROVIDER or "local").lower()
        if self.llm_provider == "gemini":
            self.llm_api_key = saved.get("gemini_api_key") or GEMINI_API_KEY
        elif self.llm_provider == "openai":
            self.llm_api_key = saved.get("openai_api_key") or OPENAI_API_KEY
        else:
            self.llm_api_key = ""
        self.ignored_origins: Set[str] = {str(x).lower() for x in saved.get("ignored_origins", []) if x}
        self._notify_cooldown: Dict[str, float] = {}

    def ignore_origin(self, origin: str) -> None:
        if origin:
            self.ignored_origins.add(origin.lower())
            save_user_settings({"ignored_origins": sorted(self.ignored_origins)})

    def set_llm_config(self, provider: str, api_key: str = "") -> None:
        self.llm_provider = (provider or "local").lower()
        saved = load_user_settings()
        updates = {"llm_provider": self.llm_provider}
        if api_key:
            self.llm_api_key = api_key
            if self.llm_provider == "gemini":
                updates["gemini_api_key"] = api_key
            elif self.llm_provider == "openai":
                updates["openai_api_key"] = api_key
        elif self.llm_provider == "gemini":
            self.llm_api_key = saved.get("gemini_api_key") or GEMINI_API_KEY
        elif self.llm_provider == "openai":
            self.llm_api_key = saved.get("openai_api_key") or OPENAI_API_KEY
        save_user_settings(updates)

    def _triage_with_llm(
        self,
        event: TelemetryEvent,
        tree_text: str,
        origin_app: str,
        decoded_cmd: str,
        match: MitreMatch,
    ) -> Optional[Dict[str, str]]:
        prov = (self.llm_provider or "local").lower()
        key = self.llm_api_key
        if prov not in ("gemini", "openai") or not key:
            return None

        prompt = (
            "Eres un analista Blue-Team / EDR experto en Windows. Analiza este evento y responde "
            "SOLO en JSON válido con claves: verdict (malicious|suspicious|benign), "
            "mitre_technique, explanation, recommendation.\n\n"
            f"Evento: {event.event_type} ({event.severity})\n"
            f"Proceso: {event.process_name} (PID {event.pid})\n"
            f"App de origen: {origin_app}\n"
            f"Cmdline: {event.cmdline}\n"
            + (f"Script Base64 decodificado:\n{decoded_cmd}\n\n" if decoded_cmd else "")
            + f"Detalles: {event.details}\n\n"
            f"Árbol de procesos:\n{tree_text}\n\n"
            f"Ficha RAG ({match.technique_id} - {match.title}):\n{match.content[:1200]}"
        )
        try:
            if prov == "gemini":
                for model in ("gemini-2.5-flash", "gemini-2.5-flash-lite"):
                    url = (
                        "https://generativelanguage.googleapis.com/v1beta/models/"
                        f"{model}:generateContent?key={key}"
                    )
                    r = httpx.post(
                        url,
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"responseMimeType": "application/json"},
                        },
                        timeout=15.0,
                    )
                    if r.status_code == 404:
                        continue
                    r.raise_for_status()
                    return json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])

            if prov == "openai":
                r = httpx.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {key}"},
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
            logger.warning("Fallo LLM (%s), usando triaje RAG local: %s", prov, exc)
        return None

    def handle_event(self, event: TelemetryEvent) -> None:
        logger.warning(
            "[ALERTA %s] %s (PID %d) -> %s",
            event.severity.upper(),
            event.process_name,
            event.pid,
            event.details,
        )

        # 1. Congelación preventiva selectiva (solo amenazas claras; nunca bloquea apps ordinarias)
        auto_suspend_types = {
            "SUSPICIOUS_PARENT",
            "LOLBIN_EXEC",
            "C2_CONNECTION",
            "PROCESS_INJECTION",
            "CREDENTIAL_ACCESS_LSASS",
            "PROCESS_MASQUERADING",
            "DOUBLE_EXTENSION_DROP",
        }
        if event.severity == "critical" or event.event_type in auto_suspend_types:
            action_status = suspend_process(event.pid)
        else:
            action_status = f"Detectado y registrado (sin bloqueo preventivo automático, PID {event.pid})."

        # 2. Capturar árbol de procesos, app de origen y decodificar Base64 si existe
        lineage = self.graph.snapshot_lineage(event.pid) if event.pid > 0 else []
        tree_text = self.graph.format_tree(lineage)
        origin_app = self.graph.infer_root_origin(lineage, event.process_name, event.cmdline)
        if origin_app.lower() in self.ignored_origins:
            if "CONGELADO" in action_status and event.pid > 0:
                resume_process(event.pid)
            return
        decoded_cmd = _decode_encoded_powershell(event.cmdline)

        # 3. Consulta RAG sobre MITRE ATT&CK / LOLBAS
        rag_query = f"{event.event_type} {event.process_name} {event.cmdline} {decoded_cmd} {event.details}"
        matches = self.rag.query(rag_query, top_k=1)
        best = matches[0] if matches else MitreMatch(
            filename="unknown.md",
            technique_id="T1059",
            title="Ejecución sospechosa",
            recommended_action="suspend_and_alert",
            score=0.0,
            content="Revisar proceso y árbol de ejecución.",
        )

        # 4. Triaje con LLM en tiempo real o motor heurístico local
        llm_res = self._triage_with_llm(event, tree_text, origin_app, decoded_cmd, best)
        if llm_res:
            verdict = llm_res.get("verdict", "suspicious")
            explanation = llm_res.get("explanation", event.details)
            recommendation = llm_res.get("recommendation", best.recommended_action)
            if verdict.lower() == "benign" and "CONGELADO" in action_status and event.pid > 0:
                resume_status = resume_process(event.pid)
                action_status = f"{action_status} -> IA determinó BENIGNO: {resume_status}"
        else:
            verdict = "malicious" if event.severity == "critical" else "suspicious"
            explanation = (
                f"Origen: {origin_app}. {event.details} "
                f"(Coincidencia RAG: {best.technique_id} - {best.title}, score={best.score})"
            )
            recommendation = best.recommended_action

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        decoded_section = f"\n## Comando Decodificado (Base64)\n```powershell\n{decoded_cmd}\n```\n" if decoded_cmd else ""
        report_md = (
            f"# Informe Forense Windows AI EDR - {event.event_type}\n"
            f"- **Fecha**: {ts}\n"
            f"- **Veredicto**: `{verdict.upper()}`\n"
            f"- **App / Origen**: `{origin_app}`\n"
            f"- **Técnica MITRE (RAG)**: `{best.technique_id}` - {best.title} (score: `{best.score}`)\n"
            f"- **Proceso**: `{event.process_name}` (PID `{event.pid}`)\n"
            f"- **Línea de comandos**: `{event.cmdline}`\n"
            f"- **Acción ejecutada**: {action_status}\n"
            f"- **Análisis**: {explanation}\n"
            f"- **Recomendación**: `{recommendation}`\n"
            f"{decoded_section}\n"
            f"## Árbol de Linaje de Procesos\n```text\n{tree_text}\n```\n"
        )

        report_path = save_forensic_report(f"{best.technique_id}_{event.event_type}", report_md)
        now = time.time()
        notify_key = f"{best.technique_id}:{origin_app}"
        if now - self._notify_cooldown.get(notify_key, 0.0) >= 15.0:
            self._notify_cooldown[notify_key] = now
            channels = notify_channels(f"{best.technique_id} - {origin_app}", report_md)
        else:
            channels = ["Rate-limited (15s)"]

        if self.on_alert:
            self.on_alert(
                {
                    "timestamp": ts,
                    "severity": event.severity,
                    "event_type": event.event_type,
                    "process_name": event.process_name,
                    "origin_app": origin_app,
                    "decoded_cmd": decoded_cmd,
                    "pid": event.pid,
                    "cmdline": event.cmdline,
                    "technique_id": best.technique_id,
                    "technique_title": best.title,
                    "score": best.score,
                    "verdict": verdict,
                    "action_status": action_status,
                    "explanation": explanation,
                    "recommendation": recommendation,
                    "tree_text": tree_text,
                    "report_path": report_path,
                    "channels": channels,
                    "report_md": report_md,
                }
            )
        else:
            print("\n" + "=" * 70)
            print(report_md)
            print(f"Informe guardado en: {report_path} | Notificado: {channels}")
            print("=" * 70 + "\n")

    def ask_assistant(
        self,
        question: str,
        alert: Optional[Dict] = None,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
    ) -> str:
        """Permite consultar a Gemini, OpenAI o al motor RAG local sobre una alerta o acción."""
        prov = (provider or LLM_PROVIDER or "local").lower()
        context = ""
        if alert:
            context = (
                f"Alerta seleccionada:\n"
                f"- Evento: {alert.get('event_type')} ({alert.get('severity')})\n"
                f"- Proceso: {alert.get('process_name')} (PID {alert.get('pid')})\n"
                f"- Comando/Ruta: {alert.get('cmdline')}\n"
                f"- Técnica MITRE: {alert.get('technique_id')} - {alert.get('technique_title')}\n"
                f"- Acción tomada: {alert.get('action_status')}\n"
                f"- Análisis previo: {alert.get('explanation')}\n"
                f"- Árbol:\n{alert.get('tree_text')}\n"
            )

        prompt = (
            "Eres un analista experto de ciberseguridad Windows EDR. Responde en español de forma clara y directa "
            "si este proceso/archivo es seguro o malicioso, qué está haciendo y si el usuario debería revertirlo "
            "(reanudarlo) o terminarlo.\n\n"
            f"{context}\nPregunta del usuario: {question}"
        )

        try:
            if prov == "gemini":
                key = api_key or GEMINI_API_KEY
                if not key:
                    return "Falta GEMINI_API_KEY. Configúrala en .env o en el campo API Key de la interfaz."
                last_err = None
                for model in ("gemini-2.5-flash", "gemini-2.5-flash-lite"):
                    url = (
                        "https://generativelanguage.googleapis.com/v1beta/models/"
                        f"{model}:generateContent?key={key}"
                    )
                    r = httpx.post(
                        url,
                        json={"contents": [{"parts": [{"text": prompt}]}]},
                        timeout=20.0,
                    )
                    if r.status_code == 404:
                        last_err = f"404 en {model}"
                        continue
                    r.raise_for_status()
                    return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
                return f"No se encontró modelo Gemini disponible ({last_err}). Verifica que tu API Key sea de Google AI Studio (AIza...)."

            if prov == "openai":
                key = api_key or OPENAI_API_KEY
                if not key:
                    return "Falta OPENAI_API_KEY. Configúrala en .env o en el campo API Key de la interfaz."
                r = httpx.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                    },
                    timeout=20.0,
                )
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"].strip()
        except Exception as exc:
            clean_err = re.sub(r"key=[^&\s'\"]+", "key=***", str(exc))
            return f"Error consultando el modelo ({prov}): {clean_err}"

        # Respaldo local determinista con RAG MITRE si no se usa API externa
        query_text = f"{question} {alert.get('event_type', '') if alert else ''} {alert.get('cmdline', '') if alert else ''}"
        matches = self.rag.query(query_text, top_k=1)
        if matches:
            m = matches[0]
            return (
                f"[Modo Local RAG] Referencia más cercana: {m.technique_id} - {m.title} (score={m.score}).\n"
                f"Acción recomendada: {m.recommended_action}.\n"
                f"Si reconoces el programa que acabas de abrir o instalar y está congelado, puedes pulsar 'Reanudar PID'. "
                f"Si no lo iniciaste tú o viene de una ruta extraña/ofuscada, pulsa 'Terminar PID'."
            )
        return "Modo local activo. Configura Gemini o OpenAI en el selector superior para consultas avanzadas con IA."
