import logging
import os
from datetime import datetime, timezone
from typing import List

import httpx
import psutil

from config import (
    AUTO_SUSPEND,
    DISCORD_WEBHOOK_URL,
    INCIDENTS_DIR,
    TELEGRAM_BOT_TOKEN,
    TELEGRAM_CHAT_ID,
)

logger = logging.getLogger("edr-responder")


def suspend_process(pid: int) -> str:
    """Congela el proceso sospechoso sin matarlo para preservar evidencia forense."""
    if pid <= 0:
        return "Evento de sistema de archivos (sin PID único que suspender)."
    if not AUTO_SUSPEND:
        return f"AUTO_SUSPEND=false -> Proceso PID {pid} NO suspendido (modo observación)."
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.suspend()
        return f"Proceso '{name}' (PID {pid}) CONGELADO (suspend) preventivamente."
    except psutil.NoSuchProcess:
        return f"Proceso PID {pid} ya había finalizado antes de suspenderlo."
    except psutil.AccessDenied:
        return f"Acceso denegado al suspender PID {pid} (requiere elevación o mismo usuario)."
    except Exception as exc:
        return f"Error suspendiendo PID {pid}: {exc}"


def resume_process(pid: int) -> str:
    try:
        proc = psutil.Process(pid)
        proc.resume()
        return f"Proceso PID {pid} reanudado."
    except Exception as exc:
        return f"No se pudo reanudar PID {pid}: {exc}"


def kill_process(pid: int) -> str:
    try:
        proc = psutil.Process(pid)
        proc.kill()
        return f"Proceso PID {pid} terminado definitivamente."
    except Exception as exc:
        return f"No se pudo terminar PID {pid}: {exc}"


def save_forensic_report(title: str, report_md: str) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_title = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in title)
    path = os.path.join(INCIDENTS_DIR, f"{ts}_{safe_title}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(report_md)
    return path


def notify_channels(title: str, report_md: str) -> List[str]:
    sent: List[str] = []
    if DISCORD_WEBHOOK_URL:
        try:
            r = httpx.post(
                DISCORD_WEBHOOK_URL,
                json={
                    "username": "Windows AI EDR",
                    "embeds": [
                        {
                            "title": f"Alerta EDR: {title}",
                            "description": report_md[:3800],
                            "color": 15158332,
                        }
                    ],
                },
                timeout=8.0,
            )
            if r.status_code in (200, 204):
                sent.append("Discord")
        except Exception as exc:
            logger.error("Error enviando a Discord: %s", exc)

    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
            r = httpx.post(
                url,
                json={"chat_id": TELEGRAM_CHAT_ID, "text": report_md[:4000]},
                timeout=8.0,
            )
            if r.status_code == 200:
                sent.append("Telegram")
        except Exception as exc:
            logger.error("Error enviando a Telegram: %s", exc)

    if not sent:
        sent.append("Console/File")
    return sent
