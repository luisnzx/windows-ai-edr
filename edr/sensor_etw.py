import json
import logging
import subprocess
import threading
import time
from typing import Callable

from edr.sensor_userspace import TelemetryEvent

logger = logging.getLogger("edr-sensor-etw")


class ETWSysmonSensor:
    """
    Sensor avanzado para Windows con privilegios de Administrador (Kernel/ETW).
    Lee eventos en tiempo real del canal Microsoft-Windows-Sysmon/Operational
    (Event ID 1 = Process Create, Event ID 3 = Network Connect).
    Si Sysmon no está instalado, avisa y recomienda modo userspace.
    """

    def __init__(self, on_event: Callable[[TelemetryEvent], None]):
        self.on_event = on_event
        self._stop_event = threading.Event()
        self._last_record_id = 0

    def _poll_sysmon(self) -> None:
        ps_cmd = (
            "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 15 "
            "| Where-Object { $_.Id -in 1,3 } "
            "| Select-Object RecordId, Id, TimeCreated, Message "
            "| ConvertTo-Json -Compress"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return

        data = json.loads(res.stdout)
        if isinstance(data, dict):
            data = [data]

        for item in sorted(data, key=lambda x: x.get("RecordId", 0)):
            rec_id = int(item.get("RecordId", 0))
            if rec_id <= self._last_record_id:
                continue
            self._last_record_id = rec_id
            msg = item.get("Message", "")
            if any(k in msg.lower() for k in ("-enc", "frombase64string", "certutil", "mshta")):
                self.on_event(
                    TelemetryEvent(
                        event_type="ETW_SYSMON_ALERT",
                        pid=0,
                        process_name="sysmon-etw",
                        cmdline=msg[:240],
                        details=f"Evento Sysmon/ETW ID={item.get('Id')} sospechoso detectado.",
                        severity="high",
                    )
                )

    def start(self) -> None:
        logger.info("Iniciando sensor ETW/Sysmon (requiere Admin + Sysmon instalado)...")
        while not self._stop_event.is_set():
            try:
                self._poll_sysmon()
            except Exception as exc:
                logger.warning("Error consultando Sysmon/ETW: %s", exc)
                time.sleep(3)
            time.sleep(1.5)

    def stop(self) -> None:
        self._stop_event.set()
