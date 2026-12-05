import logging
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Set

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from edr.entropy import file_entropy

logger = logging.getLogger("edr-sensor-userspace")

LOLBINS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
}

SUSPICIOUS_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
}

SUSPICIOUS_CMD_PATTERNS = [
    re.compile(r"-(enc|encodedcommand)\b", re.IGNORECASE),
    re.compile(r"frombase64string", re.IGNORECASE),
    re.compile(r"invoke-expression|\biex\b", re.IGNORECASE),
    re.compile(r"-urlcache|-split", re.IGNORECASE),
    re.compile(r"javascript:|vbscript:", re.IGNORECASE),
    re.compile(r"(-w\s+hidden|-windowstyle\s+hidden)", re.IGNORECASE),
    re.compile(r"http(s)?://\S+", re.IGNORECASE),
]


@dataclass
class TelemetryEvent:
    event_type: str  # LOLBIN_EXEC | SUSPICIOUS_PARENT | HIGH_ENTROPY_BURST | C2_CONNECTION
    pid: int
    process_name: str
    cmdline: str
    details: str
    severity: str = "high"


class RansomwareWatchHandler(FileSystemEventHandler):
    def __init__(self, on_event: Callable[[TelemetryEvent], None]):
        self.on_event = on_event
        self.recent_high_entropy: Deque[float] = deque()
        self.lock = threading.Lock()
        self.last_alert_ts = 0.0

    def _inspect_file(self, path: str) -> None:
        if not path or path.endswith(".tmp"):
            return
        ent = file_entropy(path)
        if ent < 7.0:
            return

        now = time.time()
        with self.lock:
            self.recent_high_entropy.append(now)
            while self.recent_high_entropy and now - self.recent_high_entropy[0] > 6.0:
                self.recent_high_entropy.popleft()

            if len(self.recent_high_entropy) >= 8 and (now - self.last_alert_ts) > 15.0:
                self.last_alert_ts = now
                self.on_event(
                    TelemetryEvent(
                        event_type="HIGH_ENTROPY_BURST",
                        pid=0,
                        process_name="filesystem-burst",
                        cmdline=path,
                        details=(
                            f"Detectados {len(self.recent_high_entropy)} archivos con alta entropía "
                            f"(>=7.0, último={ent}) en menos de 6s en {path}."
                        ),
                        severity="critical",
                    )
                )

    def on_created(self, event):
        if not event.is_directory:
            self._inspect_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._inspect_file(event.src_path)


class UserSpaceSensor:
    """
    Sensor en espacio de usuario (NO requiere privilegios de Administrador).
    Monitoriza procesos nuevos, líneas de comandos, conexiones de red salientes
    y ráfagas de cifrado por entropía en WATCH_DIR.
    """

    def __init__(self, watch_dir: str, on_event: Callable[[TelemetryEvent], None]):
        self.watch_dir = watch_dir
        self.on_event = on_event
        self._stop_event = threading.Event()
        self._seen_pids: Set[int] = set(psutil.pids())
        self._alerted_conns: Set[str] = set()
        self._observer: Observer | None = None

    def _check_process(self, proc: psutil.Process) -> None:
        try:
            with proc.oneshot():
                pid = proc.pid
                name = (proc.name() or "").lower()
                cmdline_list = proc.cmdline()
                cmdline = " ".join(cmdline_list) if cmdline_list else name
                ppid = proc.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return

        if name in LOLBINS:
            # 1. Comprobar padre sospechoso (ej. Office lanzando PowerShell/CMD)
            try:
                parent_name = (psutil.Process(ppid).name() or "").lower()
                if parent_name in SUSPICIOUS_PARENTS:
                    self.on_event(
                        TelemetryEvent(
                            event_type="SUSPICIOUS_PARENT",
                            pid=pid,
                            process_name=name,
                            cmdline=cmdline,
                            details=f"Proceso padre '{parent_name}' (PID {ppid}) lanzó '{name}'.",
                            severity="critical",
                        )
                    )
                    return
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            # 2. Comprobar patrones de ofuscación / LOLBin en línea de comandos
            matched = [p.pattern for p in SUSPICIOUS_CMD_PATTERNS if p.search(cmdline)]
            if matched:
                self.on_event(
                    TelemetryEvent(
                        event_type="LOLBIN_EXEC",
                        pid=pid,
                        process_name=name,
                        cmdline=cmdline,
                        details=f"Patrón sospechoso en LOLBin '{name}': {', '.join(matched)}",
                        severity="high",
                    )
                )

    def _check_network_lolbins(self) -> None:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = (proc.info["name"] or "").lower()
                if name not in LOLBINS:
                    continue
                for conn in proc.net_connections(kind="inet"):
                    if conn.raddr and conn.raddr.ip not in ("127.0.0.1", "::1"):
                        key = f"{proc.pid}:{conn.raddr.ip}:{conn.raddr.port}"
                        if key not in self._alerted_conns:
                            self._alerted_conns.add(key)
                            cmdline = " ".join(proc.cmdline()) if proc.cmdline() else name
                            self.on_event(
                                TelemetryEvent(
                                    event_type="C2_CONNECTION",
                                    pid=proc.pid,
                                    process_name=name,
                                    cmdline=cmdline,
                                    details=(
                                        f"LOLBin '{name}' (PID {proc.pid}) abrió conexión externa "
                                        f"hacia {conn.raddr.ip}:{conn.raddr.port} ({conn.status})."
                                    ),
                                    severity="critical",
                                )
                            )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def start(self) -> None:
        handler = RansomwareWatchHandler(self.on_event)
        self._observer = Observer()
        self._observer.schedule(handler, self.watch_dir, recursive=True)
        self._observer.start()
        logger.info("Sensor User-Space activo. Vigilando carpeta: %s", self.watch_dir)

        try:
            tick = 0
            while not self._stop_event.is_set():
                current_pids = set(psutil.pids())
                new_pids = current_pids - self._seen_pids
                for pid in new_pids:
                    try:
                        self._check_process(psutil.Process(pid))
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                self._seen_pids = current_pids
                if tick % 3 == 0:
                    self._check_network_lolbins()
                tick += 1
                time.sleep(1.0)
        finally:
            if self._observer:
                self._observer.stop()
                self._observer.join()

    def stop(self) -> None:
        self._stop_event.set()
