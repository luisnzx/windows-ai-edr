import json
import logging
import os
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from edr.entropy import file_entropy
from edr.sensor_userspace import LOLBINS, SUSPICIOUS_CMD_PATTERNS, SUSPICIOUS_PARENTS, TelemetryEvent

logger = logging.getLogger("edr-sensor-etw")

EXTENDED_LOLBINS = LOLBINS | {
    "msiexec.exe",
    "wmic.exe",
    "schtasks.exe",
    "sc.exe",
    "net.exe",
    "net1.exe",
    "vssadmin.exe",
    "wbadmin.exe",
    "bcdedit.exe",
    "wevtutil.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msbuild.exe",
    "cmstp.exe",
    "forfiles.exe",
    "pcalua.exe",
    "curl.exe",
    "tar.exe",
}

EXTENDED_SUSPICIOUS_PARENTS = SUSPICIOUS_PARENTS | {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "onenote.exe",
    "msaccess.exe",
}

EXTENDED_CMD_PATTERNS = SUSPICIOUS_CMD_PATTERNS + [
    re.compile(r"downloadstring|downloadfile|net\.webclient", re.IGNORECASE),
    re.compile(r"invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod", re.IGNORECASE),
    re.compile(r"delete\s+shadows|shadowcopy\s+delete", re.IGNORECASE),
    re.compile(r"wevtutil\s+(cl|clear-log)", re.IGNORECASE),
    re.compile(r"recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures", re.IGNORECASE),
    re.compile(r"disablerealtimemonitoring|add-mppreference\s+-exclusion", re.IGNORECASE),
    re.compile(r"schtasks\s+/create", re.IGNORECASE),
    re.compile(r"reg\s+add\s+.*\\(run|runonce|winlogon|image file execution)", re.IGNORECASE),
    re.compile(r"new-object\s+system\.net\.sockets\.tcpclient", re.IGNORECASE),
    re.compile(r"-nop\s+-noni|-ep\s+bypass|-executionpolicy\s+bypass", re.IGNORECASE),
]

UNTRUSTED_EXEC_PATHS = (
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
)

SYSTEM_PROTECTED_NAMES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "winlogon.exe",
}

SUSPICIOUS_PORTS = {4444, 5555, 6666, 1337, 31337, 9001, 9050, 2222}

PERSISTENCE_REG_KEYS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\winlogon\\shell",
    "\\winlogon\\userinit",
    "\\image file execution options\\",
)

SELF_PID = os.getpid()
IGNORED_SYSTEM_IMAGES = {
    "c:\\windows\\sysmon64.exe",
    "c:\\windows\\sysmon.exe",
    "c:\\windows\\system32\\svchost.exe",
    "c:\\windows\\system32\\services.exe",
}

ANALYZABLE_DROP_EXTS = {
    ".exe",
    ".msi",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".jse",
    ".hta",
    ".scr",
    ".lnk",
}

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|jpg|jpeg|png|zip|rar)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$",
    re.IGNORECASE,
)

SUSPICIOUS_DNS_DOMAINS = (
    "ngrok",
    "trycloudflare.com",
    "pastebin.com",
    "raw.githubusercontent.com",
    "discord.com",
    "discordapp.com",
    "duckdns.org",
    "no-ip.",
    "serveo.net",
)

BENIGN_BROWSER_NAMES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"}


def _is_untrusted_path(image_lower: str) -> bool:
    if not any(p in image_lower for p in UNTRUSTED_EXEC_PATHS):
        return False
    if "\\programdata\\microsoft\\windows defender\\" in image_lower:
        return False
    return True


def _is_external_ip(ip: str) -> bool:
    if not ip:
        return False
    return not (
        ip.startswith("127.")
        or ip == "::1"
        or ip.startswith("169.254.")
        or ip.startswith("fe80:")
        or ip == "0.0.0.0"
        or ip == "::"
    )


_SUBPROC_FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
_AUTH_CACHE: Dict[Tuple[str, float, int], str] = {}


def _check_authenticode(path: str) -> str:
    """Comprueba rápidamente la firma digital Authenticode de un binario en Windows (con caché)."""
    try:
        st = os.stat(path)
        cache_key = (path.lower(), st.st_mtime, st.st_size)
        if cache_key in _AUTH_CACHE:
            return _AUTH_CACHE[cache_key]
        escaped = path.replace("'", "''")
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-AuthenticodeSignature -LiteralPath '{escaped}').Status",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            creationflags=_SUBPROC_FLAGS,
        )
        status = res.stdout.strip() or "Unknown"
        if len(_AUTH_CACHE) > 1000:
            _AUTH_CACHE.clear()
        _AUTH_CACHE[cache_key] = status
        return status
    except Exception:
        return "Unknown"


class RealTimeFileAnalyzer(FileSystemEventHandler):
    """
    Analizador en tiempo real de descargas, instaladores y ráfagas de cifrado.
    """

    def __init__(self, on_event: Callable[[TelemetryEvent], None], dedup_fn: Callable[[str, float], bool]):
        self.on_event = on_event
        self._should_emit = dedup_fn
        self.recent_high_entropy: Deque[float] = deque()
        self.lock = threading.Lock()
        self.last_burst_ts = 0.0

    def _inspect_file(self, path: str, is_create: bool) -> None:
        if not path:
            return
        lower = path.lower()
        if lower.endswith((".tmp", ".crdownload", ".part", ".partial")):
            return
        if not os.path.isfile(path):
            return

        ext = os.path.splitext(lower)[1]
        ent = file_entropy(path)

        # 1. Detección de doble extensión (ej. factura.pdf.exe)
        if DOUBLE_EXT_RE.search(lower):
            if self._should_emit(f"double_ext:{lower}", 60.0):
                self.on_event(
                    TelemetryEvent(
                        event_type="DOUBLE_EXTENSION_DROP",
                        pid=0,
                        process_name=os.path.basename(path),
                        cmdline=path,
                        details=f"Archivo con doble extensión engañosa detectado: {path} (entropía={ent}).",
                        severity="critical",
                    )
                )
            return

        # 2. Análisis automático de instaladores / ejecutables / scripts nuevos
        if is_create and ext in ANALYZABLE_DROP_EXTS:
            if self._should_emit(f"drop:{lower}", 20.0):
                sig_status = _check_authenticode(path) if ext in {".exe", ".msi", ".dll", ".ps1"} else "N/A"
                unsigned = sig_status not in ("Valid", "N/A")
                packed = ent >= 7.2
                if unsigned or packed or ext in {".ps1", ".vbs", ".hta", ".bat", ".cmd", ".scr"}:
                    severity = "high" if (unsigned and packed) or ext in {".hta", ".scr", ".vbs"} else "medium"
                    self.on_event(
                        TelemetryEvent(
                            event_type="INSTALLER_OR_SCRIPT_DROP",
                            pid=0,
                            process_name=os.path.basename(path),
                            cmdline=path,
                            details=(
                                f"Nuevo archivo ejecutable/script detectado: {path} | "
                                f"Firma={sig_status} | Entropía={ent}"
                            ),
                            severity=severity,
                        )
                    )

        # 3. Detección de ráfaga ransomware por entropía
        if ent >= 7.0:
            now = time.time()
            with self.lock:
                self.recent_high_entropy.append(now)
                while self.recent_high_entropy and now - self.recent_high_entropy[0] > 6.0:
                    self.recent_high_entropy.popleft()

                if len(self.recent_high_entropy) >= 8 and (now - self.last_burst_ts) > 15.0:
                    self.last_burst_ts = now
                    self.on_event(
                        TelemetryEvent(
                            event_type="HIGH_ENTROPY_BURST",
                            pid=0,
                            process_name="filesystem-burst",
                            cmdline=path,
                            details=(
                                f"Ráfaga anti-ransomware: {len(self.recent_high_entropy)} archivos con "
                                f"entropía >= 7.0 (último={ent}) en <6s en {path}."
                            ),
                            severity="critical",
                        )
                    )

    def on_created(self, event):
        if not event.is_directory:
            time.sleep(0.15)  # Dar tiempo breve a que el archivo termine de escribirse
            self._inspect_file(event.src_path, is_create=True)

    def on_modified(self, event):
        if not event.is_directory:
            self._inspect_file(event.src_path, is_create=False)


class ETWSysmonSensor:
    """
    Sensor ETW/Sysmon avanzado para Windows (requiere Administrador + Sysmon instalado).
    Combina:
      - Telemetría estructurada XML de Sysmon (Event IDs 1, 3, 8, 10, 11, 12, 13, 14, 22)
      - Extracción de PID real para congelar (suspend) e inspeccionar ProcessGraph
      - Vigilancia en tiempo real de carpetas de usuario/descargas/staging (watchdog)
    """

    def __init__(
        self,
        on_event: Callable[[TelemetryEvent], None],
        watch_dirs: Optional[List[str]] = None,
    ):
        self.on_event = on_event
        self.watch_dirs = [d for d in (watch_dirs or []) if d and os.path.isdir(d)]
        self._stop_event = threading.Event()
        self._last_record_id = 0
        self._sysmon_warned = False
        self._dedup_cache: Dict[str, float] = {}
        self._dedup_lock = threading.Lock()
        self._observer: Optional[Observer] = None

    def _should_emit(self, key: str, cooldown: float = 30.0) -> bool:
        now = time.time()
        with self._dedup_lock:
            last = self._dedup_cache.get(key, 0.0)
            if now - last < cooldown:
                return False
            self._dedup_cache[key] = now
            if len(self._dedup_cache) > 2000:
                cutoff = now - 300.0
                self._dedup_cache = {k: v for k, v in self._dedup_cache.items() if v > cutoff}
            return True

    def _parse_sysmon_xml(self, xml_str: str) -> Dict[str, str]:
        fields: Dict[str, str] = {}
        try:
            root = ET.fromstring(xml_str)
            for data in root.findall(".//{*}EventData/{*}Data"):
                name = data.attrib.get("Name")
                if name:
                    fields[name] = (data.text or "").strip()
        except ET.ParseError:
            pass
        return fields

    def _safe_pid(self, val: str) -> int:
        try:
            return int(val)
        except (TypeError, ValueError):
            return 0

    def _handle_process_create(self, data: Dict[str, str]) -> None:
        pid = self._safe_pid(data.get("ProcessId", "0"))
        image = data.get("Image", "")
        image_lower = image.lower()
        if pid == SELF_PID or image_lower in IGNORED_SYSTEM_IMAGES:
            return
        proc_name = os.path.basename(image_lower)
        cmdline = data.get("CommandLine", "") or image
        if "windows-ai-edr\\gui.py" in cmdline.lower() or "get-authenticodesignature" in cmdline.lower() or "microsoft-windows-sysmon/operational" in cmdline.lower():
            return
        parent_image = data.get("ParentImage", "")
        parent_name = os.path.basename(parent_image).lower()
        ppid = self._safe_pid(data.get("ParentProcessId", "0"))
        user = data.get("User", "")

        # 1. Suplantación de binarios críticos de Windows fuera de System32/Windows
        if proc_name in SYSTEM_PROTECTED_NAMES:
            if "\\windows\\system32\\" not in image_lower and "\\windows\\syswow64\\" not in image_lower:
                if self._should_emit(f"masq:{pid}:{image_lower}"):
                    self.on_event(
                        TelemetryEvent(
                            event_type="PROCESS_MASQUERADING",
                            pid=pid,
                            process_name=proc_name,
                            cmdline=cmdline,
                            details=(
                                f"Posible suplantación de proceso del sistema '{proc_name}' "
                                f"ejecutándose desde ruta anómala: {image} (User: {user})."
                            ),
                            severity="critical",
                        )
                    )
                return

        # 2. Cadena padre -> hijo sospechosa (Office / Navegador / PDF -> Shell/LOLBin)
        if parent_name in EXTENDED_SUSPICIOUS_PARENTS and proc_name in EXTENDED_LOLBINS:
            if self._should_emit(f"parent:{pid}:{parent_name}:{proc_name}"):
                self.on_event(
                    TelemetryEvent(
                        event_type="SUSPICIOUS_PARENT",
                        pid=pid,
                        process_name=proc_name,
                        cmdline=cmdline,
                        details=(
                            f"Proceso padre '{parent_name}' (PID {ppid}) lanzó '{proc_name}' "
                            f"(PID {pid}, User: {user})."
                        ),
                        severity="critical",
                    )
                )
            return

        # 3. Patrones de ataque/evasión en línea de comandos (solo en LOLBins, no en git/updaters/navegadores)
        if proc_name in EXTENDED_LOLBINS:
            matched = [p.pattern for p in EXTENDED_CMD_PATTERNS if p.search(cmdline)]
            if parent_name == "antigravity ide.exe":
                matched = [m for m in matched if "windowstyle" not in m.lower()]
            if matched:
                if self._should_emit(f"cmd:{pid}:{proc_name}"):
                    self.on_event(
                        TelemetryEvent(
                            event_type="LOLBIN_EXEC",
                            pid=pid,
                            process_name=proc_name,
                            cmdline=cmdline,
                            details=(
                                f"Ejecución sospechosa en '{proc_name}' (PID {pid}, padre={parent_name}): "
                                f"{', '.join(matched[:4])}"
                            ),
                            severity="critical" if proc_name in {"vssadmin.exe", "wevtutil.exe", "bcdedit.exe"} else "high",
                        )
                    )
                return

        # 4. Ejecución de cualquier binario desde rutas de riesgo (Downloads, Temp, Public, ProgramData)
        if _is_untrusted_path(image_lower):
            if self._should_emit(f"untrusted:{image_lower}", cooldown=60.0):
                sig = _check_authenticode(image)
                if sig != "Valid":
                    self.on_event(
                        TelemetryEvent(
                            event_type="UNTRUSTED_PATH_EXEC",
                            pid=pid,
                            process_name=proc_name,
                            cmdline=cmdline,
                            details=(
                                f"Ejecutable NO firmado (Firma={sig}) lanzado desde ruta de riesgo: "
                                f"{image} (padre={parent_name}, User={user})."
                            ),
                            severity="high",
                        )
                    )

    def _handle_network_connect(self, data: Dict[str, str]) -> None:
        if data.get("Initiated", "").lower() != "true":
            return
        pid = self._safe_pid(data.get("ProcessId", "0"))
        if pid == SELF_PID:
            return
        image = data.get("Image", "")
        image_lower = image.lower()
        proc_name = os.path.basename(image_lower)
        dest_ip = data.get("DestinationIp", "")
        dest_port = self._safe_pid(data.get("DestinationPort", "0"))
        dest_host = data.get("DestinationHostname", "")

        if not _is_external_ip(dest_ip):
            return

        is_lolbin = proc_name in EXTENDED_LOLBINS
        is_untrusted = _is_untrusted_path(image_lower)
        is_bad_port = dest_port in SUSPICIOUS_PORTS and proc_name not in BENIGN_BROWSER_NAMES

        if is_lolbin or is_untrusted or is_bad_port:
            key = f"net:{pid}:{dest_ip}:{dest_port}"
            if self._should_emit(key, cooldown=60.0):
                reason = "LOLBin" if is_lolbin else ("Ruta no confiable" if is_untrusted else "Puerto C2 sospechoso")
                self.on_event(
                    TelemetryEvent(
                        event_type="C2_CONNECTION",
                        pid=pid,
                        process_name=proc_name,
                        cmdline=f"{image} -> {dest_ip}:{dest_port} ({dest_host})",
                        details=(
                            f"[{reason}] '{proc_name}' (PID {pid}) conectó a "
                            f"{dest_ip}:{dest_port} ({dest_host or 'sin hostname'})."
                        ),
                        severity="critical" if is_lolbin or is_bad_port else "high",
                    )
                )

    def _handle_injection_or_lsass(self, event_id: int, data: Dict[str, str]) -> None:
        src_pid = self._safe_pid(data.get("SourceProcessId", "0"))
        if src_pid == SELF_PID:
            return
        src_image = data.get("SourceImage", "")
        src_name = os.path.basename(src_image).lower()
        tgt_image = data.get("TargetImage", "")
        tgt_name = os.path.basename(tgt_image).lower()

        if "\\windows\\system32\\" in src_image.lower() and src_name in SYSTEM_PROTECTED_NAMES:
            return

        if event_id == 8:
            if self._should_emit(f"inject:{src_pid}:{tgt_name}", cooldown=30.0):
                self.on_event(
                    TelemetryEvent(
                        event_type="PROCESS_INJECTION",
                        pid=src_pid,
                        process_name=src_name,
                        cmdline=f"{src_image} -> {tgt_image}",
                        details=(
                            f"CreateRemoteThread detectado: '{src_name}' (PID {src_pid}) "
                            f"inyectando hilo en '{tgt_name}'."
                        ),
                        severity="critical",
                    )
                )
        elif event_id == 10 and tgt_name == "lsass.exe":
            granted = data.get("GrantedAccess", "")
            if granted.lower() in {"0x1010", "0x1410", "0x143a", "0x1fffff", "0x1f3fff"}:
                if self._should_emit(f"lsass:{src_pid}:{granted}", cooldown=30.0):
                    self.on_event(
                        TelemetryEvent(
                            event_type="CREDENTIAL_ACCESS_LSASS",
                            pid=src_pid,
                            process_name=src_name,
                            cmdline=f"{src_image} -> {tgt_image} (Access={granted})",
                            details=(
                                f"Posible volcado de credenciales: '{src_name}' (PID {src_pid}) "
                                f"accedió a lsass.exe con permisos {granted}."
                            ),
                            severity="critical",
                        )
                    )

    def _handle_file_create_sysmon(self, data: Dict[str, str]) -> None:
        pid = self._safe_pid(data.get("ProcessId", "0"))
        if pid == SELF_PID:
            return
        image = data.get("Image", "")
        proc_name = os.path.basename(image).lower()
        target = data.get("TargetFilename", "")
        target_lower = target.lower()

        is_startup = "\\start menu\\programs\\startup\\" in target_lower
        is_public_drop = "\\users\\public\\" in target_lower and target_lower.endswith(
            (".exe", ".dll", ".ps1", ".bat", ".vbs", ".hta")
        )
        if is_startup or is_public_drop:
            if self._should_emit(f"sysmon_file:{target_lower}", cooldown=60.0):
                self.on_event(
                    TelemetryEvent(
                        event_type="SUSPICIOUS_FILE_DROP",
                        pid=pid,
                        process_name=proc_name,
                        cmdline=target,
                        details=(
                            f"'{proc_name}' (PID {pid}) escribió archivo en ubicación sensible: {target}"
                        ),
                        severity="critical" if is_startup else "high",
                    )
                )

    def _handle_registry_persistence(self, data: Dict[str, str]) -> None:
        pid = self._safe_pid(data.get("ProcessId", "0"))
        image = data.get("Image", "")
        image_lower = image.lower()
        proc_name = os.path.basename(image_lower)
        target_obj = data.get("TargetObject", "")
        target_lower = target_obj.lower()
        details_val = data.get("Details", "")

        if pid == SELF_PID or image_lower in IGNORED_SYSTEM_IMAGES:
            return

        is_service_imagepath = "\\currentcontrolset\\services\\" in target_lower and target_lower.endswith("\\imagepath")
        is_persistence_key = any(k in target_lower for k in PERSISTENCE_REG_KEYS)

        if is_persistence_key or is_service_imagepath:
            if self._should_emit(f"reg:{pid}:{target_lower}", cooldown=45.0):
                self.on_event(
                    TelemetryEvent(
                        event_type="REGISTRY_PERSISTENCE",
                        pid=pid,
                        process_name=proc_name,
                        cmdline=f"{target_obj} = {details_val}",
                        details=(
                            f"Modificación de clave de persistencia en Registro por '{proc_name}' "
                            f"(PID {pid}): {target_obj} -> {details_val}"
                        ),
                        severity="high",
                    )
                )

    def _handle_dns_query(self, data: Dict[str, str]) -> None:
        pid = self._safe_pid(data.get("ProcessId", "0"))
        if pid == SELF_PID:
            return
        image = data.get("Image", "")
        image_lower = image.lower()
        proc_name = os.path.basename(image_lower)
        query_name = data.get("QueryName", "").lower()

        if proc_name in BENIGN_BROWSER_NAMES:
            return

        if proc_name in EXTENDED_LOLBINS or any(d in query_name for d in SUSPICIOUS_DNS_DOMAINS):
            if self._should_emit(f"dns:{pid}:{query_name}", cooldown=60.0):
                self.on_event(
                    TelemetryEvent(
                        event_type="SUSPICIOUS_DNS_QUERY",
                        pid=pid,
                        process_name=proc_name,
                        cmdline=f"{image} -> DNS {query_name}",
                        details=f"Consulta DNS sospechosa de '{proc_name}' (PID {pid}) hacia '{query_name}'.",
                        severity="high",
                    )
                )

    def _poll_sysmon(self) -> None:
        # wevtutil.exe nativo en C++: ~10x más rápido y sin lanzar powershell.exe cada segundo
        res = subprocess.run(
            [
                "wevtutil.exe",
                "qe",
                "Microsoft-Windows-Sysmon/Operational",
                "/q:*[System[(EventID=1 or EventID=3 or EventID=8 or EventID=10 or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=22)]]",
                "/c:35",
                "/rd:true",
                "/f:xml",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=_SUBPROC_FLAGS,
        )
        if res.returncode != 0:
            err = (res.stderr or "").strip()
            if not self._sysmon_warned:
                self._sysmon_warned = True
                logger.warning(
                    "No se pudo leer Microsoft-Windows-Sysmon/Operational (%s). "
                    "¿Está Sysmon instalado y ejecutando como Administrador? "
                    "El vigilante de archivos/descargas sigue activo.",
                    err[:180] or f"exit={res.returncode}",
                )
            return

        raw_xml = (res.stdout or "").strip()
        if not raw_xml:
            return

        self._sysmon_warned = False
        try:
            root = ET.fromstring(f"<Events>{raw_xml}</Events>")
        except ET.ParseError:
            return

        parsed_events = []
        for ev in root.findall("./{*}Event"):
            ev_id_el = ev.find("./{*}System/{*}EventID")
            rec_id_el = ev.find("./{*}System/{*}EventRecordID")
            if ev_id_el is None or rec_id_el is None:
                continue
            try:
                ev_id = int(ev_id_el.text or 0)
                rec_id = int(rec_id_el.text or 0)
            except ValueError:
                continue
            fields: Dict[str, str] = {}
            for data in ev.findall("./{*}EventData/{*}Data"):
                name = data.attrib.get("Name")
                if name:
                    fields[name] = (data.text or "").strip()
            parsed_events.append((rec_id, ev_id, fields))

        for rec_id, ev_id, fields in sorted(parsed_events, key=lambda x: x[0]):
            if rec_id <= self._last_record_id:
                continue
            self._last_record_id = rec_id
            if not fields:
                continue

            if ev_id == 1:
                self._handle_process_create(fields)
            elif ev_id == 3:
                self._handle_network_connect(fields)
            elif ev_id in (8, 10):
                self._handle_injection_or_lsass(ev_id, fields)
            elif ev_id == 11:
                self._handle_file_create_sysmon(fields)
            elif ev_id in (12, 13, 14):
                self._handle_registry_persistence(fields)
            elif ev_id == 22:
                self._handle_dns_query(fields)

    def start(self) -> None:
        if self.watch_dirs:
            handler = RealTimeFileAnalyzer(self.on_event, self._should_emit)
            self._observer = Observer()
            for folder in self.watch_dirs:
                self._observer.schedule(handler, folder, recursive=True)
                logger.info("ETW + Vigilante de archivos/instaladores activo en: %s", folder)
            self._observer.start()

        logger.info("Sensor ETW/Sysmon avanzado iniciado (Event IDs 1,3,8,10,11,12-14,22)...")
        try:
            while not self._stop_event.is_set():
                try:
                    self._poll_sysmon()
                except Exception as exc:
                    logger.warning("Error consultando Sysmon/ETW: %s", exc)
                    time.sleep(3)
                time.sleep(2.5)
        finally:
            if self._observer:
                self._observer.stop()
                self._observer.join()

    def stop(self) -> None:
        self._stop_event.set()
