from dataclasses import dataclass, field
import os
from typing import List, Optional
import psutil


def _infer_app_origin(exe_path: str, name: str) -> str:
    if not exe_path:
        return name
    norm = exe_path.replace("/", "\\")
    lower = norm.lower()

    if "\\windows\\system32\\" in lower or "\\windows\\syswow64\\" in lower:
        return f"Sistema Windows ({name})"
    if "\\windows\\" in lower:
        return f"Windows ({name})"

    for marker in ("\\program files\\", "\\program files (x86)\\", "\\appdata\\local\\programs\\"):
        if marker in lower:
            after = norm[lower.index(marker) + len(marker):]
            parts = [p for p in after.split("\\") if p]
            if parts:
                return f"{parts[0]} ({name})"

    for folder_tag in ("\\downloads\\", "\\temp\\", "\\users\\public\\", "\\programdata\\"):
        if folder_tag in lower:
            tag = folder_tag.strip("\\").split("\\")[-1].capitalize()
            return f"{tag} ({name})"

    # Carpeta padre inmediata (ej. APPS\SnapAudit\... -> SnapAudit)
    parts = [p for p in norm.split("\\") if p]
    if "node_modules" in [p.lower() for p in parts]:
        idx = [p.lower() for p in parts].index("node_modules")
        if idx > 0:
            return f"{parts[idx - 1]} ({name})"
    if len(parts) >= 2:
        return f"{parts[-2]} ({name})"
    return name


@dataclass
class ProcessNode:
    pid: int
    ppid: int
    name: str
    exe_path: str
    origin_app: str
    cmdline: str
    username: str
    connections: List[str] = field(default_factory=list)


class ProcessGraph:
    """
    Construye el árbol de linaje (padre -> hijo), origen de aplicación y conexiones de red
    de un proceso para saber exactamente de qué app viene cada ejecución.
    """

    def snapshot_lineage(self, pid: int, max_depth: int = 6) -> List[ProcessNode]:
        lineage: List[ProcessNode] = []
        visited = set()
        current_pid: Optional[int] = pid

        for _ in range(max_depth):
            if current_pid is None or current_pid <= 0 or current_pid in visited:
                break
            visited.add(current_pid)
            try:
                proc = psutil.Process(current_pid)
                with proc.oneshot():
                    name = proc.name()
                    ppid = proc.ppid()
                    try:
                        exe_path = proc.exe() or ""
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        exe_path = ""
                    cmdline = " ".join(proc.cmdline()) if proc.cmdline() else (exe_path or name)
                    username = proc.username() if hasattr(proc, "username") else "unknown"
                    conns = []
                    try:
                        for c in proc.net_connections(kind="inet"):
                            if c.raddr:
                                conns.append(f"{c.raddr.ip}:{c.raddr.port} ({c.status})")
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass

                origin_app = _infer_app_origin(exe_path, name)
                lineage.append(
                    ProcessNode(
                        pid=current_pid,
                        ppid=ppid,
                        name=name,
                        exe_path=exe_path,
                        origin_app=origin_app,
                        cmdline=cmdline,
                        username=username,
                        connections=conns,
                    )
                )
                current_pid = ppid
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break

        lineage.reverse()
        return lineage

    def infer_root_origin(self, lineage: List[ProcessNode], fallback_name: str, fallback_cmd: str = "") -> str:
        if not lineage:
            if fallback_cmd and os.path.isabs(fallback_cmd):
                return _infer_app_origin(fallback_cmd, fallback_name)
            return fallback_name
        generic_shells = {"explorer.exe", "services.exe", "wininit.exe", "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe"}
        for node in lineage:
            if node.name.lower() not in generic_shells:
                loc = os.path.dirname(node.exe_path) if node.exe_path else ""
                return f"{node.origin_app}" + (f" [{loc}]" if loc else "")
        last = lineage[-1]
        return last.origin_app

    def format_tree(self, lineage: List[ProcessNode]) -> str:
        if not lineage:
            return "(Árbol no disponible: proceso terminado)"
        lines = []
        for idx, node in enumerate(lineage):
            indent = "  " * idx + ("└─ " if idx > 0 else "")
            net_info = f" | Red: {', '.join(node.connections)}" if node.connections else ""
            path_info = f" | Origen: {node.origin_app}" if node.origin_app else ""
            lines.append(f"{indent}[PID {node.pid}] {node.name}{path_info}: {node.cmdline[:180]}{net_info}")
        return "\n".join(lines)
