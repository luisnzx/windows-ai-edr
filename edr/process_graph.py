from dataclasses import dataclass, field
from typing import Dict, List, Optional
import psutil


@dataclass
class ProcessNode:
    pid: int
    ppid: int
    name: str
    cmdline: str
    username: str
    connections: List[str] = field(default_factory=list)


class ProcessGraph:
    """
    Construye el árbol de linaje (padre -> hijo) y conexiones de red
    de un proceso para detectar cadenas sospechosas (ej. winword -> cmd -> powershell).
    """

    def snapshot_lineage(self, pid: int, max_depth: int = 5) -> List[ProcessNode]:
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
                    cmdline = " ".join(proc.cmdline()) if proc.cmdline() else name
                    username = proc.username() if hasattr(proc, "username") else "unknown"
                    conns = []
                    try:
                        for c in proc.net_connections(kind="inet"):
                            if c.raddr:
                                conns.append(f"{c.raddr.ip}:{c.raddr.port} ({c.status})")
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass

                lineage.append(
                    ProcessNode(
                        pid=current_pid,
                        ppid=ppid,
                        name=name,
                        cmdline=cmdline,
                        username=username,
                        connections=conns,
                    )
                )
                current_pid = ppid
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break

        lineage.reverse()  # Del ancestro más antiguo al proceso actual
        return lineage

    def format_tree(self, lineage: List[ProcessNode]) -> str:
        if not lineage:
            return "(Árbol no disponible: proceso terminado)"
        lines = []
        for idx, node in enumerate(lineage):
            indent = "  " * idx + ("└─ " if idx > 0 else "")
            net_info = f" | Red: {', '.join(node.connections)}" if node.connections else ""
            lines.append(f"{indent}[PID {node.pid}] {node.name}: {node.cmdline[:180]}{net_info}")
        return "\n".join(lines)
