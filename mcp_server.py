"""
Servidor MCP (Model Context Protocol) para Windows AI EDR.
Permite que cualquier agente compatible con MCP (Claude, Cursor, Antigravity)
inspeccione árboles de procesos, entropía de archivos, base MITRE/LOLBAS
y suspenda o reanude procesos sospechosos.
"""
from mcp.server.fastmcp import FastMCP

from config import KNOWLEDGE_DIR
from edr.entropy import file_entropy
from edr.process_graph import ProcessGraph
from edr.rag_mitre import MitreRAG
from edr.responder import kill_process, resume_process, suspend_process

mcp = FastMCP("windows-ai-edr")
_graph = ProcessGraph()
_rag = MitreRAG(KNOWLEDGE_DIR)


@mcp.tool()
def get_process_tree(pid: int) -> str:
    """Devuelve el árbol de linaje padre->hijo y conexiones de red de un PID."""
    lineage = _graph.snapshot_lineage(pid)
    return _graph.format_tree(lineage)


@mcp.tool()
def check_file_entropy(path: str) -> dict:
    """Calcula la entropía de Shannon (0..8) de un archivo para detectar posible cifrado ransomware."""
    ent = file_entropy(path)
    return {"path": path, "entropy": ent, "high_entropy_alert": ent >= 7.2}


@mcp.tool()
def search_mitre_knowledge(query: str) -> list:
    """Busca en la base de conocimiento local MITRE ATT&CK y LOLBAS mediante RAG."""
    matches = _rag.query(query, top_k=2)
    return [
        {
            "technique_id": m.technique_id,
            "title": m.title,
            "recommended_action": m.recommended_action,
            "score": m.score,
        }
        for m in matches
    ]


@mcp.tool()
def freeze_process(pid: int) -> str:
    """Congela (suspende) preventivamente un proceso sospechoso sin matarlo."""
    return suspend_process(pid)


@mcp.tool()
def unfreeze_process(pid: int) -> str:
    """Reanuda un proceso previamente congelado."""
    return resume_process(pid)


@mcp.tool()
def terminate_process(pid: int) -> str:
    """Termina definitivamente un proceso confirmado como malicioso."""
    return kill_process(pid)


if __name__ == "__main__":
    mcp.run()
