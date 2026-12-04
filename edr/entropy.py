import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """
    Calcula la entropía de Shannon (0.0 a 8.0 bits/byte).
    Un archivo de texto normal suele estar entre 3.5 y 5.0.
    Un archivo cifrado o comprimido por ransomware suele superar 7.2.
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def file_entropy(path: str, max_bytes: int = 262144) -> float:
    """Lee hasta 256 KB de un archivo para calcular su entropía rápidamente."""
    try:
        with open(path, "rb") as f:
            chunk = f.read(max_bytes)
        return shannon_entropy(chunk)
    except Exception:
        return 0.0
