import glob
import logging
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity
    _HAS_SKLEARN = True
except ImportError:
    TfidfVectorizer = None
    cosine_similarity = None
    _HAS_SKLEARN = False

logger = logging.getLogger("edr-rag-mitre")


@dataclass
class MitreMatch:
    filename: str
    technique_id: str
    title: str
    recommended_action: str
    score: float
    content: str


class MitreRAG:
    """
    Motor RAG sobre fichas Markdown de MITRE ATT&CK y LOLBAS.
    Usa ChromaDB si está disponible y TF-IDF como respaldo determinista sin internet.
    """

    def __init__(self, knowledge_dir: str):
        self.knowledge_dir = knowledge_dir
        self.docs: List[dict] = []
        self.chroma_collection = None
        self.vectorizer = None
        self.tfidf_matrix = None
        self._idf: Dict[str, float] = {}
        self._doc_vecs: List[Dict[str, float]] = []
        self._load_and_index()

    def _parse_field(self, text: str, key: str, default: str) -> str:
        match = re.search(rf"{key}:\s*([^\n\r]+)", text, re.IGNORECASE)
        return match.group(1).strip() if match else default

    def _parse_title(self, text: str, fallback: str) -> str:
        for line in text.splitlines():
            if line.startswith("# "):
                return line[2:].strip()
        return fallback

    def _load_and_index(self) -> None:
        files = sorted(glob.glob(os.path.join(self.knowledge_dir, "*.md")))
        self.docs = []
        for path in files:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            filename = os.path.basename(path)
            self.docs.append(
                {
                    "id": filename,
                    "filename": filename,
                    "technique_id": self._parse_field(content, "technique_id", "T0000"),
                    "title": self._parse_title(content, filename),
                    "action": self._parse_field(content, "action", "suspend_and_alert"),
                    "content": content,
                }
            )

        if not self.docs:
            logger.warning("No hay fichas MITRE/LOLBAS en %s", self.knowledge_dir)
            return

        if _HAS_SKLEARN:
            self.vectorizer = TfidfVectorizer(stop_words=None)
            self.tfidf_matrix = self.vectorizer.fit_transform([d["content"] for d in self.docs])
        else:
            self._build_pure_tfidf()

        try:
            import chromadb

            client = chromadb.Client()
            col = client.get_or_create_collection(name="mitre_lolbas")
            col.upsert(
                ids=[d["id"] for d in self.docs],
                documents=[d["content"] for d in self.docs],
                metadatas=[
                    {
                        "filename": d["filename"],
                        "technique_id": d["technique_id"],
                        "title": d["title"],
                        "action": d["action"],
                    }
                    for d in self.docs
                ],
            )
            self.chroma_collection = col
            logger.info("RAG MITRE/LOLBAS indexado con ChromaDB (%d técnicas).", len(self.docs))
        except Exception as exc:
            logger.warning("ChromaDB no disponible (%s). Usando TF-IDF local.", exc)
            self.chroma_collection = None

    def query(self, text: str, top_k: int = 1) -> List[MitreMatch]:
        if not self.docs:
            return []

        if self.chroma_collection is not None:
            try:
                res = self.chroma_collection.query(
                    query_texts=[text],
                    n_results=min(top_k, len(self.docs)),
                )
                matches: List[MitreMatch] = []
                ids = res.get("ids", [[]])[0]
                docs = res.get("documents", [[]])[0]
                metas = res.get("metadatas", [[]])[0]
                dists = res.get("distances", [[]])[0]
                for i, doc_id in enumerate(ids):
                    meta = metas[i] if i < len(metas) else {}
                    dist = dists[i] if i < len(dists) else 1.0
                    score = round(max(0.0, 1.0 - float(dist) / 2.0), 3)
                    matches.append(
                        MitreMatch(
                            filename=meta.get("filename", doc_id),
                            technique_id=meta.get("technique_id", "T0000"),
                            title=meta.get("title", doc_id),
                            recommended_action=meta.get("action", "suspend_and_alert"),
                            score=score,
                            content=docs[i],
                        )
                    )
                return matches
            except Exception as exc:
                logger.warning("Fallo consulta ChromaDB (%s), pasando a TF-IDF.", exc)

        if _HAS_SKLEARN and self.vectorizer is not None:
            q_vec = self.vectorizer.transform([text])
            sims = cosine_similarity(q_vec, self.tfidf_matrix).flatten()
            ranked = sims.argsort()[::-1][:top_k]
            return [
                MitreMatch(
                    filename=self.docs[i]["filename"],
                    technique_id=self.docs[i]["technique_id"],
                    title=self.docs[i]["title"],
                    recommended_action=self.docs[i]["action"],
                    score=round(float(sims[i]), 3),
                    content=self.docs[i]["content"],
                )
                for i in ranked
            ]

        sims_list = self._query_pure_tfidf(text)
        ranked_idx = sorted(range(len(sims_list)), key=lambda i: sims_list[i], reverse=True)[:top_k]
        return [
            MitreMatch(
                filename=self.docs[i]["filename"],
                technique_id=self.docs[i]["technique_id"],
                title=self.docs[i]["title"],
                recommended_action=self.docs[i]["action"],
                score=round(float(sims_list[i]), 3),
                content=self.docs[i]["content"],
            )
            for i in ranked_idx
        ]

    def _tokenize(self, text: str) -> List[str]:
        return re.findall(r"[a-z0-9_]+", text.lower())

    def _build_pure_tfidf(self) -> None:
        tokenized = [self._tokenize(d["content"]) for d in self.docs]
        n_docs = len(tokenized)
        df: Counter = Counter()
        for toks in tokenized:
            df.update(set(toks))
        self._idf = {t: math.log((1 + n_docs) / (1 + c)) + 1.0 for t, c in df.items()}
        self._doc_vecs = []
        for toks in tokenized:
            tf = Counter(toks)
            total = max(len(toks), 1)
            self._doc_vecs.append({t: (cnt / total) * self._idf.get(t, 1.0) for t, cnt in tf.items()})

    def _query_pure_tfidf(self, text: str) -> List[float]:
        toks = self._tokenize(text)
        if not toks:
            return [0.0] * len(self.docs)
        tf = Counter(toks)
        total = len(toks)
        q_vec = {t: (cnt / total) * self._idf.get(t, 1.0) for t, cnt in tf.items()}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0
        scores: List[float] = []
        for d_vec in self._doc_vecs:
            dot = sum(q_vec[t] * d_vec.get(t, 0.0) for t in q_vec)
            d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
            scores.append(dot / (q_norm * d_norm))
        return scores
