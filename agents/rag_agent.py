"""
rag_agent.py - RAG Knowledge Agent.

Job: given a question (or an investigation result), find the most relevant
playbooks and past incidents BY MEANING, not by exact keywords.
For example "attacker guessed passwords on many accounts" finds the
"password spray" incident even though the words are different.

Run from the SentinelAI folder (after build_knowledge_base):
    python -m agents.rag_agent "attacker guessed passwords then uploaded a big file"
"""
import sys
from pathlib import Path

import chromadb

CHROMA_DIR = Path(__file__).resolve().parent.parent / "database" / "chroma"
MODEL_NAME = "all-MiniLM-L6-v2"      # small, fast, free, runs on a normal laptop
COLLECTION = "sentinel_knowledge"
_model = None


def embed(texts):
    """Turn texts into meaning-vectors (lists of numbers)."""
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer   # slow import, so done lazily
        _model = SentenceTransformer(MODEL_NAME)
    return _model.encode(list(texts), normalize_embeddings=True).tolist()


def get_collection(reset=False):
    client = chromadb.PersistentClient(path=str(CHROMA_DIR))
    if reset:
        try:
            client.delete_collection(COLLECTION)
        except Exception:
            pass
    return client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})


def retrieve(query, k=3, kind=None):
    """Top-k most similar documents. kind = 'playbook', 'incident' or None for both."""
    res = get_collection().query(
        query_embeddings=embed([query]), n_results=k,
        where={"kind": kind} if kind else None,
    )
    return [{"id": i, "title": m["title"], "kind": m["kind"],
             "similarity": round(1 - d, 3), "text": doc}
            for i, m, d, doc in zip(res["ids"][0], res["metadatas"][0],
                                    res["distances"][0], res["documents"][0])]


def query_from_investigation(result):
    """Build a search question from what the other agents found."""
    risk = result["risk"]
    factors = ", ".join(sorted({r["factor"].replace("_", " ") for r in risk["reasons"]}))
    threats = ", ".join(t.get("category", t["verdict"]) for t in result["threat_intel"])
    return (f"{risk['classification'].replace('_', ' ')}. Severity {risk['severity']}. "
            f"Signals: {factors or 'none'}. Threat intel: {threats or 'none'}.")


def knowledge_for_investigation(result, k_playbooks=2, k_incidents=2):
    q = query_from_investigation(result)
    return {"query": q,
            "playbooks": retrieve(q, k_playbooks, "playbook"),
            "similar_incidents": retrieve(q, k_incidents, "incident")}


if __name__ == "__main__":
    question = " ".join(sys.argv[1:]) or "attacker guessed passwords then uploaded a big file"
    print(f"Question: {question}\n")
    for r in retrieve(question, k=4):
        print(f"  {r['id']:<13} {r['kind']:<9} similarity {r['similarity']:.2f}  {r['title']}")