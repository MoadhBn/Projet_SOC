"""RAG knowledge base: short ATT&CK extracts and response procedures.

Sources are the Markdown files in ``ai-engine/knowledge/`` (``attack/`` and
``response/``). They are indexed in an embedded ChromaDB database (no server)
with Chroma's default embedding model, all-MiniLM-L6-v2, on the processor.

Retrieval for an alert:
1. if the Wazuh rule gives an ATT&CK technique, exact lookup of that technique
   (or of its parent for a sub-technique) and of its response procedure;
2. otherwise, semantic search on the rule description (trusted text only, never
   attacker-written fields): the closest technique, if close enough, and its
   response procedure.

Any error (index missing, Chroma failure) gives no passages: the explanation
still runs without reference material.

Build or rebuild the index:  .venv\\Scripts\\python -m app.knowledge
"""
import os
from dataclasses import dataclass, field
from pathlib import Path

import chromadb
from chromadb.config import Settings

from app.alert import TrimmedAlert

ENGINE_DIR = Path(__file__).resolve().parent.parent
KNOWLEDGE_DIR = ENGINE_DIR / "knowledge"
COLLECTION = "soc_knowledge"
MAX_PASSAGES = 3
# Largest cosine distance accepted by the semantic search. Provisional, from the
# sample alerts: right techniques at 0.40 to 0.52, unrelated alerts at 0.61 or
# more. To calibrate on real lab alerts.
MAX_DISTANCE = 0.60


def chroma_path() -> Path:
    return Path(os.environ.get("SOC_CHROMA_PATH", ENGINE_DIR / "chroma"))


@dataclass(frozen=True)
class Passage:
    id: str
    kind: str  # "technique" or "response"
    name: str
    text: str
    meta: dict = field(default_factory=dict)

    @property
    def document(self) -> str:
        """Text stored in the index and given to the language model."""
        return f"[{self.id}] {self.name}\n{self.text}"


def parse_file(path: Path) -> Passage:
    """A knowledge file: a header between two '---' lines, then the text."""
    _, header, text = path.read_text(encoding="utf-8").split("---\n", 2)
    meta = {}
    for line in header.strip().splitlines():
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip()
    return Passage(id=meta["id"], kind=meta["kind"], name=meta["name"], text=text.strip(), meta=meta)


def load_passages(directory: Path = KNOWLEDGE_DIR) -> list[Passage]:
    return [parse_file(p) for p in sorted(directory.glob("*/*.md"))]


def _client(path: Path):
    # Telemetry off: nothing about the lab leaves the machine (BNF-03).
    return chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))


def build_index(path: Path | None = None, directory: Path = KNOWLEDGE_DIR) -> int:
    """(Re)create the collection from the knowledge files; return the number of passages."""
    client = _client(path or chroma_path())
    if COLLECTION in [c.name for c in client.list_collections()]:
        client.delete_collection(COLLECTION)
    collection = client.create_collection(COLLECTION, configuration={"hnsw": {"space": "cosine"}})
    passages = load_passages(directory)
    collection.add(
        ids=[p.id for p in passages],
        documents=[p.document for p in passages],
        metadatas=[
            {"kind": p.kind, "name": p.name, "response": p.meta.get("response", ""), "use_cases": p.meta.get("use_cases", "")}
            for p in passages
        ],
    )
    return len(passages)


def query_text(alert: TrimmedAlert) -> str:
    """Text used for the semantic search: trusted fields only."""
    return " ".join([alert.rule_description, *alert.rule_groups]).strip()


def retrieve(alert: TrimmedAlert, path: Path | None = None) -> list[str]:
    """Reference passages for an alert (at most MAX_PASSAGES), or [] on any error."""
    try:
        collection = _client(path or chroma_path()).get_collection(COLLECTION)
        found: list[tuple[str, str, str]] = []  # (id, document, response id)

        for technique in alert.mitre_ids:
            for candidate in dict.fromkeys([technique, technique.split(".")[0]]):
                result = collection.get(ids=[candidate], where={"kind": "technique"})
                if result["ids"]:
                    found.append((result["ids"][0], result["documents"][0], result["metadatas"][0]["response"]))
                    break

        if not found and query_text(alert):
            result = collection.query(query_texts=[query_text(alert)], n_results=1, where={"kind": "technique"})
            if result["ids"][0] and result["distances"][0][0] <= MAX_DISTANCE:
                found.append((result["ids"][0][0], result["documents"][0][0], result["metadatas"][0][0]["response"]))

        documents: dict[str, str] = {}
        for passage_id, document, _ in found:
            documents.setdefault(passage_id, document)
        for _, _, response_id in found:
            if response_id and response_id not in documents:
                result = collection.get(ids=[response_id])
                if result["ids"]:
                    documents[response_id] = result["documents"][0]
        return list(documents.values())[:MAX_PASSAGES]
    except Exception:
        return []


if __name__ == "__main__":
    print(f"{build_index()} passages indexed in {chroma_path()}")
