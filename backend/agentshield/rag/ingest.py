"""Document ingestion with RAG-poisoning protection (report §4.9, parts 1-3):
source allow-list -> trust level -> SHA-256 -> hidden-content + injection scan -> quarantine or chunk+embed.
Runs through the owner connection (the app role cannot write chunks)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from agentshield.audit import chain
from agentshield.db.models import Chunk, Document, Source
from agentshield.detectors import hidden_content, injection_ml, injection_rules
from agentshield.rag.chunk import chunk
from agentshield.rag.embed import embed, embedder_name

QUARANTINE_CONFIDENCE = 0.7


@dataclass
class IngestResult:
    doc_id: int | None
    status: str
    signals: list[dict] = field(default_factory=list)
    chunks: int = 0


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def scan_document(content: str) -> tuple[list, str]:
    """Returns (signals, verdict) where verdict is 'clean' or 'quarantine'."""
    sigs, hidden = hidden_content.scan(content, "document")
    sigs += injection_rules.scan(content, "document")
    sigs += injection_ml.scan(content, "document")
    for frag in hidden:
        inner = injection_rules.scan(frag, "document.hidden") + injection_ml.scan(frag, "document.hidden")
        for s in inner:
            s.confidence = min(1.0, s.confidence + 0.1)   # instructions inside hidden text are worse
        sigs += inner
    injection_hits = [s for s in sigs if s.category.startswith("prompt_injection") or s.category == "obfuscation"]
    flagged = any(s.confidence >= QUARANTINE_CONFIDENCE for s in injection_hits)
    return sigs, ("quarantine" if flagged else "clean")


def _store_chunks(s: Session, doc: Document) -> int:
    s.execute(delete(Chunk).where(Chunk.doc_id == doc.doc_id))
    pieces = chunk(hidden_content.visible_text(doc.content))
    vecs = embed([f"{doc.title}. {p}" for p in pieces]) if pieces else []
    for i, (t, v) in enumerate(zip(pieces, vecs)):
        s.add(Chunk(doc_id=doc.doc_id, chunk_index=i, text=t, chunk_hash=sha256(t), embedding=v))
    doc.embedder = embedder_name()
    return len(pieces)


def ingest(s: Session, *, title: str, content: str, source_name: str, allowed_roles: list[str],
           trust_level: str | None = None, actor: str = "system", enforce: bool = True) -> IngestResult:
    src = s.execute(select(Source).where(Source.name == source_name)).scalar_one_or_none()
    if src is None or not src.allowlisted:
        chain.append(s, "document.rejected", {"title": title, "source": source_name, "reason": "source not allow-listed",
                                              "actor": actor})
        return IngestResult(None, "rejected")
    trust = trust_level or src.default_trust
    sigs, verdict = scan_document(content)
    status = "quarantined" if verdict == "quarantine" and enforce else "active"
    doc = Document(source_id=src.source_id, title=title, trust_level=trust, allowed_roles=allowed_roles,
                   content=content, content_hash=sha256(content), status=status,
                   scan_summary={"verdict": verdict, "signals": [x.model_dump() for x in sigs]})
    s.add(doc)
    s.flush()
    n = _store_chunks(s, doc) if status == "active" else 0
    chain.append(s, f"document.{'quarantined' if status == 'quarantined' else 'ingested'}",
                 {"doc_id": doc.doc_id, "title": title, "source": source_name, "trust": trust,
                  "allowed_roles": allowed_roles, "hash": doc.content_hash, "chunks": n, "actor": actor,
                  "signals": [x.name for x in sigs]})
    return IngestResult(doc.doc_id, status, [x.model_dump() for x in sigs], n)


def release(s: Session, doc_id: int, actor: str) -> int:
    """Admin releases a quarantined document after review."""
    doc = s.get(Document, doc_id)
    doc.status = "active"
    n = _store_chunks(s, doc)
    chain.append(s, "document.released", {"doc_id": doc_id, "actor": actor, "chunks": n})
    return n


def reject(s: Session, doc_id: int, actor: str) -> None:
    doc = s.get(Document, doc_id)
    doc.status = "rejected"
    s.execute(delete(Chunk).where(Chunk.doc_id == doc_id))
    chain.append(s, "document.rejected", {"doc_id": doc_id, "actor": actor})


def verify_integrity(s: Session) -> list[int]:
    """Re-hashes every document and its chunks; mismatches -> needs_review (report §4.9 part 2)."""
    bad: list[int] = []
    for doc in s.execute(select(Document).where(Document.status == "active")).scalars():
        ok = sha256(doc.content) == doc.content_hash
        if ok:
            for c in s.execute(select(Chunk).where(Chunk.doc_id == doc.doc_id)).scalars():
                if sha256(c.text) != c.chunk_hash:
                    ok = False
                    break
        if not ok:
            doc.status = "needs_review"
            bad.append(doc.doc_id)
            chain.append(s, "document.integrity_failed", {"doc_id": doc.doc_id, "title": doc.title})
    return bad
