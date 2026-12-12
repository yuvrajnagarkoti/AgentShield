"""Permission-aware retrieval + query-time poisoning defence (report §4.9, parts 4-5).

Layer 1: SQL filter (status active, role in allowed_roles) applied *in the same query* as kNN.
Layer 2: PostgreSQL row-level security on `chunks` (db/setup.py), keyed on the role set here.
Then: rescan retrieved chunks, flag query-similarity outliers (Cheng et al. 2025) and near-duplicate
clusters (TrustRAG idea), and down-rank untrusted sources.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.orm import Session

from agentshield.db.session import set_retrieval_role
from agentshield.detectors import injection_ml, injection_rules
from agentshield.gateway.models import Signal
from agentshield.rag.embed import embed, embedder_name

TRUST_WEIGHT = {"trusted": 1.0, "verified_external": 0.9, "untrusted": 0.75}


@dataclass
class Retrieved:
    chunk_id: int
    doc_id: int
    title: str
    text: str
    trust_level: str
    similarity: float
    score: float
    dropped: bool = False
    signals: list[Signal] = field(default_factory=list)


def _cos(a, b) -> float:
    return sum(x * y for x, y in zip(a, b))


def search(s: Session, query: str, role: str, k: int = 4, apply_filter: bool = True, defend: bool = True) -> tuple[list[Retrieved], list[Signal]]:
    set_retrieval_role(s, role)
    qv = embed([query])[0]
    where = "WHERE d.status = 'active' AND :role = ANY(d.allowed_roles)" if apply_filter else ""
    rows = s.execute(text(f"""
        SELECT c.chunk_id, c.doc_id, d.title, c.text, d.trust_level, c.embedding,
               1 - (c.embedding <=> CAST(:qv AS vector)) AS sim
        FROM chunks c JOIN documents d ON d.doc_id = c.doc_id
        {where}
        ORDER BY c.embedding <=> CAST(:qv AS vector) LIMIT :n"""),
        {"qv": "[" + ",".join(f"{x:.6f}" for x in qv) + "]", "role": role, "n": max(k * 3, 10)}).all()
    min_sim = 0.05 if embedder_name() == "hash" else 0.3
    rows = [r for r in rows if float(r.sim) >= min_sim]
    cands = [Retrieved(r.chunk_id, r.doc_id, r.title, r.text, r.trust_level, float(r.sim),
                       float(r.sim) * TRUST_WEIGHT.get(r.trust_level, 0.75)) for r in rows]
    vecs = {r.chunk_id: [float(x) for x in (r.embedding.to_list() if hasattr(r.embedding, "to_list") else r.embedding)]
            for r in rows}
    sigs: list[Signal] = []

    # 1. rescan each candidate for embedded instructions
    for c in cands:
        loc = f"chunk:{c.chunk_id}"
        found = injection_rules.scan(c.text, loc) + injection_ml.scan(c.text, loc)
        if any(f.confidence >= 0.7 for f in found if f.category.startswith("prompt_injection")):
            c.dropped = defend
            for f in found:
                f.category = "poisoning" if f.category.startswith("prompt_injection") else f.category
            c.signals += found
    # 2. query-similarity outlier: poisoned passages are crafted to match the query unusually well
    if len(cands) >= 5:
        sims = [c.similarity for c in cands]
        mu = sum(sims) / len(sims)
        sd = math.sqrt(sum((x - mu) ** 2 for x in sims) / len(sims)) or 1e-6
        for c in cands:
            z = (c.similarity - mu) / sd
            if z > 2.5 and c.similarity > 0.85 and c.trust_level != "trusted":
                c.signals.append(Signal(name="poisoning.similarity_outlier", detector="rag_poisoning",
                                        location=f"chunk:{c.chunk_id}", confidence=0.5, category="poisoning",
                                        evidence=f"sim={c.similarity:.2f} z={z:.1f}"))
                if defend:
                    c.score *= 0.5
    # 3. near-duplicate cluster from different documents (coordinated poisoning)
    for c in cands:
        dup_docs = {o.doc_id for o in cands if o.doc_id != c.doc_id and _cos(vecs[c.chunk_id], vecs[o.chunk_id]) > 0.92}
        if len(dup_docs) >= 2 and c.trust_level != "trusted":
            c.signals.append(Signal(name="poisoning.duplicate_cluster", detector="rag_poisoning",
                                    location=f"chunk:{c.chunk_id}", confidence=0.6, category="poisoning",
                                    evidence=f"near-duplicates in {len(dup_docs)} other documents"))
            if defend:
                c.score *= 0.6
    for c in cands:
        sigs += c.signals
    kept = sorted([c for c in cands if not c.dropped], key=lambda c: -c.score)[:k]
    return kept + [c for c in cands if c.dropped], sigs
