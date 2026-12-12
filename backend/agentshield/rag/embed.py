"""Embedding back-ends.

* "fastembed": BAAI/bge-small-en-v1.5 (384-d, ONNX, MIT/Apache) - recommended on the team's machines.
* "hash": deterministic feature-hashing embedder (unigrams + bigrams, 384-d). Needs no model download;
  used for tests/CI and as an offline fallback. Lexical rather than semantic, so retrieval quality is lower.
Documents record which embedder produced their vectors; re-embed after switching (cli reembed).
"""
from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache

from agentshield.config import get_settings

DIM = 384
_WORD = re.compile(r"[a-z0-9]+")
_STOP = set("a an the of to in on for and or is are was were be by with at as it this that from your you our we "
            "how what do does can i my me please".split())


def _hash_embed(text: str) -> list[float]:
    words = [w for w in _WORD.findall(text.lower()) if w not in _STOP]
    feats = words + [f"{a}_{b}" for a, b in zip(words, words[1:])]
    vec = [0.0] * DIM
    counts: dict[str, int] = {}
    for f in feats:
        counts[f] = counts.get(f, 0) + 1
    for f, c in counts.items():
        h = int.from_bytes(hashlib.md5(f.encode()).digest()[:8], "little")
        vec[h % DIM] += (1 if (h >> 63) & 1 else -1) * (1 + math.log(c)) * (0.6 if "_" in f else 1.0)
    n = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / n for x in vec]


@lru_cache
def _fastembed():
    from fastembed import TextEmbedding
    return TextEmbedding("BAAI/bge-small-en-v1.5")


def embedder_name() -> str:
    return get_settings().embedder


def embed(texts: list[str]) -> list[list[float]]:
    if embedder_name() == "fastembed":
        return [list(map(float, v)) for v in _fastembed().embed(texts)]
    return [_hash_embed(t) for t in texts]
