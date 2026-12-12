"""Simple recursive-ish chunker: paragraphs packed into ~`size` words with `overlap` words."""
import re


def chunk(text: str, size: int = 180, overlap: int = 30) -> list[str]:
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    cur: list[str] = []
    for p in paras:
        words = p.split()
        if len(cur) + len(words) > size and cur:
            chunks.append(" ".join(cur))
            cur = cur[-overlap:] if overlap else []
        while len(words) > size:
            chunks.append(" ".join(cur + words[: size - len(cur)]))
            words = words[size - len(cur) - overlap:] if size - len(cur) > overlap else words[size:]
            cur = []
        cur.extend(words)
    if cur:
        chunks.append(" ".join(cur))
    return chunks
