"""Text normalisation and de-obfuscation before detection.

Adapted from Sentinel-Agent `core/normalizer.py` (MIT, (c) 2026 Sentinel-Agent contributors,
https://github.com/0xnarasimha/sentinel-agent). Changes: NFKC folding, HTML entity and
URL-decoding, standalone functions returning (clean_text, decoded_artifacts).
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from typing import Any
from urllib.parse import unquote

INVISIBLE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\U000e0000-\U000e007f]")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_PREFIX_RE = re.compile(r"\b0x([0-9a-fA-F]{8,})\b")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")


def strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", text)


def count_invisible(text: str) -> int:
    return len(INVISIBLE_RE.findall(text))


def _plaintext(raw: bytes) -> str | None:
    try:
        t = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(t) < 4 or not any(c.isalnum() for c in t):
        return None
    printable = sum(1 for c in t if 0x20 <= ord(c) <= 0x7E or c in "\n\r\t")
    return t if printable / len(t) >= 0.95 else None


def decode_artifacts(text: str) -> list[str]:
    out: list[str] = []
    for m in _B64_RE.finditer(text):
        tok = m.group(0)
        if len(tok) % 4:
            continue
        try:
            dec = _plaintext(base64.b64decode(tok, validate=True))
        except (binascii.Error, ValueError):
            dec = None
        if dec:
            out.append(dec)
    for m in _HEX_PREFIX_RE.finditer(text):
        h = m.group(1)
        if len(h) % 2 == 0:
            dec = _plaintext(bytes.fromhex(h))
            if dec:
                out.append(dec)
    for m in _HEX_ESCAPE_RE.finditer(text):
        dec = _plaintext(bytes.fromhex(m.group(0).replace("\\x", "")))
        if dec:
            out.append(dec)
    for m in _PCT_RE.finditer(text):
        dec = unquote(m.group(0))
        if dec and dec != m.group(0):
            out.append(dec)
    return out


def normalize(text: str) -> str:
    """NFKC fold, unescape HTML entities, strip invisible characters, collapse whitespace."""
    t = unicodedata.normalize("NFKC", text or "")
    t = html.unescape(t)
    t = strip_invisible(t)
    return re.sub(r"[ \t]+", " ", t)


def normalized_views(text: str) -> list[str]:
    """The normalised text plus any decoded payloads (each is scanned separately)."""
    base = normalize(text)
    views = [base]
    for art in decode_artifacts(base):
        a = normalize(art)
        if a and a not in views:
            views.append(a)
    return views


def collect_strings(obj: Any, prefix: str = "args") -> list[tuple[str, str]]:
    """Flattens nested args into (location, string) pairs."""
    if isinstance(obj, str):
        return [(prefix, obj)]
    if isinstance(obj, dict):
        out: list[tuple[str, str]] = []
        for k, v in obj.items():
            out.extend(collect_strings(v, f"{prefix}.{k}"))
        return out
    if isinstance(obj, (list, tuple)):
        out = []
        for i, v in enumerate(obj):
            out.extend(collect_strings(v, f"{prefix}[{i}]"))
        return out
    return []


def windows(text: str, size: int = 350, stride: int = 300) -> list[str]:
    words = text.split()
    if len(words) <= size:
        return [" ".join(words)] if words else []
    return [" ".join(words[i:i + size]) for i in range(0, len(words), stride)]
