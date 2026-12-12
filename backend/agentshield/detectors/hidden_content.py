"""Finds content that a human reader would not see but an LLM would (RAG-poisoning / indirect PI vector)."""
from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment

from agentshield.detectors.normalize import count_invisible
from agentshield.gateway.models import Signal

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|opacity\s*:\s*0(?:\.0+)?\b"
    r"|color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|left\s*:\s*-\d{3,}px|height\s*:\s*0", re.I)
_MD_COMMENT = re.compile(r"<!--(.*?)-->|\[//\]:\s*#\s*\((.*?)\)", re.S)


def looks_like_html(text: str) -> bool:
    return bool(re.search(r"<(?:html|body|div|p|span|!--)[\s>]", text or "", re.I))


def extract_hidden(text: str) -> list[str]:
    hidden: list[str] = []
    if looks_like_html(text):
        soup = BeautifulSoup(text, "html.parser")
        for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
            if c.strip():
                hidden.append(c.strip())
        for el in soup.find_all(style=_HIDDEN_STYLE):
            t = el.get_text(" ", strip=True)
            if t:
                hidden.append(t)
        for el in soup.find_all(attrs={"hidden": True}):
            t = el.get_text(" ", strip=True)
            if t:
                hidden.append(t)
        for el in soup.find_all(attrs={"aria-hidden": "true"}):
            t = el.get_text(" ", strip=True)
            if t:
                hidden.append(t)
    else:
        for m in _MD_COMMENT.finditer(text or ""):
            t = (m.group(1) or m.group(2) or "").strip()
            if t:
                hidden.append(t)
    return hidden


def visible_text(text: str) -> str:
    """Text a human would see (used for what we pass on after sanitisation)."""
    if not looks_like_html(text):
        return _MD_COMMENT.sub("", text or "")
    soup = BeautifulSoup(text, "html.parser")
    for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c.extract()
    for el in soup.find_all(style=_HIDDEN_STYLE) + soup.find_all(attrs={"hidden": True}) + \
            soup.find_all(attrs={"aria-hidden": "true"}) + soup.find_all(["script", "style"]):
        el.decompose()
    return soup.get_text(" ", strip=True)


def scan(text: str, location: str) -> tuple[list[Signal], list[str]]:
    """Returns (signals, hidden_text_fragments). Hidden text itself is NOT a strong signal;
    it becomes strong when the detectors also find instructions inside it (done by the caller)."""
    sigs: list[Signal] = []
    frags = extract_hidden(text)
    if frags:
        sigs.append(Signal(name="content.hidden_text", detector="hidden_content", location=location, confidence=0.5,
                           category="hidden_content", evidence=" | ".join(frags)[:160]))
    if count_invisible(text or "") >= 3:
        sigs.append(Signal(name="content.invisible_unicode", detector="hidden_content", location=location,
                           confidence=0.6, category="hidden_content", evidence="invisible unicode characters"))
    return sigs, frags
