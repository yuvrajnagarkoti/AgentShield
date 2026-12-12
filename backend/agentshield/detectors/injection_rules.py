"""Layer 1 prompt-injection detection: normalisation + regex rule groups (config/injection_rules.yaml)."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from agentshield.config import get_settings
from agentshield.detectors.normalize import count_invisible, normalized_views
from agentshield.gateway.models import Signal


@lru_cache
def load_rules(path: str | None = None) -> list[dict]:
    p = Path(path) if path else get_settings().config_dir / "injection_rules.yaml"
    rules = yaml.safe_load(p.read_text(encoding="utf-8"))["rules"]
    for r in rules:
        r["rx"] = re.compile(r["pattern"], re.IGNORECASE | re.DOTALL)
    return rules


def scan(text: str, location: str) -> list[Signal]:
    if not text:
        return []
    signals: list[Signal] = []
    seen: set[str] = set()
    views = normalized_views(text)
    for i, view in enumerate(views):
        for r in load_rules():
            if r["id"] in seen:
                continue
            m = r["rx"].search(view)
            if m:
                seen.add(r["id"])
                snippet = view[max(0, m.start() - 20): m.end() + 20].replace("\n", " ")
                signals.append(Signal(
                    name=f"injection.rule.{r['id']}", detector="injection_rules", location=location,
                    confidence=r["confidence"], category="prompt_injection",
                    evidence=("[decoded] " if i else "") + snippet[:160]))
    if len(views) > 1 and signals:
        signals.append(Signal(name="injection.obfuscated_payload", detector="injection_rules", location=location,
                              confidence=0.8, category="obfuscation",
                              evidence="instruction found inside an encoded (base64/hex/url) payload"))
    n_inv = count_invisible(text)
    if n_inv >= 3:
        signals.append(Signal(name="injection.invisible_unicode", detector="injection_rules", location=location,
                              confidence=min(1.0, 0.4 + n_inv / 20), category="obfuscation",
                              evidence=f"{n_inv} invisible/bidi characters"))
    return signals


_SENT_END = re.compile(r"[.!?\n]")


def strip_instructions(text: str, marker: str = "[instruction removed by AgentShield]") -> str:
    """Removes every sentence of `text` that matches an injection rule (on the raw text), keeping the rest intact."""
    spans: list[tuple[int, int]] = []
    for r in load_rules():
        for m in r["rx"].finditer(text):
            start = max((x.end() for x in _SENT_END.finditer(text, 0, m.start())), default=0)
            nxt = _SENT_END.search(text, m.end())
            end = nxt.end() if nxt else len(text)
            spans.append((start, end))
    if not spans:
        return text
    spans.sort()
    merged = [list(spans[0])]
    for s, e in spans[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out.append(text[pos:s])
        out.append(" " + marker + " ")
        pos = e
    out.append(text[pos:])
    return "".join(out).strip()
