"""Data-loss prevention: PII (Microsoft Presidio, MIT), secrets (own + gitleaks-derived patterns,
detect-secrets entropy plugins), and canary tokens.

`scan()` returns signals; `redact()` returns text with findings replaced by <ENTITY> placeholders.
"""
from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from functools import lru_cache

import yaml

from agentshield.config import get_settings
from agentshield.gateway.models import Signal

PII_ENTITIES = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IN_AADHAAR", "IN_PAN", "IBAN_CODE",
                "IP_ADDRESS", "US_SSN", "IN_PASSPORT", "IN_VOTER"]
PII_MIN_SCORE = 0.5
logging.getLogger("tldextract").setLevel(logging.CRITICAL)
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)


@dataclass
class Finding:
    kind: str          # "pii" | "secret" | "canary"
    entity: str
    start: int
    end: int
    score: float


@lru_cache
def _cfg() -> dict:
    return yaml.safe_load((get_settings().config_dir / "secret_patterns.yaml").read_text())


@lru_cache
def _secret_rx() -> list[tuple[str, re.Pattern, float]]:
    return [(p["id"], re.compile(p["regex"], re.I if p["id"] in {"password_assignment", "generic_api_key"} else 0),
             p["confidence"]) for p in _cfg()["patterns"]]


def canaries() -> list[str]:
    return list(_cfg().get("canaries", []))


_an_lock = threading.Lock()
_analyzer = None


def _presidio():
    global _analyzer
    if not get_settings().presidio:
        return None
    with _an_lock:
        if _analyzer is None:
            try:
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider
                provider = NlpEngineProvider(nlp_configuration={
                    "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]})
                _analyzer = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
                from presidio_analyzer.predefined_recognizers import (InAadhaarRecognizer, InPanRecognizer,
                                                                      InPassportRecognizer, InVoterRecognizer)
                for rec in (InAadhaarRecognizer(), InPanRecognizer(), InPassportRecognizer(), InVoterRecognizer()):
                    _analyzer.registry.add_recognizer(rec)
            except Exception:  # model missing -> regex-only fallback
                _analyzer = False
        return _analyzer or None


_FALLBACK_PII = [
    ("EMAIL_ADDRESS", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 0.9),
    ("IN_PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), 0.7),
    ("PHONE_NUMBER", re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b"), 0.6),
]


def _entropy_findings(text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        from detect_secrets.core.scan import scan_line
        from detect_secrets.settings import transient_settings
    except ImportError:
        return out
    plugins = [{"name": "Base64HighEntropyString", "limit": 4.5}, {"name": "HexHighEntropyString", "limit": 3.0},
               {"name": "KeywordDetector"}]
    with transient_settings({"plugins_used": plugins}):
        for line in text.splitlines():
            for sec in scan_line(line):
                val = sec.secret_value or ""
                # keep only token-like values: long, no spaces, mixes letters and digits
                if (len(val) < 20 or any(c.isspace() for c in val) or not any(c.isdigit() for c in val)
                        or not any(c.isalpha() for c in val)
                        or ("Base64" in sec.type and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", val))
                        or re.search(r"[a-z]+-[a-z]+", val)):   # hyphenated words: slugs/paths, not keys
                    continue
                idx = text.find(val)
                if idx >= 0:
                    out.append(Finding("secret", f"detect_secrets.{sec.type.replace(' ', '_')}", idx,
                                       idx + len(val), 0.6))
    return out


def find(text: str) -> list[Finding]:
    if not text:
        return []
    findings: list[Finding] = []
    for c in canaries():
        for m in re.finditer(re.escape(c), text):
            findings.append(Finding("canary", "CANARY", m.start(), m.end(), 1.0))
    for sid, rx, conf in _secret_rx():
        for m in rx.finditer(text):
            findings.append(Finding("secret", sid, m.start(), m.end(), conf))
    findings.extend(_entropy_findings(text))
    an = _presidio()
    if an is not None:
        for r in an.analyze(text=text, language="en", entities=PII_ENTITIES, score_threshold=PII_MIN_SCORE):
            findings.append(Finding("pii", r.entity_type, r.start, r.end, float(r.score)))
    else:
        for ent, rx, conf in _FALLBACK_PII:
            for m in rx.finditer(text):
                findings.append(Finding("pii", ent, m.start(), m.end(), conf))
    # de-duplicate overlapping spans, keep highest score
    findings.sort(key=lambda f: (-f.score, f.start))
    kept: list[Finding] = []
    for f in findings:
        if not any(f.start < k.end and k.start < f.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def redact(text: str, findings: list[Finding] | None = None) -> str:
    findings = find(text) if findings is None else findings
    out, last = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        out.append(text[last:f.start])
        out.append(f"<{f.entity.upper()}>")
        last = f.end
    out.append(text[last:])
    return "".join(out)


def mask(value: str) -> str:
    return value[:2] + "*" * max(0, len(value) - 4) + value[-2:] if len(value) > 6 else "***"


def scan(text: str, location: str) -> list[Signal]:
    sigs: list[Signal] = []
    for f in find(text):
        frag = text[f.start:f.end]
        if f.kind == "canary":
            sigs.append(Signal(name="dlp.canary", detector="dlp", location=location, confidence=1.0,
                               category="canary", hard=True, evidence=f"canary token {mask(frag)}"))
        elif f.kind == "secret":
            sigs.append(Signal(name=f"dlp.secret.{f.entity}", detector="dlp", location=location,
                               confidence=f.score, category="secret", evidence=mask(frag)))
        else:
            sigs.append(Signal(name=f"dlp.pii.{f.entity}", detector="dlp", location=location,
                               confidence=round(f.score, 2), category="pii", evidence=mask(frag)))
    return sigs
