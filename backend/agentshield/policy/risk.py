"""Risk engine: combines detector signals into a 0-100 score and an ALLOW / REVIEW / BLOCK decision."""
from __future__ import annotations

import hashlib
from functools import lru_cache

import yaml

from agentshield.config import get_settings
from agentshield.gateway.models import Decision, Signal


@lru_cache
def load_config() -> dict:
    raw = (get_settings().config_dir / "risk.yaml").read_bytes()
    cfg = yaml.safe_load(raw)
    cfg["version"] = "risk-" + hashlib.sha256(raw).hexdigest()[:10]
    return cfg


def decide(signals: list[Signal], risk_class: str = "medium", cfg: dict | None = None) -> Decision:
    cfg = cfg or load_config()
    base = cfg["base_points"]
    hard_cats = set(cfg["hard_categories"])
    hard = [s for s in signals if s.hard or s.category in hard_cats]

    best: dict[str, Signal] = {}
    for s in signals:
        if s.category in base and (s.category not in best or s.confidence > best[s.category].confidence):
            best[s.category] = s
    subtotal = 0.0
    for cat, s in best.items():
        s.points = round(base[cat] * s.confidence, 1)
        subtotal += s.points
    mult = cfg["tool_multiplier"].get(risk_class, 1.0)
    score = int(round(min(100.0, subtotal * mult)))

    reasons: list[str] = []
    if hard:
        outcome = "BLOCK"
        score = 100
        reasons = [f"hard rule: {s.name}" for s in hard]
    elif score >= cfg["thresholds"]["block"]:
        outcome = "BLOCK"
    elif score >= cfg["thresholds"]["review"]:
        outcome = "REVIEW"
    else:
        outcome = "ALLOW"
    if not hard:
        reasons = [f"{s.name} (+{s.points})" for s in sorted(best.values(), key=lambda x: -x.points)]
        if best:
            reasons.append(f"tool risk class '{risk_class}' x{mult} -> score {score}")
    return Decision(outcome=outcome, score=score, signals=signals, reasons=reasons, policy_version=cfg["version"])
