"""Session-level taint tracking (information-flow control, idea after FIDES / CaMeL).

Labels kept on the chat session:
  untrusted:    sources of third-party text the agent has read (web, tickets, untrusted docs)
  injected:     sources where an instruction was detected in tool output
  confidential: the agent has read customer / HR / financial records
A later exfiltration-capable call is scored higher when these labels are present.
"""
from __future__ import annotations

from agentshield.gateway.models import Provenance, Signal

ORG_DOMAINS = ("acme.example",)


def empty() -> dict:
    return {"untrusted": [], "injected": [], "confidential": False}


def update(taint: dict, provenance: list[Provenance], *, confidential: bool, injected: bool) -> dict:
    t = {**empty(), **(taint or {})}
    for p in provenance:
        if p.trust_level != "trusted" and p.source not in t["untrusted"]:
            t["untrusted"] = (t["untrusted"] + [p.source])[-20:]
        if injected and p.source not in t["injected"]:
            t["injected"] = (t["injected"] + [p.source])[-20:]
    if confidential:
        t["confidential"] = True
    return t


def _external(dest: str) -> bool:
    host = dest.rsplit("@", 1)[-1].lower().strip()
    return not any(host == d or host.endswith("." + d) for d in ORG_DOMAINS)


def _payload_has_sensitive(args: dict) -> bool:
    from agentshield.detectors import dlp
    for k, v in args.items():
        if k in ("to", "url") or not isinstance(v, str):
            continue
        if dlp.find(v):
            return True
    return False


def signals(taint: dict, tool_name: str, exfil_capable: bool, args: dict, risk_class: str = "low") -> list[Signal]:
    """Sinks are exfiltration-capable tools and any high/critical-risk action (refunds, HR reads)."""
    t = {**empty(), **(taint or {})}
    out: list[Signal] = []
    if not (exfil_capable or risk_class in ("high", "critical")):
        return out
    dest = str(args.get("to") or args.get("url") or "")
    if t["injected"]:
        out.append(Signal(name="taint.injected_to_sink", detector="taint", location="session", confidence=1.0,
                          category="taint_exfil",
                          evidence=f"instruction-bearing content from {t['injected'][-1]} read earlier"))
    elif t["untrusted"]:
        out.append(Signal(name="taint.untrusted_to_sink", detector="taint", location="session", confidence=0.6,
                          category="untrusted_source", evidence=f"untrusted content from {t['untrusted'][-1]}"))
    if exfil_capable and t["confidential"] and dest and _external(dest):
        # strong signal when the outbound payload itself carries PII/secrets; weaker when it does not
        sensitive = _payload_has_sensitive(args)
        out.append(Signal(name="taint.confidential_to_external", detector="taint", location="args.to",
                          confidence=0.9 if sensitive else 0.4, category="taint_exfil",
                          evidence=f"confidential data read in session; destination {dest.rsplit('@', 1)[-1]}"
                                   + ("; payload contains sensitive data" if sensitive else "")))
    return out
