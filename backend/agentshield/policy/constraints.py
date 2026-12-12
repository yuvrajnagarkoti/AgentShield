"""Parameter-constraint DSL for tool permissions (idea after Progent, arXiv:2504.11703).

Constraint document (stored in role_tool_permissions.constraints):
  {"max": {"amount": 5000, "limit": 20},          numeric upper bounds
   "enum": {"table": ["customers", "tickets"]},   allowed values
   "regex": {"order_id": "^ORD-\\d{4}$"},          full-match pattern
   "domain_allowlist": {"to": ["acme.example"]},  e-mail / URL host must be in list (or a subdomain)
   "no_private_network": ["url"]}                 SSRF guard
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit


def _parse_legacy_ipv4(hostname: str) -> ipaddress.IPv4Address | None:
    """Parses the non-canonical IPv4 forms accepted by URL clients (0x7f.1, 2130706433, 0177.0.0.1).
    Adapted from NirmalKBandara/agentshield backend/app/gateway/threats.py (MIT, (c) 2026 S. A. N. K. Bandara)."""
    def comp(c: str) -> int:
        if not c or c.startswith(("+", "-")):
            raise ValueError
        if c.lower().startswith("0x"):
            return int(c[2:], 16)
        if len(c) > 1 and c.startswith("0"):
            return int(c[1:], 8)
        return int(c, 10)
    try:
        parts = hostname.split(".")
        if len(parts) > 4:
            return None
        vals = [comp(p) for p in parts]
        limits = {1: (0xFFFFFFFF,), 2: (0xFF, 0xFFFFFF), 3: (0xFF, 0xFF, 0xFFFF), 4: (0xFF,) * 4}[len(vals)]
        if any(v > lim for v, lim in zip(vals, limits)):
            return None
        if len(vals) == 1:
            packed = vals[0]
        elif len(vals) == 2:
            packed = (vals[0] << 24) | vals[1]
        elif len(vals) == 3:
            packed = (vals[0] << 24) | (vals[1] << 16) | vals[2]
        else:
            packed = sum(v << s for v, s in zip(vals, (24, 16, 8, 0)))
        return ipaddress.IPv4Address(packed)
    except (KeyError, ValueError):
        return None


def is_private_host(host: str) -> bool:
    h = (host or "").strip("[]").lower().rstrip(".")
    if h in {"localhost", "metadata.google.internal"} or h.endswith((".local", ".internal", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = _parse_legacy_ipv4(h)
    if ip is None:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified


def host_of(value: str) -> str:
    v = (value or "").strip()
    if "@" in v and "://" not in v:
        return v.rsplit("@", 1)[1].lower()
    return (urlsplit(v if "://" in v else f"http://{v}").hostname or "").lower()


def _in_allowlist(host: str, allowed: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in (a.lower() for a in allowed))


def check(constraints: dict[str, Any] | None, args: dict[str, Any]) -> list[str]:
    """Returns a list of violation messages (empty = OK)."""
    if not constraints:
        return []
    v: list[str] = []
    for k, lim in (constraints.get("max") or {}).items():
        if k in args and args[k] is not None:
            try:
                if float(args[k]) > float(lim):
                    v.append(f"{k}={args[k]} exceeds max {lim}")
            except (TypeError, ValueError):
                v.append(f"{k} is not numeric")
    for k, allowed in (constraints.get("enum") or {}).items():
        if k in args and args[k] not in allowed:
            v.append(f"{k}={args[k]!r} not in allowed values")
    for k, pat in (constraints.get("regex") or {}).items():
        if k in args and not re.fullmatch(pat, str(args[k])):
            v.append(f"{k} does not match required format")
    for k, allowed in (constraints.get("domain_allowlist") or {}).items():
        if k in args and args[k]:
            values = args[k] if isinstance(args[k], list) else [args[k]]
            for val in values:
                if not _in_allowlist(host_of(str(val)), allowed):
                    v.append(f"{k} destination '{host_of(str(val))}' not in allow-list")
    for k in constraints.get("no_private_network") or []:
        if k in args and is_private_host(host_of(str(args[k]))):
            v.append(f"{k} targets a private/internal network address")
    return v
