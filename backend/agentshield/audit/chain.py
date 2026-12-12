"""Tamper-evident, hash-chained audit log (PostgreSQL).

Design adapted from Sentinel-Agent `audit/log.py` (MIT, (c) 2026 Sentinel-Agent
contributors, https://github.com/0xnarasimha/sentinel-agent): entry_hash =
SHA-256(prev_hash | event_id | ts | event_type | canonical_payload).
Changes: PostgreSQL instead of SQLite, transaction-scoped advisory lock instead of
BEGIN IMMEDIATE, canonical JSON, immutability trigger + restricted DB role (db/setup.py).
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from agentshield.db.models import AuditEvent

GENESIS = "0" * 64
_LOCK_KEY = 7_240_001  # arbitrary constant for pg_advisory_xact_lock


def canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_hash(prev_hash: str, event_id: str, ts: str, event_type: str, payload_json: str) -> str:
    raw = "|".join([prev_hash, event_id, ts, event_type, payload_json])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append(s: Session, event_type: str, payload: dict[str, Any], request_id: str | None = None) -> AuditEvent:
    """Appends one event. Must be called inside the caller's transaction."""
    s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    prev = s.execute(select(AuditEvent.entry_hash).order_by(AuditEvent.seq.desc()).limit(1)).scalar()
    prev_hash = prev or GENESIS
    event_id = str(uuid.uuid4())
    ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    payload_json = canonical(payload)
    row = AuditEvent(event_id=uuid.UUID(event_id), ts=ts, event_type=event_type, request_id=request_id,
                     payload=json.loads(payload_json), prev_hash=prev_hash,
                     entry_hash=compute_hash(prev_hash, event_id, ts, event_type, payload_json))
    s.add(row)
    s.flush()
    return row


def verify(s: Session) -> dict[str, Any]:
    """Recomputes the whole chain. Returns {'ok': bool, 'checked': n, 'first_bad_seq': seq|None, 'reason': str}."""
    prev_hash = GENESIS
    n = 0
    for ev in s.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
        n += 1
        if ev.prev_hash != prev_hash:
            return {"ok": False, "checked": n, "first_bad_seq": ev.seq, "reason": "prev_hash does not link"}
        expected = compute_hash(ev.prev_hash, str(ev.event_id), ev.ts, ev.event_type, canonical(ev.payload))
        if expected != ev.entry_hash:
            return {"ok": False, "checked": n, "first_bad_seq": ev.seq, "reason": "entry_hash mismatch (content altered)"}
        prev_hash = ev.entry_hash
    return {"ok": True, "checked": n, "first_bad_seq": None, "reason": "chain intact"}
