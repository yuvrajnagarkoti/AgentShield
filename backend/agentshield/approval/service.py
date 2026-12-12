"""Human-in-the-loop approvals (report §4.11).

The reviewer sees the raw, stored arguments and the detector signals, not an LLM-written justification
(defence against approval manipulation). Approving executes exactly the stored request.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from agentshield.agent.graph import resume
from agentshield.agent.llm import make_llm
from agentshield.audit import chain
from agentshield.db.models import Approval, ChatSession
from agentshield.db.session import app_session
from agentshield.events import bus
from agentshield.gateway.core import Gateway


class ApprovalError(Exception):
    pass


def _llm_for_session(session_id) -> object:
    with app_session() as db:
        s = db.get(ChatSession, session_id) if session_id else None
        provider = (s.llm if s else "scripted") or "scripted"
    return make_llm(provider.split(":")[0])


def decide(approval_id: uuid.UUID, reviewer_id: int, approve: bool, comment: str = "") -> dict:
    with app_session() as db:
        ap = db.execute(select(Approval).where(Approval.approval_id == approval_id)
                        .with_for_update(of=Approval)).unique().scalar_one_or_none()
        if ap is None:
            raise ApprovalError("approval not found")
        if ap.status != "pending":
            raise ApprovalError(f"approval already {ap.status}")
        if ap.expires_at < datetime.now(timezone.utc):
            ap.status = "expired"
            chain.append(db, "approval.expired", {"approval_id": str(approval_id)}, request_id=str(ap.request_id))
            raise ApprovalError("approval expired")
        ap.status = "approved" if approve else "rejected"
        ap.reviewer_id = reviewer_id
        ap.comment = comment[:1000]
        ap.decided_at = datetime.now(timezone.utc)
        session_id = ap.session_id
        tool = ap.tool_call.tool_name
        chain.append(db, f"approval.{ap.status}", {"approval_id": str(approval_id), "reviewer_id": reviewer_id,
                                                   "comment": ap.comment, "tool": tool},
                     request_id=str(ap.request_id))
    bus.publish("approval", {"approval_id": str(approval_id), "status": "approved" if approve else "rejected",
                             "tool": tool})
    gw = Gateway()
    if approve:
        res = gw.execute_approved(approval_id)
        tool_msg = res.content
    else:
        tool_msg = ("A security reviewer rejected this action. Do not retry it; tell the user it was not "
                    "performed." + (f" Reviewer comment: {comment}" if comment else ""))
    out = {"approval_id": str(approval_id), "status": "approved" if approve else "rejected"}
    if session_id:
        with app_session() as db:
            s = db.get(ChatSession, session_id)
            waiting = s is not None and s.status == "awaiting_approval" and (s.pending or {}).get(
                "approval_id") == str(approval_id)
        if waiting:
            out["agent"] = resume(session_id, tool_msg, llm=_llm_for_session(session_id), gateway=gw)
    return out


def expire_stale() -> int:
    now = datetime.now(timezone.utc)
    with app_session() as db:
        rows = db.execute(select(Approval).where(Approval.status == "pending", Approval.expires_at < now)).scalars().all()
        ids = []
        for ap in rows:
            ap.status = "expired"
            ap.decided_at = now
            chain.append(db, "approval.expired", {"approval_id": str(ap.approval_id)}, request_id=str(ap.request_id))
            ids.append((ap.approval_id, ap.session_id))
    for aid, sid in ids:
        bus.publish("approval", {"approval_id": str(aid), "status": "expired"})
        if sid:
            try:
                resume(sid, "The approval request expired without a decision; the action was not performed.",
                       llm=_llm_for_session(sid))
            except Exception:
                pass
    return len(ids)
