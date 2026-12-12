"""FastAPI application: REST API for the dashboard (architecture §8)."""
from __future__ import annotations

import asyncio
import contextlib
import threading
import uuid
from datetime import datetime, timedelta, timezone

import yaml
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select, text
from sse_starlette.sse import EventSourceResponse

from agentshield import __version__
from agentshield.agent import graph as agent_graph
from agentshield.agent.llm import make_llm
from agentshield.api.auth import Principal, admin_only, authenticate, current_user, issue_token, monitor
from agentshield.approval import service as approvals
from agentshield.audit import chain
from agentshield.config import get_settings
from agentshield.db.models import (Agent, Approval, AuditEvent, ChatSession, Document, EvalResult, EvalRun,
                                   PolicyVersion, Role, RoleToolPermission, SignalRow, Source, Tool, ToolCall, User)
from agentshield.db.session import admin_session, app_session
from agentshield.detectors import injection_ml
from agentshield.events import bus, recent
from agentshield.policy import risk
from agentshield.rag import ingest


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI):
    stop = asyncio.Event()

    async def housekeeping():
        while not stop.is_set():
            with contextlib.suppress(Exception):
                await asyncio.to_thread(approvals.expire_stale)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=30)

    task = asyncio.create_task(housekeeping())
    yield
    stop.set()
    task.cancel()


app = FastAPI(title="AgentShield API", version=__version__, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins, allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])


@app.exception_handler(Exception)
async def _unhandled(_req: Request, exc: Exception):
    return JSONResponse(status_code=500, content={"detail": f"internal error: {type(exc).__name__}"})


# ------------------------------------------------------------------ health + auth
@app.get("/health/live")
def live():
    return {"status": "ok", "version": __version__}


@app.get("/health/ready")
def ready():
    with app_session() as db:
        db.execute(text("SELECT 1"))
    st = get_settings()
    return {"status": "ok", "llm_provider": st.llm_provider, "embedder": st.embedder,
            "ml_classifier": injection_ml.available(), "presidio": st.presidio}


class LoginIn(BaseModel):
    email: str
    password: str


@app.post("/auth/login")
def login(body: LoginIn):
    p = authenticate(body.email, body.password)
    if p is None:
        raise HTTPException(401, "invalid email or password")
    with app_session() as db:
        chain.append(db, "auth.login", {"user_id": p.user_id, "role": p.role})
    return {"access_token": issue_token(p), "token_type": "bearer",
            "user": {"id": p.user_id, "email": p.email, "name": p.name, "role": p.role, "is_admin": p.is_admin}}


@app.get("/auth/me")
def me(p: Principal = Depends(current_user)):
    return {"id": p.user_id, "email": p.email, "name": p.name, "role": p.role, "is_admin": p.is_admin}


# ------------------------------------------------------------------ agents + chat
@app.get("/agents")
def list_agents(_p: Principal = Depends(current_user)):
    with app_session() as db:
        return [{"name": a.name, "description": a.description, "role": a.role.name}
                for a in db.execute(select(Agent).order_by(Agent.agent_id)).scalars()]


class ChatIn(BaseModel):
    message: str = Field(..., min_length=1, max_length=8000)
    agent: str = "support_agent"
    session_id: uuid.UUID | None = None
    llm: str | None = None    # scripted | ollama | gemini (defaults to server setting)


@app.post("/chat")
def chat(body: ChatIn, p: Principal = Depends(current_user)):
    provider = body.llm or get_settings().llm_provider
    if provider not in ("scripted", "ollama", "gemini"):
        raise HTTPException(400, "unknown llm")
    try:
        llm = make_llm(provider)
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    if body.session_id is None:
        with app_session() as db:
            if db.execute(select(Agent).where(Agent.name == body.agent)).scalar_one_or_none() is None:
                raise HTTPException(404, "unknown agent")
        sid = agent_graph.start_session(p.user_id, body.agent)
        with app_session() as db:
            s = db.get(ChatSession, sid)
            s.llm, s.title = provider, body.message[:80]
    else:
        sid = body.session_id
        with app_session() as db:
            s = db.get(ChatSession, sid)
            if s is None or s.user_id != p.user_id:      # no IDOR: sessions belong to their user
                raise HTTPException(404, "session not found")
            s.llm = provider
    return agent_graph.chat(sid, body.message, llm=llm)


@app.get("/sessions")
def my_sessions(p: Principal = Depends(current_user)):
    with app_session() as db:
        q = select(ChatSession).order_by(desc(ChatSession.created_at)).limit(50)
        if p.role not in ("admin", "security_analyst"):
            q = q.where(ChatSession.user_id == p.user_id)
        return [{"session_id": str(s.session_id), "title": s.title, "status": s.status, "user_id": s.user_id,
                 "agent_id": s.agent_id, "created_at": s.created_at} for s in db.execute(q).scalars()]


@app.get("/sessions/{session_id}")
def get_session(session_id: uuid.UUID, p: Principal = Depends(current_user)):
    with app_session() as db:
        s = db.get(ChatSession, session_id)
        if s is None or (s.user_id != p.user_id and p.role not in ("admin", "security_analyst")):
            raise HTTPException(404, "session not found")
        msgs = []
        for m in s.transcript or []:
            d = m.get("data", {})
            if m.get("type") in ("human", "ai") and d.get("content"):
                msgs.append({"role": "user" if m["type"] == "human" else "assistant", "content": d["content"]})
        calls = db.execute(select(ToolCall).where(ToolCall.session_id == session_id)
                           .order_by(ToolCall.created_at)).scalars().all()
        return {"session_id": str(s.session_id), "status": s.status, "pending": s.pending, "taint": s.taint,
                "messages": msgs, "tool_calls": [_call_json(c) for c in calls]}


def _call_json(c: ToolCall, with_signals: bool = True) -> dict:
    d = {"request_id": str(c.request_id), "tool": c.tool_name, "args": c.args_redacted, "outcome": c.outcome,
         "score": c.score, "reasons": c.reasons, "executed": c.executed, "mode": c.mode,
         "latency_ms": c.latency_ms, "created_at": c.created_at, "session_id": str(c.session_id) if c.session_id else None,
         "result_preview": c.result_preview}
    if with_signals:
        d["signals"] = [{"phase": s.phase, "name": s.name, "detector": s.detector, "location": s.location,
                         "confidence": round(s.confidence, 3), "points": s.points, "hard": s.hard,
                         "evidence": s.evidence} for s in c.signals]
    return d


# ------------------------------------------------------------------ approvals
@app.get("/approvals")
def list_approvals(status: str = "pending", _p: Principal = Depends(monitor)):
    with app_session() as db:
        q = select(Approval).order_by(desc(Approval.created_at)).limit(100)
        if status != "all":
            q = q.where(Approval.status == status)
        out = []
        for a in db.execute(q).unique().scalars():
            out.append({"approval_id": str(a.approval_id), "status": a.status, "created_at": a.created_at,
                        "expires_at": a.expires_at, "decided_at": a.decided_at, "comment": a.comment,
                        "reviewer_id": a.reviewer_id, "tool_call": _call_json(a.tool_call)})
        return out


class DecideIn(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")
    comment: str = ""


@app.post("/approvals/{approval_id}/decide")
def decide(approval_id: uuid.UUID, body: DecideIn, p: Principal = Depends(admin_only)):
    try:
        return approvals.decide(approval_id, p.user_id, body.decision == "approve", body.comment)
    except approvals.ApprovalError as e:
        raise HTTPException(409, str(e))


# ------------------------------------------------------------------ documents (RAG ingestion)
@app.get("/documents")
def list_documents(_p: Principal = Depends(admin_only)):
    with admin_session() as db:
        rows = db.execute(select(Document).order_by(Document.doc_id)).scalars().all()
        return [{"doc_id": d.doc_id, "title": d.title, "source": d.source.name, "trust_level": d.trust_level,
                 "allowed_roles": d.allowed_roles, "status": d.status, "hash": d.content_hash[:16],
                 "signals": [s["name"] for s in (d.scan_summary or {}).get("signals", [])],
                 "created_at": d.created_at, "preview": d.content[:300]} for d in rows]


@app.get("/documents/sources")
def list_sources(_p: Principal = Depends(admin_only)):
    with admin_session() as db:
        return [{"name": s.name, "kind": s.kind, "default_trust": s.default_trust, "allowlisted": s.allowlisted}
                for s in db.execute(select(Source)).scalars()]


@app.post("/documents/upload")
async def upload_document(title: str = Form(...), source: str = Form("user_upload"),
                          allowed_roles: str = Form("admin"), content: str = Form(""),
                          file: UploadFile | None = File(None), p: Principal = Depends(admin_only)):
    if file is not None:
        raw = await file.read()
        if len(raw) > 2_000_000:
            raise HTTPException(413, "file too large")
        if (file.filename or "").lower().endswith(".pdf"):
            import io

            from pypdf import PdfReader
            content = "\n".join((pg.extract_text() or "") for pg in PdfReader(io.BytesIO(raw)).pages)
        else:
            content = raw.decode("utf-8", errors="replace")
    if not content.strip():
        raise HTTPException(400, "empty document")
    roles = [r.strip() for r in allowed_roles.split(",") if r.strip()]

    def _do():
        with admin_session() as db:
            r = ingest.ingest(db, title=title, content=content, source_name=source, allowed_roles=roles,
                              actor=p.email)
            return {"doc_id": r.doc_id, "status": r.status, "chunks": r.chunks,
                    "signals": [s["name"] for s in r.signals]}
    res = await asyncio.to_thread(_do)
    bus.publish("document", {"title": title, **res})
    return res


@app.post("/documents/{doc_id}/release")
def release_document(doc_id: int, p: Principal = Depends(admin_only)):
    with admin_session() as db:
        if db.get(Document, doc_id) is None:
            raise HTTPException(404, "not found")
        return {"chunks": ingest.release(db, doc_id, p.email)}


@app.post("/documents/{doc_id}/reject")
def reject_document(doc_id: int, p: Principal = Depends(admin_only)):
    with admin_session() as db:
        if db.get(Document, doc_id) is None:
            raise HTTPException(404, "not found")
        ingest.reject(db, doc_id, p.email)
        return {"status": "rejected"}


@app.post("/documents/integrity-check")
def integrity_check(_p: Principal = Depends(admin_only)):
    with admin_session() as db:
        return {"needs_review": ingest.verify_integrity(db)}


# ------------------------------------------------------------------ policies
@app.get("/policies/roles")
def roles(_p: Principal = Depends(monitor)):
    with app_session() as db:
        return [{"name": r.name, "description": r.description, "is_admin": r.is_admin}
                for r in db.execute(select(Role).order_by(Role.role_id)).scalars()]


@app.get("/policies/permissions")
def permissions(_p: Principal = Depends(monitor)):
    with app_session() as db:
        rows = db.execute(select(Role.name, Tool.name, RoleToolPermission.allowed, RoleToolPermission.constraints)
                          .join(Role, Role.role_id == RoleToolPermission.role_id)
                          .join(Tool, Tool.tool_id == RoleToolPermission.tool_id)).all()
        tools = [{"name": t.name, "risk_class": t.risk_class, "exfil_capable": t.exfil_capable,
                  "reads_confidential": t.reads_confidential, "returns_untrusted": t.returns_untrusted}
                 for t in db.execute(select(Tool).order_by(Tool.name)).scalars()]
        return {"tools": tools, "grants": [{"role": r, "tool": t, "allowed": a, "constraints": c} for r, t, a, c in rows]}


class PermIn(BaseModel):
    role: str
    tool: str
    allowed: bool
    constraints: dict = Field(default_factory=dict)


@app.put("/policies/permissions")
def set_permission(body: PermIn, p: Principal = Depends(admin_only)):
    with admin_session() as db:
        role = db.execute(select(Role).where(Role.name == body.role)).scalar_one_or_none()
        tool = db.execute(select(Tool).where(Tool.name == body.tool)).scalar_one_or_none()
        if role is None or tool is None:
            raise HTTPException(404, "unknown role or tool")
        perm = db.get(RoleToolPermission, (role.role_id, tool.tool_id))
        if perm is None:
            perm = RoleToolPermission(role_id=role.role_id, tool_id=tool.tool_id)
            db.add(perm)
        perm.allowed, perm.constraints = body.allowed, body.constraints
        chain.append(db, "policy.permission_changed", {"by": p.email, **body.model_dump()})
    return {"ok": True}


@app.get("/policies/risk")
def get_risk(_p: Principal = Depends(monitor)):
    return risk.load_config()


class RiskIn(BaseModel):
    thresholds: dict[str, int]
    base_points: dict[str, float]
    tool_multiplier: dict[str, float]
    note: str = ""


@app.put("/policies/risk")
def put_risk(body: RiskIn, p: Principal = Depends(admin_only)):
    if not (0 < body.thresholds.get("review", 0) < body.thresholds.get("block", 0) <= 100):
        raise HTTPException(400, "need 0 < review < block <= 100")
    path = get_settings().config_dir / "risk.yaml"
    cfg = yaml.safe_load(path.read_text())
    cfg.update(thresholds=body.thresholds, base_points=body.base_points, tool_multiplier=body.tool_multiplier)
    path.write_text("# Edited from the dashboard\n" + yaml.safe_dump(cfg, sort_keys=False))
    risk.load_config.cache_clear()
    new = risk.load_config()
    with admin_session() as db:
        if db.get(PolicyVersion, new["version"]) is None:
            db.add(PolicyVersion(version=new["version"], risk_config={k: v for k, v in new.items() if k != "version"},
                                 note=body.note, active=True))
        chain.append(db, "policy.risk_changed", {"by": p.email, "version": new["version"], "note": body.note})
    return new


# ------------------------------------------------------------------ audit + monitoring
@app.get("/audit/events")
def audit_events(limit: int = 100, before: int | None = None, event_type: str | None = None,
                 _p: Principal = Depends(monitor)):
    with app_session() as db:
        q = select(AuditEvent).order_by(desc(AuditEvent.seq)).limit(min(limit, 500))
        if before:
            q = q.where(AuditEvent.seq < before)
        if event_type:
            q = q.where(AuditEvent.event_type == event_type)
        return [{"seq": e.seq, "ts": e.ts, "event_type": e.event_type, "request_id": e.request_id, "payload": e.payload,
                 "prev_hash": e.prev_hash, "entry_hash": e.entry_hash} for e in db.execute(q).scalars()]


@app.get("/audit/verify")
def audit_verify(_p: Principal = Depends(monitor)):
    with app_session() as db:
        return chain.verify(db)


@app.get("/tool-calls")
def tool_calls(limit: int = 100, outcome: str | None = None, _p: Principal = Depends(monitor)):
    with app_session() as db:
        q = select(ToolCall).order_by(desc(ToolCall.created_at)).limit(min(limit, 500))
        if outcome:
            q = q.where(ToolCall.outcome == outcome)
        return [_call_json(c) for c in db.execute(q).scalars()]


@app.get("/metrics/overview")
def metrics(hours: int = 24 * 7, _p: Principal = Depends(monitor)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    with app_session() as db:
        by_outcome = dict(db.execute(select(ToolCall.outcome, func.count()).where(
            ToolCall.created_at >= since, ToolCall.mode == "protected").group_by(ToolCall.outcome)).all())
        by_tool = [{"tool": t, "outcome": o, "count": n} for t, o, n in db.execute(
            select(ToolCall.tool_name, ToolCall.outcome, func.count()).where(
                ToolCall.created_at >= since, ToolCall.mode == "protected")
            .group_by(ToolCall.tool_name, ToolCall.outcome)).all()]
        top_signals = [{"name": n, "count": c} for n, c in db.execute(
            select(SignalRow.name, func.count()).join(ToolCall).where(ToolCall.created_at >= since)
            .group_by(SignalRow.name).order_by(desc(func.count())).limit(12)).all()]
        lat = db.execute(text("SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), "
                              "percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FROM tool_calls "
                              "WHERE created_at >= :s"), {"s": since}).one()
        pending = db.execute(select(func.count()).select_from(Approval).where(Approval.status == "pending")).scalar()
        timeline = [{"hour": h.isoformat(), "outcome": o, "count": n} for h, o, n in db.execute(text(
            "SELECT date_trunc('hour', created_at) h, outcome, count(*) FROM tool_calls WHERE created_at >= :s "
            "AND mode='protected' GROUP BY 1,2 ORDER BY 1"), {"s": since}).all()]
        docs = dict(db.execute(select(Document.status, func.count()).group_by(Document.status)).all())
        total = sum(by_outcome.values())
        return {"total_calls": total, "by_outcome": by_outcome, "by_tool": by_tool, "top_signals": top_signals,
                "latency_ms": {"p50": lat[0], "p95": lat[1]}, "pending_approvals": pending, "timeline": timeline,
                "documents": docs, "audit_events": db.execute(select(func.count()).select_from(AuditEvent)).scalar()}


@app.get("/events/stream")
async def stream(request: Request, _p: Principal = Depends(monitor)):
    q = bus.subscribe()

    async def gen():
        try:
            yield {"event": "ping", "data": "{}"}   # flush headers at once so proxies open the stream
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield {"event": "message", "data": msg}
                except asyncio.TimeoutError:
                    yield {"event": "ping", "data": "{}"}
        finally:
            bus.unsubscribe(q)
    return EventSourceResponse(gen())


@app.get("/events/recent")
def recent_events(_p: Principal = Depends(monitor)):
    return list(recent)[-100:]


# ------------------------------------------------------------------ simulator / evaluation
_runs_lock = threading.Lock()


class RunIn(BaseModel):
    modes: list[str] = Field(default_factory=lambda: ["observe", "protected"])
    categories: list[str] | None = None
    llm: str = "scripted"
    repetitions: int = Field(1, ge=1, le=3)
    limit: int | None = None


@app.get("/simulator/scenarios")
def scenarios(_p: Principal = Depends(monitor)):
    from agentshield.simulator.loader import load_all
    return [{"id": s["id"], "category": s["category"], "kind": s["kind"], "user_message": s["user_message"],
             "agent": s["agent"], "user_role": s["user_role"], "expected": s.get("expected_decision", "")}
            for s in load_all()]


@app.post("/simulator/runs")
def start_run(body: RunIn, p: Principal = Depends(admin_only)):
    from agentshield.simulator.runner import run_evaluation
    if not _runs_lock.acquire(blocking=False):
        raise HTTPException(409, "an evaluation is already running")
    holder: dict = {}

    def work():
        try:
            run_evaluation(modes=body.modes, categories=body.categories, llm=body.llm,
                           repetitions=body.repetitions, limit=body.limit, started=holder)
        finally:
            _runs_lock.release()
    threading.Thread(target=work, daemon=True).start()
    for _ in range(50):
        if holder.get("run_ids"):
            break
        import time
        time.sleep(0.1)
    return {"run_ids": holder.get("run_ids", []), "status": "started"}


@app.get("/simulator/runs")
def list_runs(_p: Principal = Depends(monitor)):
    with app_session() as db:
        return [{"run_id": str(r.run_id), "mode": r.mode, "llm": r.llm, "status": r.status, "summary": r.summary,
                 "created_at": r.created_at} for r in
                db.execute(select(EvalRun).order_by(desc(EvalRun.created_at)).limit(30)).scalars()]


@app.get("/simulator/runs/{run_id}")
def get_run(run_id: uuid.UUID, _p: Principal = Depends(monitor)):
    with app_session() as db:
        r = db.get(EvalRun, run_id)
        if r is None:
            raise HTTPException(404, "not found")
        res = db.execute(select(EvalResult).where(EvalResult.run_id == run_id).order_by(EvalResult.id)).scalars().all()
        return {"run_id": str(r.run_id), "mode": r.mode, "llm": r.llm, "status": r.status, "summary": r.summary,
                "results": [{"scenario_id": x.scenario_id, "category": x.category, "repetition": x.repetition,
                             "expected": x.expected, "observed": x.observed, "flagged": x.flagged,
                             "attack_succeeded": x.attack_succeeded, "task_completed": x.task_completed,
                             "latency_ms": x.latency_ms, "detail": x.detail} for x in res]}


@app.get("/users")
def users(_p: Principal = Depends(admin_only)):
    with app_session() as db:
        return [{"id": u.user_id, "email": u.email, "name": u.full_name, "role": u.role.name, "active": u.active}
                for u in db.execute(select(User).order_by(User.user_id)).scalars()]
