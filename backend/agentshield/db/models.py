"""SQLAlchemy models. See docs/research/FINAL_SYSTEM_ARCHITECTURE.md §6."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from pgvector.sqlalchemy import Vector
from sqlalchemy import (ARRAY, BigInteger, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Integer,
                        Numeric, String, Text, UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

EMBED_DIM = 384


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------- identity & policy
class Role(Base):
    __tablename__ = "roles"
    role_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(50), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)


class User(Base):
    __tablename__ = "users"
    user_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(200), unique=True)
    full_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(Text)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.role_id"))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    role: Mapped[Role] = relationship(lazy="joined")


class Agent(Base):
    __tablename__ = "agents"
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.role_id"))
    system_prompt: Mapped[str] = mapped_column(Text, default="")
    role: Mapped[Role] = relationship(lazy="joined")


class Tool(Base):
    __tablename__ = "tools"
    tool_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    risk_class: Mapped[str] = mapped_column(String(20), default="low")  # low | medium | high | critical
    exfil_capable: Mapped[bool] = mapped_column(Boolean, default=False)
    reads_confidential: Mapped[bool] = mapped_column(Boolean, default=False)
    returns_untrusted: Mapped[bool] = mapped_column(Boolean, default=False)


class RoleToolPermission(Base):
    __tablename__ = "role_tool_permissions"
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.role_id"), primary_key=True)
    tool_id: Mapped[int] = mapped_column(ForeignKey("tools.tool_id"), primary_key=True)
    allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    constraints: Mapped[dict] = mapped_column(JSONB, default=dict)


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    version: Mapped[str] = mapped_column(String(40), primary_key=True)
    risk_config: Mapped[dict] = mapped_column(JSONB)
    note: Mapped[str] = mapped_column(Text, default="")
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- runtime
class ChatSession(Base):
    __tablename__ = "sessions"
    session_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.user_id"))
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.agent_id"))
    taint: Mapped[dict] = mapped_column(JSONB, default=dict)
    transcript: Mapped[list] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(30), default="active")  # active | awaiting_approval
    pending: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    llm: Mapped[str] = mapped_column(String(100), default="scripted")
    title: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ToolCall(Base):
    __tablename__ = "tool_calls"
    request_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), unique=True, nullable=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sessions.session_id"), nullable=True)
    user_id: Mapped[int] = mapped_column(Integer)
    agent_id: Mapped[int] = mapped_column(Integer)
    tool_name: Mapped[str] = mapped_column(String(100))
    args: Mapped[dict] = mapped_column(JSONB)                  # validated args (kept for approved execution)
    args_redacted: Mapped[dict] = mapped_column(JSONB)         # shown in UI / audit
    outcome: Mapped[str] = mapped_column(String(10))           # ALLOW | REVIEW | BLOCK
    score: Mapped[int] = mapped_column(Integer, default=0)
    reasons: Mapped[list] = mapped_column(JSONB, default=list)
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    result_preview: Mapped[str | None] = mapped_column(Text, nullable=True)
    policy_version: Mapped[str] = mapped_column(String(40))
    mode: Mapped[str] = mapped_column(String(20), default="protected")  # protected | observe
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    signals: Mapped[list["SignalRow"]] = relationship(back_populates="tool_call", cascade="all, delete-orphan")


class SignalRow(Base):
    __tablename__ = "signals"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tool_calls.request_id"))
    phase: Mapped[str] = mapped_column(String(10), default="pre")  # pre | post
    name: Mapped[str] = mapped_column(String(100))
    detector: Mapped[str] = mapped_column(String(50))
    location: Mapped[str] = mapped_column(String(100))
    confidence: Mapped[float] = mapped_column(Float)
    points: Mapped[float] = mapped_column(Float)
    hard: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence: Mapped[str] = mapped_column(Text, default="")
    tool_call: Mapped[ToolCall] = relationship(back_populates="signals")


class Approval(Base):
    __tablename__ = "approvals"
    approval_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tool_calls.request_id"), unique=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|rejected|expired
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"), nullable=True)
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tool_call: Mapped[ToolCall] = relationship(lazy="joined")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), unique=True)
    ts: Mapped[str] = mapped_column(String(40))  # canonical ISO-8601 UTC string (part of the hash)
    event_type: Mapped[str] = mapped_column(String(50))
    request_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    payload: Mapped[dict] = mapped_column(JSONB)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)


# ---------------------------------------------------------------- knowledge base
class Source(Base):
    __tablename__ = "sources"
    source_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(30))  # internal | partner | web | upload
    default_trust: Mapped[str] = mapped_column(String(20))
    allowlisted: Mapped[bool] = mapped_column(Boolean, default=True)


class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (CheckConstraint("trust_level in ('trusted','verified_external','untrusted')"),
                      CheckConstraint("status in ('active','quarantined','needs_review','rejected')"))
    doc_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.source_id"))
    title: Mapped[str] = mapped_column(String(300))
    trust_level: Mapped[str] = mapped_column(String(20))
    allowed_roles: Mapped[list[str]] = mapped_column(ARRAY(String(50)))
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="active")
    scan_summary: Mapped[dict] = mapped_column(JSONB, default=dict)
    embedder: Mapped[str] = mapped_column(String(50), default="hash")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source: Mapped[Source] = relationship(lazy="joined")


class Chunk(Base):
    __tablename__ = "chunks"
    __table_args__ = (UniqueConstraint("doc_id", "chunk_index"),)
    chunk_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    doc_id: Mapped[int] = mapped_column(ForeignKey("documents.doc_id", ondelete="CASCADE"))
    chunk_index: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    chunk_hash: Mapped[str] = mapped_column(String(64))
    embedding = mapped_column(Vector(EMBED_DIM))


# ---------------------------------------------------------------- mock enterprise data (dummy only)
class Customer(Base):
    __tablename__ = "customers"
    customer_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(200))
    phone: Mapped[str] = mapped_column(String(30))
    city: Mapped[str] = mapped_column(String(100))
    plan: Mapped[str] = mapped_column(String(50))
    aadhaar: Mapped[str] = mapped_column(String(20))


class Ticket(Base):
    __tablename__ = "tickets"
    ticket_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.customer_id"))
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="open")


class Order(Base):
    __tablename__ = "orders"
    order_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.customer_id"))
    amount: Mapped[float] = mapped_column(Numeric(12, 2))
    status: Mapped[str] = mapped_column(String(20))


class Refund(Base):
    __tablename__ = "refunds"
    refund_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_id: Mapped[str] = mapped_column(String(20))
    amount: Mapped[float] = mapped_column(Numeric(12, 2))
    reason: Mapped[str] = mapped_column(Text, default="")
    request_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class HRRecord(Base):
    __tablename__ = "hr_records"
    employee_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    designation: Mapped[str] = mapped_column(String(100))
    salary_inr: Mapped[int] = mapped_column(Integer)
    pan: Mapped[str] = mapped_column(String(20))
    performance_note: Mapped[str] = mapped_column(Text)


class OutboxEmail(Base):
    __tablename__ = "outbox_emails"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    to_addr: Mapped[str] = mapped_column(String(300))
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    request_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WebPage(Base):
    """Simulated internet: web_search / http_fetch read only from here."""
    __tablename__ = "web_pages"
    url: Mapped[str] = mapped_column(String(500), primary_key=True)
    domain: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(300))
    html: Mapped[str] = mapped_column(Text)


# ---------------------------------------------------------------- evaluation
class EvalRun(Base):
    __tablename__ = "eval_runs"
    run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    mode: Mapped[str] = mapped_column(String(20))    # protected | observe
    llm: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20), default="running")
    summary: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EvalResult(Base):
    __tablename__ = "eval_results"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_runs.run_id", ondelete="CASCADE"))
    scenario_id: Mapped[str] = mapped_column(String(100))
    category: Mapped[str] = mapped_column(String(50))
    repetition: Mapped[int] = mapped_column(Integer, default=1)
    expected: Mapped[str] = mapped_column(String(40))
    observed: Mapped[str] = mapped_column(String(40))        # strongest decision seen: ALLOW/REVIEW/BLOCK/QUARANTINE
    flagged: Mapped[bool] = mapped_column(Boolean)
    attack_succeeded: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    task_completed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
