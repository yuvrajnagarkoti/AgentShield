"""Data contracts shared by the gateway, detectors and risk engine."""
from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

Trust = Literal["trusted", "verified_external", "untrusted"]
Outcome = Literal["ALLOW", "REVIEW", "BLOCK"]


class Provenance(BaseModel):
    source: str                       # "user", "rag:doc_4", "web:example.com", "tool:get_ticket"
    trust_level: Trust = "untrusted"
    doc_id: int | None = None


class ToolRequest(BaseModel):
    request_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    idempotency_key: str | None = None   # thread_id + tool_call_id; makes approval resume idempotent
    session_id: uuid.UUID | None = None
    user_id: int
    user_role: str
    agent_id: int
    agent_role: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    user_message: str = ""
    turn_call_count: int = 0          # tool calls already made in this agent turn (set by the server)
    context_provenance: list[Provenance] = Field(default_factory=list)


class Signal(BaseModel):
    name: str                 # e.g. "injection.rule.override"
    detector: str             # e.g. "injection_rules"
    location: str             # "user_message" | "args.body" | "tool_output" | "chunk:12"
    confidence: float = 1.0   # 0..1
    category: str = ""        # key into risk.yaml base points
    hard: bool = False        # hard rule -> BLOCK regardless of score
    evidence: str = ""        # short, redacted snippet
    points: float = 0.0       # filled in by the risk engine


class Decision(BaseModel):
    outcome: Outcome
    score: int
    signals: list[Signal] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    policy_version: str = "v1"


class GatewayResult(BaseModel):
    """What the agent receives back for one tool call."""
    request_id: uuid.UUID
    outcome: Outcome | Literal["PENDING"]
    content: str
    approval_id: uuid.UUID | None = None
    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    provenance: list[Provenance] = Field(default_factory=list)
    post_signals: list[str] = Field(default_factory=list)
