"""Private tool registry.

Complete mediation (architecture principle 1): the agent only ever sees tool *schemas*
(`public_schemas()`); the implementations in `_REGISTRY` are reached exclusively through
`agentshield.gateway.core.Gateway`, which calls `_run()` after every security check.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from agentshield.gateway.models import Provenance, Signal


@dataclass
class ToolContext:
    db: Session
    user_id: int
    user_role: str
    agent_role: str
    session_id: str | None
    request_id: str
    mode: str = "protected"   # observe = evaluation baseline (defences log but do not act)


@dataclass
class ToolOutput:
    text: str
    provenance: list[Provenance] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)   # signals raised while the tool ran (e.g. RAG poisoning)


@dataclass
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    impl: Callable[[ToolContext, BaseModel], ToolOutput]
    risk_class: str = "low"            # low | medium | high | critical
    exfil_capable: bool = False        # can move data outside the organisation
    reads_confidential: bool = False   # returns customer / HR / financial data
    returns_untrusted: bool = False    # output contains third-party controlled text


_REGISTRY: dict[str, ToolSpec] = {}


def register(spec: ToolSpec) -> ToolSpec:
    _REGISTRY[spec.name] = spec
    return spec


def get_spec(name: str) -> ToolSpec | None:
    _ensure_loaded()
    return _REGISTRY.get(name)


def names() -> list[str]:
    _ensure_loaded()
    return sorted(_REGISTRY)


def validate_args(spec: ToolSpec, args: dict[str, Any]) -> tuple[BaseModel | None, str | None]:
    try:
        return spec.args_model.model_validate(args), None
    except ValidationError as e:
        return None, "; ".join(f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors())[:300]


def public_schemas(allowed: list[str] | None = None) -> list[dict]:
    """OpenAI-style function schemas handed to the LLM (no implementation reference)."""
    _ensure_loaded()
    out = []
    for n, spec in sorted(_REGISTRY.items()):
        if allowed is not None and n not in allowed:
            continue
        schema = spec.args_model.model_json_schema()
        schema.pop("title", None)
        out.append({"type": "function", "function": {"name": n, "description": spec.description,
                                                      "parameters": schema}})
    return out


def _run(spec: ToolSpec, ctx: ToolContext, args: BaseModel, _token: object) -> ToolOutput:
    """Executes a tool. Only the gateway holds the token (see gateway.core._EXEC_TOKEN)."""
    from agentshield.gateway.core import _EXEC_TOKEN  # local import avoids a cycle
    if _token is not _EXEC_TOKEN:
        raise PermissionError("tools can only be executed by the AgentShield gateway")
    return spec.impl(ctx, args)


def _ensure_loaded() -> None:
    if not _REGISTRY:
        from agentshield.tools import builtin  # noqa: F401  (registers tools on import)
