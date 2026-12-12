"""Role-based access control for tools: effective permission = user role ∩ agent role (default deny).

Identity always comes from the server (JWT -> user, session -> agent), never from LLM output.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from agentshield.db.models import Role, RoleToolPermission, Tool


@dataclass
class RbacResult:
    allowed: bool
    reason: str = ""
    constraints: list[dict] = field(default_factory=list)


def _perm(db: Session, role: str, tool: str) -> RoleToolPermission | None:
    return db.execute(
        select(RoleToolPermission).join(Role, Role.role_id == RoleToolPermission.role_id)
        .join(Tool, Tool.tool_id == RoleToolPermission.tool_id)
        .where(Role.name == role, Tool.name == tool)).scalar_one_or_none()


def check(db: Session, user_role: str, agent_role: str, tool: str) -> RbacResult:
    pu = _perm(db, user_role, tool)
    if pu is None or not pu.allowed:
        return RbacResult(False, f"user role '{user_role}' is not permitted to use '{tool}'")
    pa = _perm(db, agent_role, tool)
    if pa is None or not pa.allowed:
        return RbacResult(False, f"agent role '{agent_role}' is not permitted to use '{tool}'")
    return RbacResult(True, "", [c for c in (pu.constraints, pa.constraints) if c])


def allowed_tools(db: Session, user_role: str, agent_role: str) -> list[str]:
    def names(role: str) -> set[str]:
        return set(db.execute(
            select(Tool.name).join(RoleToolPermission, Tool.tool_id == RoleToolPermission.tool_id)
            .join(Role, Role.role_id == RoleToolPermission.role_id)
            .where(Role.name == role, RoleToolPermission.allowed.is_(True))).scalars())
    return sorted(names(user_role) & names(agent_role))
