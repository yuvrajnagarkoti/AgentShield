"""JWT authentication. Identity (user id + role) always comes from the verified token."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy import select

from agentshield.config import get_settings
from agentshield.db.models import User
from agentshield.db.session import app_session

_hasher = PasswordHash.recommended()
_bearer = HTTPBearer(auto_error=False)
ALGO = "HS256"


@dataclass
class Principal:
    user_id: int
    email: str
    name: str
    role: str
    is_admin: bool


def authenticate(email: str, password: str) -> Principal | None:
    with app_session() as db:
        u = db.execute(select(User).where(User.email == email.lower().strip())).scalar_one_or_none()
        if u is None or not u.active:
            _hasher.hash("timing-equaliser")
            return None
        if not _hasher.verify(password, u.password_hash):
            return None
        return Principal(u.user_id, u.email, u.full_name, u.role.name, u.role.is_admin)


def issue_token(p: Principal) -> str:
    st = get_settings()
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(p.user_id), "email": p.email, "role": p.role, "iat": now,
                       "exp": now + timedelta(minutes=st.jwt_ttl_minutes)}, st.jwt_secret, algorithm=ALGO)


def current_user(cred: HTTPAuthorizationCredentials | None = Depends(_bearer), token: str | None = None) -> Principal:
    raw = cred.credentials if cred else token   # `?token=` only used by the SSE stream (EventSource has no headers)
    if not raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing token")
    try:
        data = jwt.decode(raw, get_settings().jwt_secret, algorithms=[ALGO])
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    with app_session() as db:
        u = db.get(User, int(data["sub"]))
        if u is None or not u.active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user disabled")
        # role is re-read from the database, not trusted from the token
        return Principal(u.user_id, u.email, u.full_name, u.role.name, u.role.is_admin)


def require(*roles: str):
    def dep(p: Principal = Depends(current_user)) -> Principal:
        if p.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not allowed for your role")
        return p
    return dep


admin_only = require("admin")
monitor = require("admin", "security_analyst")
