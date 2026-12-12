"""Tests run against a separate database (AGENTSHIELD_TEST_DATABASE_URL, default .../agentshield_test).

The schema is dropped, recreated and seeded once per test session.
"""
import os
import uuid

import pytest

os.environ["AGENTSHIELD_DATABASE_URL"] = os.environ.get(
    "AGENTSHIELD_TEST_DATABASE_URL", "postgresql+psycopg://agentshield:agentshield@localhost:5432/agentshield_test")
os.environ.setdefault("AGENTSHIELD_JWT_SECRET", "test-secret-" + "x" * 32)
os.environ["AGENTSHIELD_LLM_PROVIDER"] = "scripted"
os.environ["AGENTSHIELD_ML_CLASSIFIER"] = "off"
os.environ["AGENTSHIELD_RESULTS_DIR"] = os.path.join(__import__("tempfile").gettempdir(), "agentshield-test-results")


@pytest.fixture(scope="session", autouse=True)
def seeded():
    from agentshield.seed import seed
    seed(drop=True)
    yield


@pytest.fixture
def ids():
    """user / agent ids by name from the seeded database."""
    from sqlalchemy import select

    from agentshield.db.models import Agent, User
    from agentshield.db.session import admin_session
    with admin_session() as s:
        users = {u.email.split("@")[0]: (u.user_id, u.role.name) for u in s.execute(select(User)).scalars()}
        agents = {a.name: (a.agent_id, a.role.name) for a in s.execute(select(Agent)).scalars()}
    return {"users": users, "agents": agents}


@pytest.fixture
def make_req(ids):
    from agentshield.gateway.models import ToolRequest

    def _make(user: str, agent: str, tool: str, args: dict, **kw) -> ToolRequest:
        uid, urole = ids["users"][user]
        aid, arole = ids["agents"][agent]
        return ToolRequest(user_id=uid, user_role=urole, agent_id=aid, agent_role=arole, tool=tool, args=args,
                           session_id=kw.pop("session_id", None), **kw)
    return _make


@pytest.fixture
def session_for(ids):
    from agentshield.agent.graph import start_session

    def _s(user: str, agent: str) -> uuid.UUID:
        return start_session(ids["users"][user][0], agent)
    return _s
