"""Database engines.

* `admin_engine` connects as the owner role: used only for schema setup, seeding and
  document ingestion (writes to chunks).
* `app_engine` uses the same credentials but switches to the restricted role
  `agentshield_app` on every new connection (`SET ROLE`). That role is subject to
  row-level security on `chunks` and can only INSERT/SELECT on `audit_events`, so the
  database itself enforces permission-aware retrieval and log immutability.
"""
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from agentshield.config import get_settings

APP_ROLE = "agentshield_app"


def _register_vector(dbapi_conn) -> None:
    try:
        from pgvector.psycopg import register_vector
        register_vector(dbapi_conn)
    except Exception:  # extension not created yet (first run, before init_db)
        dbapi_conn.rollback()


@lru_cache
def admin_engine():
    eng = create_engine(get_settings().database_url, pool_pre_ping=True, future=True)

    @event.listens_for(eng, "connect")
    def _on_connect(dbapi_conn, _record):  # noqa: ANN001
        _register_vector(dbapi_conn)
        dbapi_conn.commit()

    return eng


@lru_cache
def app_engine():
    eng = create_engine(get_settings().database_url, pool_pre_ping=True, future=True)

    @event.listens_for(eng, "connect")
    def _restrict(dbapi_conn, _record):  # noqa: ANN001
        _register_vector(dbapi_conn)
        with dbapi_conn.cursor() as cur:
            cur.execute(f"SET ROLE {APP_ROLE}")
        dbapi_conn.commit()

    return eng


@lru_cache
def _app_factory():
    return sessionmaker(bind=app_engine(), expire_on_commit=False)


@lru_cache
def _admin_factory():
    return sessionmaker(bind=admin_engine(), expire_on_commit=False)


@contextmanager
def app_session() -> Session:
    s = _app_factory()()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


@contextmanager
def admin_session() -> Session:
    s = _admin_factory()()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def set_retrieval_role(s: Session, role_name: str) -> None:
    """Sets the role used by the chunks RLS policy for the current transaction."""
    s.execute(text("SELECT set_config('agentshield.role', :r, true)"), {"r": role_name})


def get_db():
    """FastAPI dependency."""
    with app_session() as s:
        yield s
