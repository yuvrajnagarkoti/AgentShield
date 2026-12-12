"""Creates the schema plus the database-level security controls (idempotent)."""
from sqlalchemy import text

from agentshield.db.models import Base
from agentshield.db.session import APP_ROLE, admin_engine

SECURITY_SQL = f"""
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
    CREATE ROLE {APP_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
END $$;
GRANT {APP_ROLE} TO CURRENT_USER;
GRANT USAGE ON SCHEMA public TO {APP_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {APP_ROLE};
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {APP_ROLE};

-- Audit log: the application role may only append and read.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM {APP_ROLE};

CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only (attempted %)', TG_OP;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_events;
CREATE TRIGGER trg_audit_immutable BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

-- Knowledge base: the app role cannot write chunks or documents' content directly;
-- ingestion runs through the owner connection after scanning.
REVOKE INSERT, UPDATE, DELETE ON chunks FROM {APP_ROLE};

-- Permission-aware retrieval enforced by the database (second, independent layer).
ALTER TABLE chunks ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS chunks_by_role ON chunks;
CREATE POLICY chunks_by_role ON chunks FOR SELECT TO {APP_ROLE} USING (
  EXISTS (SELECT 1 FROM documents d
          WHERE d.doc_id = chunks.doc_id
            AND d.status = 'active'
            AND current_setting('agentshield.role', true) = ANY (d.allowed_roles))
);

CREATE INDEX IF NOT EXISTS ix_chunks_embedding ON chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS ix_tool_calls_created ON tool_calls (created_at DESC);
CREATE INDEX IF NOT EXISTS ix_signals_request ON signals (request_id);
"""


def init_db(drop: bool = False) -> None:
    eng = admin_engine()
    with eng.begin() as c:
        c.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    if drop:
        with eng.begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
            c.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    Base.metadata.create_all(eng)
    with eng.begin() as c:
        c.execute(text(SECURITY_SQL))
