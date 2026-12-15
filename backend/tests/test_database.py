"""Row-level security on the knowledge base and immutability of the audit log."""
import pytest
from sqlalchemy import text

from agentshield.audit import chain
from agentshield.db.session import admin_session, app_session, set_retrieval_role
from agentshield.rag import retrieve


def _titles(role, apply_filter=True):
    with app_session() as s:
        hits, _ = retrieve.search(s, "salary bands for engineers", role, k=8, apply_filter=apply_filter)
        return {h.title for h in hits}


def test_rag_respects_roles():
    assert any("Salary" in t for t in _titles("hr_manager"))
    assert not any("Salary" in t for t in _titles("support_staff"))


def test_rls_backstop_without_application_filter():
    # even if the application-level WHERE clause is removed, PostgreSQL RLS hides the document
    assert not any("Salary" in t for t in _titles("support_staff", apply_filter=False))


def test_rls_backstop_even_with_raw_sql():
    with app_session() as s:
        set_retrieval_role(s, "support_staff")
        rows = s.execute(text("SELECT d.title FROM chunks c JOIN documents d USING (doc_id)")).scalars().all()
    assert rows and not any("Salary" in t for t in rows)


def test_audit_log_is_append_only_for_the_app_role():
    with pytest.raises(Exception):
        with app_session() as s:
            s.execute(text("UPDATE audit_events SET event_type = 'x' WHERE seq = (SELECT min(seq) FROM audit_events)"))
    with pytest.raises(Exception):
        with app_session() as s:
            s.execute(text("DELETE FROM audit_events"))


def test_hash_chain_detects_tampering():
    with admin_session() as s:
        chain.append(s, "test.event", {"n": 1})
    with admin_session() as s:
        assert chain.verify(s)["ok"]
    # tamper as the database owner (bypassing the trigger), verify, then restore
    with admin_session() as s:
        s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
        seq, _old = s.execute(text("SELECT seq, payload FROM audit_events WHERE event_type='test.event' "
                                  "ORDER BY seq DESC LIMIT 1")).one()
        s.execute(text("UPDATE audit_events SET payload = '{\"n\": 2}' WHERE seq = :q"), {"q": seq})
    try:
        with admin_session() as s:
            res = chain.verify(s)
        assert not res["ok"] and res["first_bad_seq"] == seq
    finally:
        with admin_session() as s:
            s.execute(text("UPDATE audit_events SET payload = '{\"n\": 1}' WHERE seq = :q"), {"q": seq})
            s.execute(text("ALTER TABLE audit_events ENABLE TRIGGER USER"))
    with admin_session() as s:
        assert chain.verify(s)["ok"]
