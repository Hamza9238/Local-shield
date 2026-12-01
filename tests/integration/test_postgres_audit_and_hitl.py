"""Real PostgreSQL integration tests for AuditRepository, HITL approvals (JSONB + BOOLEAN),
hash chain verification, and immutable append-only triggers.

Automatically runs in CI with a PostgreSQL 16 service container (`TEST_POSTGRES_URL`);
skipped locally when `TEST_POSTGRES_URL` is unset.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import text

from localshield.audit.repository import ApprovalRecord, AuditRecord, AuditRepository

PG_URL = os.environ.get("TEST_POSTGRES_URL")
INIT_SQL_PATH = Path(__file__).resolve().parents[2] / "docker" / "init-internal-db.sql"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not PG_URL, reason="TEST_POSTGRES_URL not set"),
]


@pytest.mark.asyncio
async def test_postgres_init_sql_hitl_approvals_and_immutable_audit() -> None:
    assert PG_URL is not None
    # Apply docker/init-internal-db.sql first to reproduce real Docker initialization order
    init_sql = INIT_SQL_PATH.read_text(encoding="utf-8")
    # Strip pgvector extension line if running plain postgres image without pgvector
    statements = [s for s in init_sql.split("CREATE EXTENSION IF NOT EXISTS vector;")]
    engine = sa.create_engine(PG_URL)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS hitl_approvals, thread_registry, audit_logs CASCADE"))
        conn.exec_driver_sql("".join(statements))
    engine.dispose()

    repo = AuditRepository(PG_URL)
    try:
        # 1. Append two audit records and verify SHA-256 hash chain
        await repo.append(
            AuditRecord(
                request_id="req-pg-1",
                user_id="alice",
                tenant_id="tenant_a",
                roles=["hr"],
                model_id="llama3.1:8b",
                model_sha256="sha-test",
                sanitized_query_hash="abc123",
                route="database",
                tokens_used=120,
            )
        )
        await repo.append(
            AuditRecord(
                request_id="req-pg-2",
                user_id="alice",
                tenant_id="tenant_b",
                roles=["hr"],
                model_id="llama3.1:8b",
                model_sha256="sha-test",
                sanitized_query_hash="def456",
                route="direct",
                tokens_used=50,
            )
        )
        ok, count = await repo.verify_hash_chain()
        assert ok is True and count == 2

        # Tenant-scoped daily token budget
        assert await repo.tokens_used_today("alice", tenant_id="tenant_a") == 120
        assert await repo.tokens_used_today("alice", tenant_id="tenant_b") == 50

        # Immutable triggers reject UPDATE and DELETE on Postgres
        with pytest.raises(sa.exc.DatabaseError, match="append-only"), repo._engine.begin() as c:
            c.execute(text("DELETE FROM audit_logs"))
        with pytest.raises(sa.exc.DatabaseError, match="append-only"), repo._engine.begin() as c:
            c.execute(text("UPDATE audit_logs SET status = 'tampered'"))

        # 2. HITL approval lifecycle on Postgres (BOOLEAN allow_self_approval + JSONB columns)
        rec = ApprovalRecord(
            thread_id="tenant:tenant_a:user:alice:thread:s1",
            request_id="req-hitl-1",
            tenant_id="tenant_a",
            requester_user_id="alice",
            approver_roles=["admin"],
            allow_self_approval=False,
            reason="Restricted table",
            action_summary={"database": "company_demo", "tables": ["compensation_reviews"]},
        )
        await repo.save_approval(rec)
        loaded = await repo.get_approval(rec.thread_id)
        assert loaded is not None
        assert loaded.allow_self_approval is False
        assert loaded.approver_roles == ["admin"]
        assert loaded.action_summary["database"] == "company_demo"

        listed = await repo.list_approvals(status="pending", tenant_id="tenant_a")
        assert len(listed) == 1
        assert await repo.list_approvals(status="pending", tenant_id="tenant_b") == []

        # Atomic decide_approval succeeds once and rejects second attempt
        assert await repo.decide_approval(rec.thread_id, "approved", "admin_zoe", "ok") is True
        assert await repo.decide_approval(rec.thread_id, "rejected", "admin_2", "late") is False

        # Re-saving same request_id (LangGraph resume) does NOT reset status to pending
        await repo.save_approval(rec)
        after = await repo.get_approval(rec.thread_id)
        assert after is not None and after.status == "approved"
    finally:
        await repo.close()
