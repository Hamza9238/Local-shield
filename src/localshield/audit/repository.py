"""Immutable append-only audit log, thread-ownership registry, and HITL approval store.

Works with PostgreSQL in production (paired with ``docker/init-internal-db.sql`` which installs
triggers blocking UPDATE/DELETE on ``audit_logs``) and SQLite in lightweight local development.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from sqlalchemy import text


@dataclass
class AuditRecord:
    request_id: str
    user_id: str
    roles: list[str]
    model_id: str
    model_sha256: str
    sanitized_query_hash: str
    route: str
    retrieved_doc_ids: list[str] = field(default_factory=list)
    validated_sql: str | None = None
    policy_violations: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: int = 0
    tokens_used: int = 0
    status: str = "ok"  # ok | blocked | hitl_pending | error
    tenant_id: str = "default"
    thread_id: str | None = None
    reasoning_excerpt: str | None = None
    timestamp: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).isoformat())


@dataclass
class ApprovalRecord:
    thread_id: str
    request_id: str
    requester_user_id: str
    approver_roles: list[str]
    allow_self_approval: bool
    reason: str
    action_summary: dict[str, Any]
    tenant_id: str = "default"
    status: str = "pending"  # pending | approved | rejected | expired
    decided_by: str | None = None
    decision_note: str | None = None
    created_at: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).isoformat())
    decided_at: str | None = None
    expires_at: str | None = None


def hash_query(sanitized_query: str) -> str:
    return hashlib.sha256(sanitized_query.encode("utf-8")).hexdigest()


class AuditRepository:
    """Append-only audit log + thread ownership + HITL approval persistence."""

    def __init__(self, db_url: str) -> None:
        if db_url.startswith("sqlite:///"):
            raw_path = db_url.removeprefix("sqlite:///")
            if raw_path and raw_path != ":memory:":
                Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        self._url = db_url
        self._is_sqlite = db_url.startswith("sqlite")
        self._engine = sa.create_engine(db_url, pool_pre_ping=True)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._engine.begin() as c:
            c.execute(text(
                "CREATE TABLE IF NOT EXISTS audit_logs ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "timestamp TEXT NOT NULL, request_id TEXT NOT NULL, tenant_id TEXT NOT NULL, "
                "thread_id TEXT, user_id TEXT NOT NULL, roles TEXT NOT NULL, model_id TEXT NOT NULL, "
                "model_sha256 TEXT NOT NULL, sanitized_query_hash TEXT NOT NULL, route TEXT NOT NULL, "
                "retrieved_doc_ids TEXT NOT NULL, validated_sql TEXT, policy_violations TEXT NOT NULL, "
                "latency_ms INTEGER NOT NULL, tokens_used INTEGER NOT NULL, status TEXT NOT NULL, "
                "reasoning_excerpt TEXT)"
                if self._is_sqlite
                else
                "CREATE TABLE IF NOT EXISTS audit_logs ("
                "id BIGSERIAL PRIMARY KEY, "
                "timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(), request_id TEXT NOT NULL, tenant_id TEXT NOT NULL, "
                "thread_id TEXT, user_id TEXT NOT NULL, roles JSONB NOT NULL, model_id TEXT NOT NULL, "
                "model_sha256 TEXT NOT NULL, sanitized_query_hash TEXT NOT NULL, route TEXT NOT NULL, "
                "retrieved_doc_ids JSONB NOT NULL, validated_sql TEXT, policy_violations JSONB NOT NULL, "
                "latency_ms INTEGER NOT NULL, tokens_used INTEGER NOT NULL, status TEXT NOT NULL, "
                "reasoning_excerpt TEXT)"
            ))
            c.execute(text("CREATE INDEX IF NOT EXISTS idx_audit_user_ts ON audit_logs (user_id, timestamp)"))
            c.execute(text("CREATE INDEX IF NOT EXISTS idx_audit_req ON audit_logs (request_id)"))
            if self._is_sqlite:
                # Enforce append-only semantics in SQLite as well via triggers
                c.execute(text(
                    "CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs "
                    "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
                ))
                c.execute(text(
                    "CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs "
                    "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
                ))

            c.execute(text(
                "CREATE TABLE IF NOT EXISTS thread_registry ("
                "thread_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, "
                "created_at TEXT NOT NULL, last_active_at TEXT NOT NULL, expires_at TEXT NOT NULL)"
            ))

            c.execute(text(
                "CREATE TABLE IF NOT EXISTS hitl_approvals ("
                "thread_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, tenant_id TEXT NOT NULL DEFAULT 'default', "
                "requester_user_id TEXT NOT NULL, approver_roles TEXT NOT NULL, "
                "allow_self_approval INTEGER NOT NULL DEFAULT 0, "
                "reason TEXT NOT NULL, action_summary TEXT NOT NULL, status TEXT NOT NULL, "
                "decided_by TEXT, decision_note TEXT, created_at TEXT NOT NULL, decided_at TEXT, expires_at TEXT)"
            ))

    # ------------------------------------------------------------------ audit
    def _insert_audit(self, rec: AuditRecord) -> None:
        sql = text(
            "INSERT INTO audit_logs (timestamp, request_id, tenant_id, thread_id, user_id, roles, model_id, "
            "model_sha256, sanitized_query_hash, route, retrieved_doc_ids, validated_sql, policy_violations, "
            "latency_ms, tokens_used, status, reasoning_excerpt) VALUES (:timestamp, :request_id, :tenant_id, "
            ":thread_id, :user_id, :roles, :model_id, :model_sha256, :sanitized_query_hash, :route, "
            ":retrieved_doc_ids, :validated_sql, :policy_violations, :latency_ms, :tokens_used, :status, "
            ":reasoning_excerpt)"
        )
        with self._engine.begin() as c:
            c.execute(
                sql,
                {
                    "timestamp": rec.timestamp,
                    "request_id": rec.request_id,
                    "tenant_id": rec.tenant_id,
                    "thread_id": rec.thread_id,
                    "user_id": rec.user_id,
                    "roles": json.dumps(rec.roles),
                    "model_id": rec.model_id,
                    "model_sha256": rec.model_sha256,
                    "sanitized_query_hash": rec.sanitized_query_hash,
                    "route": rec.route,
                    "retrieved_doc_ids": json.dumps(rec.retrieved_doc_ids),
                    "validated_sql": rec.validated_sql,
                    "policy_violations": json.dumps(rec.policy_violations),
                    "latency_ms": rec.latency_ms,
                    "tokens_used": rec.tokens_used,
                    "status": rec.status,
                    "reasoning_excerpt": rec.reasoning_excerpt,
                },
            )

    async def append(self, rec: AuditRecord) -> None:
        await asyncio.to_thread(self._insert_audit, rec)

    def _tokens_today(self, user_id: str) -> int:
        day_start = dt.datetime.now(dt.UTC).replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
        with self._engine.connect() as c:
            val = c.execute(
                text("SELECT COALESCE(SUM(tokens_used), 0) FROM audit_logs WHERE user_id = :u AND timestamp >= :d"),
                {"u": user_id, "d": day_start},
            ).scalar()
        return int(val or 0)

    async def tokens_used_today(self, user_id: str) -> int:
        return await asyncio.to_thread(self._tokens_today, user_id)

    def _query_logs(
        self,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: dict[str, Any] = {"limit": min(max(limit, 1), 500), "offset": max(offset, 0)}
        if tenant_id:
            clauses.append("tenant_id = :tenant_id")
            params["tenant_id"] = tenant_id
        if user_id:
            clauses.append("user_id = :user_id")
            params["user_id"] = user_id
        if status:
            clauses.append("status = :status")
            params["status"] = status
        sql = text(
            f"SELECT id, timestamp, request_id, tenant_id, thread_id, user_id, roles, model_id, model_sha256, "
            f"sanitized_query_hash, route, retrieved_doc_ids, validated_sql, policy_violations, latency_ms, "
            f"tokens_used, status FROM audit_logs WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT :limit OFFSET :offset"
        )
        with self._engine.connect() as c:
            rows = c.execute(sql, params).mappings().all()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            for k in ("roles", "retrieved_doc_ids", "policy_violations"):
                if isinstance(item[k], str):
                    item[k] = json.loads(item[k])
            if isinstance(item["timestamp"], dt.datetime):
                item["timestamp"] = item["timestamp"].isoformat()
            out.append(item)
        return out

    async def list_logs(
        self,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(
            self._query_logs, tenant_id=tenant_id, user_id=user_id, status=status, limit=limit, offset=offset
        )

    # ------------------------------------------------------------ thread ownership
    def _touch_thread(self, thread_id: str, user_id: str, tenant_id: str, ttl_days: int) -> None:
        now = dt.datetime.now(dt.UTC)
        exp = now + dt.timedelta(days=ttl_days)
        with self._engine.begin() as c:
            row = c.execute(
                text("SELECT user_id FROM thread_registry WHERE thread_id = :t"), {"t": thread_id}
            ).first()
            if row is not None and row[0] != user_id:
                raise PermissionError(f"thread '{thread_id}' is owned by another user")
            if row is None:
                c.execute(
                    text(
                        "INSERT INTO thread_registry (thread_id, user_id, tenant_id, created_at, last_active_at, expires_at) "
                        "VALUES (:t, :u, :ten, :now, :now, :exp)"
                    ),
                    {"t": thread_id, "u": user_id, "ten": tenant_id, "now": now.isoformat(), "exp": exp.isoformat()},
                )
            else:
                c.execute(
                    text("UPDATE thread_registry SET last_active_at = :now, expires_at = :exp WHERE thread_id = :t"),
                    {"t": thread_id, "now": now.isoformat(), "exp": exp.isoformat()},
                )

    async def register_or_verify_thread(self, thread_id: str, user_id: str, tenant_id: str, ttl_days: int = 30) -> None:
        await asyncio.to_thread(self._touch_thread, thread_id, user_id, tenant_id, ttl_days)

    def _expired_threads(self) -> list[str]:
        now = dt.datetime.now(dt.UTC).isoformat()
        with self._engine.begin() as c:
            rows = c.execute(text("SELECT thread_id FROM thread_registry WHERE expires_at < :now"), {"now": now}).all()
            ids = [r[0] for r in rows]
            if ids:
                c.execute(text("DELETE FROM thread_registry WHERE expires_at < :now"), {"now": now})
        return ids

    async def purge_expired_threads(self) -> list[str]:
        return await asyncio.to_thread(self._expired_threads)

    # -------------------------------------------------------------- HITL approvals
    def _save_approval(self, rec: ApprovalRecord) -> None:
        with self._engine.begin() as c:
            existing = c.execute(
                text("SELECT request_id, status FROM hitl_approvals WHERE thread_id = :t"),
                {"t": rec.thread_id},
            ).first()
            # Idempotent on LangGraph interrupt() node re-execution: never reset a decided
            # or already-recorded approval for the same request_id back to pending.
            if existing is not None and existing[0] == rec.request_id:
                return
            c.execute(text("DELETE FROM hitl_approvals WHERE thread_id = :t"), {"t": rec.thread_id})
            c.execute(
                text(
                    "INSERT INTO hitl_approvals (thread_id, request_id, tenant_id, requester_user_id, approver_roles, "
                    "allow_self_approval, reason, action_summary, status, decided_by, decision_note, created_at, "
                    "decided_at, expires_at) VALUES (:thread_id, :request_id, :tenant_id, :requester_user_id, "
                    ":approver_roles, :allow_self_approval, :reason, :action_summary, :status, :decided_by, "
                    ":decision_note, :created_at, :decided_at, :expires_at)"
                ),
                {
                    "thread_id": rec.thread_id,
                    "request_id": rec.request_id,
                    "tenant_id": rec.tenant_id,
                    "requester_user_id": rec.requester_user_id,
                    "approver_roles": json.dumps(rec.approver_roles),
                    "allow_self_approval": 1 if rec.allow_self_approval else 0,
                    "reason": rec.reason,
                    "action_summary": json.dumps(rec.action_summary),
                    "status": rec.status,
                    "decided_by": rec.decided_by,
                    "decision_note": rec.decision_note,
                    "created_at": rec.created_at,
                    "decided_at": rec.decided_at,
                    "expires_at": rec.expires_at,
                },
            )

    async def save_approval(self, rec: ApprovalRecord) -> None:
        await asyncio.to_thread(self._save_approval, rec)

    @staticmethod
    def _row_to_approval(row: Any) -> ApprovalRecord:
        return ApprovalRecord(
            thread_id=row["thread_id"],
            request_id=row["request_id"],
            tenant_id=row["tenant_id"],
            requester_user_id=row["requester_user_id"],
            approver_roles=json.loads(row["approver_roles"]),
            allow_self_approval=bool(row["allow_self_approval"]),
            reason=row["reason"],
            action_summary=json.loads(row["action_summary"]),
            status=row["status"],
            decided_by=row["decided_by"],
            decision_note=row["decision_note"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
            expires_at=row["expires_at"],
        )

    def _get_approval(self, thread_id: str) -> ApprovalRecord | None:
        with self._engine.connect() as c:
            row = c.execute(
                text("SELECT * FROM hitl_approvals WHERE thread_id = :t"), {"t": thread_id}
            ).mappings().first()
        return self._row_to_approval(row) if row else None

    async def get_approval(self, thread_id: str) -> ApprovalRecord | None:
        return await asyncio.to_thread(self._get_approval, thread_id)

    def _list_approvals(self, status: str | None = None, tenant_id: str | None = None) -> list[ApprovalRecord]:
        clauses = ["1=1"]
        params: dict[str, Any] = {}
        if status:
            clauses.append("status = :s")
            params["s"] = status
        if tenant_id:
            clauses.append("tenant_id = :ten")
            params["ten"] = tenant_id
        q = f"SELECT * FROM hitl_approvals WHERE {' AND '.join(clauses)} ORDER BY created_at DESC"
        with self._engine.connect() as c:
            rows = c.execute(text(q), params).mappings().all()
        return [self._row_to_approval(r) for r in rows]

    async def list_approvals(self, status: str | None = None, tenant_id: str | None = None) -> list[ApprovalRecord]:
        return await asyncio.to_thread(self._list_approvals, status, tenant_id)

    def _decide_approval(self, thread_id: str, status: str, decided_by: str, note: str | None) -> bool:
        with self._engine.begin() as c:
            res = c.execute(
                text(
                    "UPDATE hitl_approvals SET status = :s, decided_by = :by, decision_note = :n, decided_at = :at "
                    "WHERE thread_id = :t AND status = 'pending'"
                ),
                {"s": status, "by": decided_by, "n": note, "at": dt.datetime.now(dt.UTC).isoformat(), "t": thread_id},
            )
            return (res.rowcount or 0) == 1

    async def decide_approval(self, thread_id: str, status: str, decided_by: str, note: str | None = None) -> bool:
        return await asyncio.to_thread(self._decide_approval, thread_id, status, decided_by, note)

    async def close(self) -> None:
        self._engine.dispose()
