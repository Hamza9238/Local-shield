"""PostgreSQL ``pgvector`` backend (uses the internal Postgres; native FTS for the lexical leg)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import sqlalchemy as sa
from sqlalchemy import text

from localshield.rag.types import ACLFilter, ChunkRecord, EmbeddingFingerprint, ScoredChunk, matches_acl
from localshield.rag.vectorstore import BaseVectorStoreAdapter

_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")

_ACL_SQL = (
    "tenant_id = :tenant AND classification = ANY(CAST(:classes AS text[])) "
    "AND (allowed_roles && CAST(:roles AS text[]) OR owner_id = :uid)"
)


def _vec(v: list[float]) -> str:
    return "[" + ",".join(f"{x:.7g}" for x in v) + "]"


class PgVectorStore(BaseVectorStoreAdapter):
    def __init__(self, url: str, collection: str) -> None:
        if not _IDENT.match(collection):
            raise ValueError("pgvector collection must match ^[a-z_][a-z0-9_]*$")
        self._t = collection
        self._engine = sa.create_engine(url, pool_pre_ping=True)

    def _acl_params(self, acl: ACLFilter) -> dict[str, Any]:
        return {
            "tenant": acl.tenant_id,
            "uid": acl.user_id,
            "roles": list(acl.roles),
            "classes": list(acl.allowed_classifications),
        }

    @staticmethod
    def _rec(row: Any) -> ChunkRecord:
        return ChunkRecord(
            chunk_id=row.chunk_id, doc_id=row.doc_id, chunk_index=row.chunk_index, text=row.text,
            source_name=row.source_name, content_sha256=row.content_sha256, acl_sha256=row.acl_sha256,
            tenant_id=row.tenant_id, visibility=row.visibility, allowed_roles=list(row.allowed_roles or []),
            owner_id=row.owner_id or None, classification=row.classification, ingested_at=row.ingested_at,
            metadata=row.metadata or {},
        )

    _COLS = (
        "chunk_id, doc_id, chunk_index, text, source_name, content_sha256, acl_sha256, tenant_id, visibility, "
        "allowed_roles, owner_id, classification, ingested_at, metadata"
    )

    async def get_fingerprint(self) -> EmbeddingFingerprint | None:
        def run() -> EmbeddingFingerprint | None:
            with self._engine.connect() as c:
                exists = c.execute(text("SELECT to_regclass(:n)"), {"n": f"{self._t}_meta"}).scalar()
                if not exists:
                    return None
                row = c.execute(text(f"SELECT embedding_model_id, dimensions FROM {self._t}_meta LIMIT 1")).first()
                return EmbeddingFingerprint(embedding_model_id=row[0], dimensions=row[1]) if row else None

        return await asyncio.to_thread(run)

    async def ensure_collection(self, fingerprint: EmbeddingFingerprint) -> None:
        await self.verify_fingerprint(fingerprint)
        d = int(fingerprint.dimensions)

        def run() -> None:
            with self._engine.begin() as c:
                c.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
                c.execute(text(
                    f"CREATE TABLE IF NOT EXISTS {self._t} ("
                    "chunk_id text PRIMARY KEY, doc_id text NOT NULL, chunk_index int NOT NULL, text text NOT NULL,"
                    "source_name text NOT NULL, content_sha256 text NOT NULL, acl_sha256 text NOT NULL DEFAULT '',"
                    "tenant_id text NOT NULL, visibility text NOT NULL, allowed_roles text[] NOT NULL DEFAULT '{}',"
                    "owner_id text, classification text NOT NULL, ingested_at text NOT NULL,"
                    f"metadata jsonb NOT NULL DEFAULT '{{}}', embedding vector({d}) NOT NULL)"
                ))
                c.execute(text(f"CREATE INDEX IF NOT EXISTS {self._t}_doc ON {self._t}(doc_id)"))
                c.execute(text(f"CREATE INDEX IF NOT EXISTS {self._t}_acl ON {self._t}(tenant_id, classification)"))
                c.execute(text(f"CREATE INDEX IF NOT EXISTS {self._t}_roles ON {self._t} USING gin(allowed_roles)"))
                c.execute(text(f"CREATE INDEX IF NOT EXISTS {self._t}_fts ON {self._t} USING gin(to_tsvector('simple', text))"))
                c.execute(text(f"CREATE TABLE IF NOT EXISTS {self._t}_meta (embedding_model_id text, dimensions int)"))
                if not c.execute(text(f"SELECT 1 FROM {self._t}_meta")).first():
                    c.execute(
                        text(f"INSERT INTO {self._t}_meta VALUES (:m, :d)"),
                        {"m": fingerprint.embedding_model_id, "d": d},
                    )

        await asyncio.to_thread(run)

    async def upsert(self, chunks: list[ChunkRecord], vectors: list[list[float]]) -> None:
        rows = [
            {
                **c.model_dump(exclude={"metadata", "allowed_roles"}),
                "allowed_roles": list(c.allowed_roles),
                "metadata": json.dumps(c.metadata),
                "emb": _vec(v),
            }
            for c, v in zip(chunks, vectors, strict=True)
        ]
        sql = text(
            f"INSERT INTO {self._t} ({self._COLS}, embedding) VALUES (:chunk_id, :doc_id, :chunk_index, :text, "
            ":source_name, :content_sha256, :acl_sha256, :tenant_id, :visibility, CAST(:allowed_roles AS text[]), "
            ":owner_id, :classification, :ingested_at, CAST(:metadata AS jsonb), CAST(:emb AS vector)) "
            "ON CONFLICT (chunk_id) DO UPDATE SET text=EXCLUDED.text, content_sha256=EXCLUDED.content_sha256, "
            "acl_sha256=EXCLUDED.acl_sha256, visibility=EXCLUDED.visibility, allowed_roles=EXCLUDED.allowed_roles, "
            "owner_id=EXCLUDED.owner_id, classification=EXCLUDED.classification, tenant_id=EXCLUDED.tenant_id, "
            "ingested_at=EXCLUDED.ingested_at, metadata=EXCLUDED.metadata, embedding=EXCLUDED.embedding"
        )

        def run() -> None:
            with self._engine.begin() as c:
                c.execute(sql, rows)

        await asyncio.to_thread(run)

    async def dense_search(self, vector: list[float], acl: ACLFilter, k: int) -> list[ScoredChunk]:
        sql = text(
            f"SELECT {self._COLS}, 1 - (embedding <=> CAST(:v AS vector)) AS score FROM {self._t} "
            f"WHERE {_ACL_SQL} ORDER BY embedding <=> CAST(:v AS vector) LIMIT :k"
        )

        def run() -> list[ScoredChunk]:
            with self._engine.connect() as c:
                rows = c.execute(sql, {**self._acl_params(acl), "v": _vec(vector), "k": k}).all()
            return [ScoredChunk(record=self._rec(r), score=float(r.score)) for r in rows]

        return [h for h in await asyncio.to_thread(run) if matches_acl(h.record, acl)]

    async def lexical_search(self, query: str, acl: ACLFilter, k: int, scan_limit: int = 5000) -> list[ScoredChunk]:
        sql = text(
            f"SELECT {self._COLS}, ts_rank_cd(to_tsvector('simple', text), websearch_to_tsquery('simple', :q)) AS score "
            f"FROM {self._t} WHERE {_ACL_SQL} AND to_tsvector('simple', text) @@ websearch_to_tsquery('simple', :q) "
            "ORDER BY score DESC LIMIT :k"
        )

        def run() -> list[ScoredChunk]:
            with self._engine.connect() as c:
                rows = c.execute(sql, {**self._acl_params(acl), "q": query, "k": k}).all()
            return [ScoredChunk(record=self._rec(r), score=float(r.score)) for r in rows]

        return [h for h in await asyncio.to_thread(run) if matches_acl(h.record, acl)]

    async def scroll(self, acl: ACLFilter, limit: int) -> list[ChunkRecord]:
        sql = text(f"SELECT {self._COLS} FROM {self._t} WHERE {_ACL_SQL} LIMIT :n")

        def run() -> list[ChunkRecord]:
            with self._engine.connect() as c:
                return [self._rec(r) for r in c.execute(sql, {**self._acl_params(acl), "n": limit}).all()]

        return [r for r in await asyncio.to_thread(run) if matches_acl(r, acl)]

    async def delete_doc(self, doc_id: str, keep_chunk_ids: set[str] | None = None) -> int:
        keep = list(keep_chunk_ids or [])

        def run() -> int:
            with self._engine.begin() as c:
                res = c.execute(
                    text(f"DELETE FROM {self._t} WHERE doc_id = :d AND NOT (chunk_id = ANY(CAST(:keep AS text[])))"),
                    {"d": doc_id, "keep": keep},
                )
                return res.rowcount or 0

        return await asyncio.to_thread(run)

    async def doc_state(self, doc_id: str) -> tuple[str, str] | None:
        def run() -> tuple[str, str] | None:
            with self._engine.connect() as c:
                r = c.execute(text(f"SELECT content_sha256, acl_sha256 FROM {self._t} WHERE doc_id = :d LIMIT 1"), {"d": doc_id}).first()
                return (r[0], r[1]) if r else None

        return await asyncio.to_thread(run)

    async def list_docs(self, tenant_id: str, source_name: str | None = None) -> dict[str, str]:
        def run() -> dict[str, str]:
            q = f"SELECT DISTINCT doc_id, source_name FROM {self._t} WHERE tenant_id = :t"
            params: dict[str, Any] = {"t": tenant_id}
            if source_name:
                q += " AND source_name = :s"
                params["s"] = source_name
            with self._engine.connect() as c:
                return {r[0]: r[1] for r in c.execute(text(q), params)}

        return await asyncio.to_thread(run)

    async def reset(self) -> None:
        def run() -> None:
            with self._engine.begin() as c:
                c.execute(text(f"DROP TABLE IF EXISTS {self._t}"))
                c.execute(text(f"DROP TABLE IF EXISTS {self._t}_meta"))

        await asyncio.to_thread(run)

    async def close(self) -> None:
        self._engine.dispose()
