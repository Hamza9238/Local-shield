"""Qdrant backend (default). ACL filter is pushed down into every Qdrant query."""

from __future__ import annotations

import uuid
from typing import Any

from localshield.rag.types import ACLFilter, ChunkRecord, EmbeddingFingerprint, ScoredChunk, matches_acl
from localshield.rag.vectorstore import BaseVectorStoreAdapter

_NS = uuid.UUID("6f1c1f58-5f0e-4a4b-9a55-0c7d6b1e0a11")


def _pid(chunk_id: str) -> str:
    return str(uuid.uuid5(_NS, chunk_id))


class QdrantVectorStore(BaseVectorStoreAdapter):
    def __init__(self, url: str, collection: str, api_key: str | None = None) -> None:
        try:
            from qdrant_client import AsyncQdrantClient  # type: ignore[import-not-found]
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("install localshield[qdrant] to use the Qdrant backend") from e
        self._client = AsyncQdrantClient(url=url, api_key=api_key)
        self._col = collection
        self._meta = f"{collection}__meta"

    # -- filters --------------------------------------------------------------
    @staticmethod
    def _filter(acl: ACLFilter) -> Any:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        return m.Filter(
            must=[
                m.FieldCondition(key="tenant_id", match=m.MatchValue(value=acl.tenant_id)),
                m.FieldCondition(key="classification", match=m.MatchAny(any=list(acl.allowed_classifications) or ["__none__"])),
                m.Filter(
                    should=[
                        m.FieldCondition(key="allowed_roles", match=m.MatchAny(any=list(acl.roles) or ["__none__"])),
                        m.FieldCondition(key="owner_id", match=m.MatchValue(value=acl.user_id)),
                    ]
                ),
            ]
        )

    @staticmethod
    def _rec(payload: dict[str, Any]) -> ChunkRecord:
        return ChunkRecord(**payload)

    # -- meta / fingerprint ------------------------------------------------------
    async def get_fingerprint(self) -> EmbeddingFingerprint | None:
        if not await self._client.collection_exists(self._meta):
            return None
        pts = await self._client.retrieve(self._meta, ids=[_pid("__fingerprint__")], with_payload=True)
        return EmbeddingFingerprint(**pts[0].payload) if pts else None

    async def ensure_collection(self, fingerprint: EmbeddingFingerprint) -> None:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        await self.verify_fingerprint(fingerprint)
        if not await self._client.collection_exists(self._col):
            await self._client.create_collection(
                self._col, vectors_config=m.VectorParams(size=fingerprint.dimensions, distance=m.Distance.COSINE)
            )
            for key in ("tenant_id", "classification", "allowed_roles", "owner_id", "doc_id", "source_name"):
                await self._client.create_payload_index(self._col, key, m.PayloadSchemaType.KEYWORD)
        if not await self._client.collection_exists(self._meta):
            await self._client.create_collection(self._meta, vectors_config=m.VectorParams(size=1, distance=m.Distance.COSINE))
            await self._client.upsert(
                self._meta,
                [m.PointStruct(id=_pid("__fingerprint__"), vector=[1.0], payload=fingerprint.model_dump())],
            )

    # -- writes ---------------------------------------------------------------------
    async def upsert(self, chunks: list[ChunkRecord], vectors: list[list[float]]) -> None:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        points = [m.PointStruct(id=_pid(c.chunk_id), vector=v, payload=c.model_dump()) for c, v in zip(chunks, vectors, strict=True)]
        for i in range(0, len(points), 128):
            await self._client.upsert(self._col, points[i : i + 128])

    async def delete_doc(self, doc_id: str, keep_chunk_ids: set[str] | None = None) -> int:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        must = [m.FieldCondition(key="doc_id", match=m.MatchValue(value=doc_id))]
        must_not = [m.HasIdCondition(has_id=[_pid(c) for c in keep_chunk_ids])] if keep_chunk_ids else None
        flt = m.Filter(must=must, must_not=must_not)
        n = (await self._client.count(self._col, count_filter=flt, exact=True)).count
        if n:
            await self._client.delete(self._col, points_selector=m.FilterSelector(filter=flt))
        return n

    async def reset(self) -> None:
        for name in (self._col, self._meta):
            if await self._client.collection_exists(name):
                await self._client.delete_collection(name)

    # -- reads -------------------------------------------------------------------------
    async def dense_search(self, vector: list[float], acl: ACLFilter, k: int) -> list[ScoredChunk]:
        res = await self._client.query_points(
            self._col, query=vector, query_filter=self._filter(acl), limit=k, with_payload=True
        )
        out = [ScoredChunk(record=self._rec(p.payload or {}), score=float(p.score)) for p in res.points]
        return [h for h in out if matches_acl(h.record, acl)]

    async def scroll(self, acl: ACLFilter, limit: int) -> list[ChunkRecord]:
        out: list[ChunkRecord] = []
        offset = None
        while len(out) < limit:
            pts, offset = await self._client.scroll(
                self._col, scroll_filter=self._filter(acl), limit=min(256, limit - len(out)), offset=offset, with_payload=True
            )
            out += [self._rec(p.payload or {}) for p in pts]
            if offset is None:
                break
        return [r for r in out if matches_acl(r, acl)]

    async def doc_state(self, doc_id: str) -> tuple[str, str] | None:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        pts, _ = await self._client.scroll(
            self._col,
            scroll_filter=m.Filter(must=[m.FieldCondition(key="doc_id", match=m.MatchValue(value=doc_id))]),
            limit=1,
            with_payload=True,
        )
        if not pts:
            return None
        p = pts[0].payload or {}
        return p.get("content_sha256", ""), p.get("acl_sha256", "")

    async def list_docs(self, tenant_id: str, source_name: str | None = None) -> dict[str, str]:
        from qdrant_client import models as m  # type: ignore[import-not-found]

        must = [m.FieldCondition(key="tenant_id", match=m.MatchValue(value=tenant_id))]
        if source_name:
            must.append(m.FieldCondition(key="source_name", match=m.MatchValue(value=source_name)))
        out: dict[str, str] = {}
        offset = None
        while True:
            pts, offset = await self._client.scroll(
                self._col, scroll_filter=m.Filter(must=must), limit=512, offset=offset, with_payload=["doc_id", "source_name"]
            )
            for p in pts:
                pl = p.payload or {}
                out[pl.get("doc_id", "")] = pl.get("source_name", "")
            if offset is None:
                break
        return out

    async def close(self) -> None:
        await self._client.close()
