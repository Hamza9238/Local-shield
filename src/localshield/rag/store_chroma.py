"""ChromaDB backend (lightweight local development)."""

from __future__ import annotations

import asyncio
from typing import Any

from localshield.rag.types import ACLFilter, ChunkRecord, EmbeddingFingerprint, ScoredChunk, matches_acl
from localshield.rag.vectorstore import BaseVectorStoreAdapter

_ROLE_PREFIX = "role__"


def _where(acl: ACLFilter) -> dict[str, Any]:
    ors: list[dict[str, Any]] = [{f"{_ROLE_PREFIX}{r}": True} for r in acl.roles]
    ors.append({"owner_id": acl.user_id})
    owner_or_role: dict[str, Any] = ors[0] if len(ors) == 1 else {"$or": ors}
    classes = list(acl.allowed_classifications) or ["__none__"]
    return {"$and": [{"tenant_id": acl.tenant_id}, {"classification": {"$in": classes}}, owner_or_role]}


class ChromaVectorStore(BaseVectorStoreAdapter):
    def __init__(self, path: str, collection: str) -> None:
        try:
            import chromadb  # type: ignore[import-not-found]
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("install localshield[chroma] to use the Chroma backend") from e
        self._chroma = chromadb.PersistentClient(path=path)
        self._name = collection
        self._col: Any = None

    def _get(self) -> Any:
        if self._col is None:
            self._col = self._chroma.get_or_create_collection(self._name, metadata={"hnsw:space": "cosine"})
        return self._col

    @staticmethod
    def _meta(c: ChunkRecord) -> dict[str, Any]:
        m: dict[str, Any] = {
            "doc_id": c.doc_id, "chunk_index": c.chunk_index, "source_name": c.source_name,
            "content_sha256": c.content_sha256, "acl_sha256": c.acl_sha256, "tenant_id": c.tenant_id,
            "visibility": c.visibility, "owner_id": c.owner_id or "", "classification": c.classification,
            "ingested_at": c.ingested_at,
        }
        m.update({f"{_ROLE_PREFIX}{r}": True for r in c.allowed_roles})
        return m

    @staticmethod
    def _rec(cid: str, doc: str, m: dict[str, Any]) -> ChunkRecord:
        return ChunkRecord(
            chunk_id=cid, doc_id=m["doc_id"], chunk_index=int(m["chunk_index"]), text=doc, source_name=m["source_name"],
            content_sha256=m["content_sha256"], acl_sha256=m.get("acl_sha256", ""), tenant_id=m["tenant_id"],
            visibility=m["visibility"], allowed_roles=sorted(k[len(_ROLE_PREFIX):] for k in m if k.startswith(_ROLE_PREFIX)),
            owner_id=m.get("owner_id") or None, classification=m["classification"], ingested_at=m["ingested_at"],
        )

    async def get_fingerprint(self) -> EmbeddingFingerprint | None:
        md = await asyncio.to_thread(lambda: self._get().metadata or {})
        if "embedding_model_id" in md:
            return EmbeddingFingerprint(embedding_model_id=md["embedding_model_id"], dimensions=int(md["dimensions"]))
        return None

    async def ensure_collection(self, fingerprint: EmbeddingFingerprint) -> None:
        await self.verify_fingerprint(fingerprint)
        if await self.get_fingerprint() is None:
            def run() -> None:
                self._chroma.delete_collection(self._name)
                self._col = self._chroma.create_collection(
                    self._name,
                    metadata={"hnsw:space": "cosine", "embedding_model_id": fingerprint.embedding_model_id,
                              "dimensions": fingerprint.dimensions},
                )
            await asyncio.to_thread(run)

    async def upsert(self, chunks: list[ChunkRecord], vectors: list[list[float]]) -> None:
        await asyncio.to_thread(
            lambda: self._get().upsert(
                ids=[c.chunk_id for c in chunks], embeddings=vectors,
                documents=[c.text for c in chunks], metadatas=[self._meta(c) for c in chunks],
            )
        )

    async def dense_search(self, vector: list[float], acl: ACLFilter, k: int) -> list[ScoredChunk]:
        def run() -> list[ScoredChunk]:
            res = self._get().query(query_embeddings=[vector], n_results=k, where=_where(acl))
            out = []
            for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0], strict=True):
                out.append(ScoredChunk(record=self._rec(cid, doc, meta), score=1.0 - float(dist)))
            return out

        return [h for h in await asyncio.to_thread(run) if matches_acl(h.record, acl)]

    async def scroll(self, acl: ACLFilter, limit: int) -> list[ChunkRecord]:
        def run() -> list[ChunkRecord]:
            res = self._get().get(where=_where(acl), limit=limit)
            return [self._rec(i, d, m) for i, d, m in zip(res["ids"], res["documents"], res["metadatas"], strict=True)]

        return [r for r in await asyncio.to_thread(run) if matches_acl(r, acl)]

    async def delete_doc(self, doc_id: str, keep_chunk_ids: set[str] | None = None) -> int:
        keep = keep_chunk_ids or set()

        def run() -> int:
            res = self._get().get(where={"doc_id": doc_id})
            gone = [i for i in res["ids"] if i not in keep]
            if gone:
                self._get().delete(ids=gone)
            return len(gone)

        return await asyncio.to_thread(run)

    async def doc_state(self, doc_id: str) -> tuple[str, str] | None:
        res = await asyncio.to_thread(lambda: self._get().get(where={"doc_id": doc_id}, limit=1))
        if not res["ids"]:
            return None
        m = res["metadatas"][0]
        return m["content_sha256"], m.get("acl_sha256", "")

    async def list_docs(self, tenant_id: str, source_name: str | None = None) -> dict[str, str]:
        where: dict[str, Any] = {"tenant_id": tenant_id}
        if source_name:
            where = {"$and": [where, {"source_name": source_name}]}
        res = await asyncio.to_thread(lambda: self._get().get(where=where))
        return {m["doc_id"]: m["source_name"] for m in res["metadatas"]}

    async def reset(self) -> None:
        def run() -> None:
            try:
                self._chroma.delete_collection(self._name)
            except Exception:  # noqa: BLE001
                pass
            self._col = None

        await asyncio.to_thread(run)
