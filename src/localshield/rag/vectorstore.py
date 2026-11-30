"""Vector-store adapter interface plus an in-memory implementation (tests / tiny deployments)."""

from __future__ import annotations

import json
import math
from abc import ABC, abstractmethod
from pathlib import Path

from localshield.rag.bm25 import BM25Index
from localshield.rag.types import (
    ACLFilter,
    ChunkRecord,
    EmbeddingFingerprint,
    EmbeddingMismatchError,
    ScoredChunk,
    matches_acl,
)


class BaseVectorStoreAdapter(ABC):
    """Every read method REQUIRES an :class:`ACLFilter` and pushes it into the backend query."""

    @abstractmethod
    async def get_fingerprint(self) -> EmbeddingFingerprint | None: ...

    @abstractmethod
    async def ensure_collection(self, fingerprint: EmbeddingFingerprint) -> None:
        """Create the index (storing the fingerprint) or verify an existing one matches."""

    @abstractmethod
    async def upsert(self, chunks: list[ChunkRecord], vectors: list[list[float]]) -> None: ...

    @abstractmethod
    async def dense_search(self, vector: list[float], acl: ACLFilter, k: int) -> list[ScoredChunk]: ...

    @abstractmethod
    async def scroll(self, acl: ACLFilter, limit: int) -> list[ChunkRecord]:
        """ACL-filtered scan (feeds the default BM25 implementation)."""

    @abstractmethod
    async def delete_doc(self, doc_id: str, keep_chunk_ids: set[str] | None = None) -> int: ...

    @abstractmethod
    async def doc_state(self, doc_id: str) -> tuple[str, str] | None:
        """``(content_sha256, acl_sha256)`` for a stored doc, or None."""

    @abstractmethod
    async def list_docs(self, tenant_id: str, source_name: str | None = None) -> dict[str, str]:
        """``doc_id -> source_name`` for a tenant (used for ghost-document cleanup)."""

    @abstractmethod
    async def reset(self) -> None:
        """Drop all data and the stored fingerprint (used by ``shield reindex``)."""

    async def lexical_search(self, query: str, acl: ACLFilter, k: int, scan_limit: int = 5000) -> list[ScoredChunk]:
        """Default BM25 over an ACL-filtered scan. Backends may override with native FTS."""
        cands = await self.scroll(acl, scan_limit)
        if not cands:
            return []
        scores = BM25Index([c.text for c in cands]).scores(query)
        ranked = sorted(zip(cands, scores, strict=True), key=lambda x: x[1], reverse=True)
        return [ScoredChunk(record=c, score=s) for c, s in ranked[:k] if s > 0]

    async def verify_fingerprint(self, fingerprint: EmbeddingFingerprint) -> None:
        stored = await self.get_fingerprint()
        if stored is not None and stored != fingerprint:
            raise EmbeddingMismatchError(
                f"Embedding model mismatch: index built with {stored.embedding_model_id} "
                f"({stored.dimensions}d) but config uses {fingerprint.embedding_model_id} "
                f"({fingerprint.dimensions}d). Run `shield reindex` before querying."
            )

    async def close(self) -> None:  # noqa: B027
        return None


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class MemoryVectorStore(BaseVectorStoreAdapter):
    def __init__(self, path: str | None = None) -> None:
        self._path = Path(path) if path else None
        self._records: dict[str, ChunkRecord] = {}
        self._vectors: dict[str, list[float]] = {}
        self._fp: EmbeddingFingerprint | None = None
        if self._path and self._path.exists():
            data = json.loads(self._path.read_text(encoding="utf-8"))
            self._fp = EmbeddingFingerprint(**data["fingerprint"]) if data.get("fingerprint") else None
            for item in data.get("chunks", []):
                rec = ChunkRecord(**item["record"])
                self._records[rec.chunk_id] = rec
                self._vectors[rec.chunk_id] = item["vector"]

    def _persist(self) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "fingerprint": self._fp.model_dump() if self._fp else None,
            "chunks": [{"record": r.model_dump(), "vector": self._vectors[i]} for i, r in self._records.items()],
        }
        self._path.write_text(json.dumps(payload), encoding="utf-8")

    async def get_fingerprint(self) -> EmbeddingFingerprint | None:
        return self._fp

    async def ensure_collection(self, fingerprint: EmbeddingFingerprint) -> None:
        await self.verify_fingerprint(fingerprint)
        if self._fp is None:
            self._fp = fingerprint
            self._persist()

    async def upsert(self, chunks: list[ChunkRecord], vectors: list[list[float]]) -> None:
        for c, v in zip(chunks, vectors, strict=True):
            self._records[c.chunk_id] = c
            self._vectors[c.chunk_id] = v
        self._persist()

    async def dense_search(self, vector: list[float], acl: ACLFilter, k: int) -> list[ScoredChunk]:
        hits = [
            ScoredChunk(record=r, score=_cos(vector, self._vectors[cid]))
            for cid, r in self._records.items()
            if matches_acl(r, acl)  # pre-filter: ACL applied BEFORE ranking
        ]
        return sorted(hits, key=lambda h: h.score, reverse=True)[:k]

    async def scroll(self, acl: ACLFilter, limit: int) -> list[ChunkRecord]:
        return [r for r in self._records.values() if matches_acl(r, acl)][:limit]

    async def delete_doc(self, doc_id: str, keep_chunk_ids: set[str] | None = None) -> int:
        keep = keep_chunk_ids or set()
        gone = [cid for cid, r in self._records.items() if r.doc_id == doc_id and cid not in keep]
        for cid in gone:
            self._records.pop(cid, None)
            self._vectors.pop(cid, None)
        if gone:
            self._persist()
        return len(gone)

    async def doc_state(self, doc_id: str) -> tuple[str, str] | None:
        for r in self._records.values():
            if r.doc_id == doc_id:
                return r.content_sha256, r.acl_sha256
        return None

    async def list_docs(self, tenant_id: str, source_name: str | None = None) -> dict[str, str]:
        return {
            r.doc_id: r.source_name
            for r in self._records.values()
            if r.tenant_id == tenant_id and (source_name is None or r.source_name == source_name)
        }

    async def reset(self) -> None:
        self._records.clear()
        self._vectors.clear()
        self._fp = None
        self._persist()
