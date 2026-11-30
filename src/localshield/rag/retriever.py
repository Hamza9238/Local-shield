"""Hybrid retrieval: dense + BM25 → RRF → rerank → relevance threshold (ACL on every leg)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from localshield.config.schemas import RetrievalConfig
from localshield.models.embeddings import Embedder
from localshield.rag.bm25 import rrf_fuse
from localshield.rag.reranker import Reranker, lexical_relevance
from localshield.rag.types import ACLFilter, EmbeddingFingerprint, ScoredChunk, matches_acl
from localshield.rag.vectorstore import BaseVectorStoreAdapter

log = logging.getLogger("localshield.rag")


@dataclass
class RetrievalResult:
    chunks: list[ScoredChunk] = field(default_factory=list)
    top_score: float = 0.0
    insufficient: bool = True
    acl_violations_dropped: int = 0


class HybridRetriever:
    def __init__(
        self,
        cfg: RetrievalConfig,
        store: BaseVectorStoreAdapter,
        embedder: Embedder,
        reranker: Reranker | None,
        *,
        fingerprint_lock: bool = True,
        min_relevance_override: float | None = None,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.embedder = embedder
        self.reranker = reranker
        self.fingerprint_lock = fingerprint_lock
        self.min_relevance = cfg.min_relevance_score if min_relevance_override is None else min_relevance_override
        self._fp_ok = False

    @property
    def fingerprint(self) -> EmbeddingFingerprint:
        return EmbeddingFingerprint(embedding_model_id=self.embedder.model_id, dimensions=self.embedder.dimensions)

    async def retrieve(self, query: str, acl: ACLFilter) -> RetrievalResult:
        if self.fingerprint_lock and not self._fp_ok:
            await self.store.verify_fingerprint(self.fingerprint)  # raises EmbeddingMismatchError
            self._fp_ok = True
        k = self.cfg.initial_top_k
        qvec = (await self.embedder.embed([query]))[0]
        dense = await self.store.dense_search(qvec, acl, k)
        rankings = [[h.record.chunk_id for h in dense]]
        pool = {h.record.chunk_id: h for h in dense}
        if self.cfg.hybrid_search_enabled:
            lex = await self.store.lexical_search(query, acl, k, self.cfg.lexical_scan_limit)
            rankings.append([h.record.chunk_id for h in lex])
            for h in lex:
                pool.setdefault(h.record.chunk_id, h)
        fused = [pool[cid] for cid, _ in rrf_fuse(rankings, self.cfg.rrf_k)][:k]

        # Defence in depth: re-verify ACL on every candidate regardless of backend behaviour.
        safe = [h for h in fused if matches_acl(h.record, acl)]
        dropped = len(fused) - len(safe)
        if dropped:
            log.error("ACL post-filter dropped %d chunk(s) the backend should have excluded", dropped)
        if not safe:
            return RetrievalResult(acl_violations_dropped=dropped)

        if self.cfg.reranker_enabled and self.reranker is not None:
            ranked = await self.reranker.rerank(query, safe, self.cfg.rerank_top_n)
        else:  # keep RRF order, but score relevance lexically so the threshold is meaningful
            ranked = [
                ScoredChunk(record=h.record, score=lexical_relevance(query, h.record.text))
                for h in safe[: self.cfg.rerank_top_n]
            ]
        kept = [h for h in ranked if h.score >= self.min_relevance]
        top = max((h.score for h in ranked), default=0.0)
        return RetrievalResult(chunks=kept, top_score=top, insufficient=not kept, acl_violations_dropped=dropped)
