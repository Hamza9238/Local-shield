"""Rerankers: HTTP cross-encoder (/v1/rerank) with a local lexical fallback."""

from __future__ import annotations

import logging
import math
import os
from typing import Protocol

import httpx

from localshield.config.schemas import ModelEntry
from localshield.rag.bm25 import tokenize
from localshield.rag.types import ScoredChunk

log = logging.getLogger("localshield.rerank")


class Reranker(Protocol):
    async def rerank(self, query: str, chunks: list[ScoredChunk], top_n: int) -> list[ScoredChunk]: ...


def lexical_relevance(query: str, text: str) -> float:
    """Coverage of query terms in ``text`` in [0, 1] (rare terms weigh more via length proxy)."""
    q = set(tokenize(query))
    if not q:
        return 0.0
    t = set(tokenize(text))
    weights = {w: 1.0 + min(len(w), 10) / 10.0 for w in q}
    return sum(weights[w] for w in q if w in t) / sum(weights.values())


class LexicalReranker:
    async def rerank(self, query: str, chunks: list[ScoredChunk], top_n: int) -> list[ScoredChunk]:
        scored = [ScoredChunk(record=c.record, score=lexical_relevance(query, c.record.text)) for c in chunks]
        return sorted(scored, key=lambda c: c.score, reverse=True)[:top_n]


class HTTPReranker:
    """Jina/Cohere/TEI-compatible ``/v1/rerank`` endpoint (e.g. bge-reranker served locally)."""

    def __init__(self, entry: ModelEntry, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._entry = entry
        headers = {}
        if entry.api_key_env and os.environ.get(entry.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[entry.api_key_env]}"
        self._http = httpx.AsyncClient(
            base_url=entry.base_url, headers=headers,
            timeout=httpx.Timeout(entry.timeout_seconds, connect=2.0),
            transport=transport, follow_redirects=False,
        )

    async def rerank(self, query: str, chunks: list[ScoredChunk], top_n: int) -> list[ScoredChunk]:
        r = await self._http.post(
            self._entry.rerank_path,
            json={"model": self._entry.model_id, "query": query, "documents": [c.record.text for c in chunks], "top_n": top_n},
        )
        r.raise_for_status()
        results = r.json()["results"]
        out = []
        for item in results:
            score = float(item.get("relevance_score", item.get("score", 0.0)))
            if not 0.0 <= score <= 1.0:  # raw logits -> probability
                score = 1.0 / (1.0 + math.exp(-score))
            out.append(ScoredChunk(record=chunks[int(item["index"])].record, score=score))
        return sorted(out, key=lambda c: c.score, reverse=True)[:top_n]


class FallbackReranker:
    """Try the primary reranker; degrade to lexical scoring if the endpoint is down."""

    def __init__(self, primary: Reranker | None) -> None:
        self._primary = primary
        self._fallback = LexicalReranker()
        self.degraded = primary is None

    async def rerank(self, query: str, chunks: list[ScoredChunk], top_n: int) -> list[ScoredChunk]:
        if self._primary is not None:
            try:
                res = await self._primary.rerank(query, chunks, top_n)
                self.degraded = False
                return res
            except Exception as e:  # noqa: BLE001
                self.degraded = True
                log.warning("reranker unavailable (%s); using lexical fallback", e.__class__.__name__)
        return await self._fallback.rerank(query, chunks, top_n)
