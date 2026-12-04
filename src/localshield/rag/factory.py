"""Factory for vector store, reranker, hybrid retriever, and ingestion service."""

from __future__ import annotations

import os
from pathlib import Path

from localshield.config.schemas import AppConfig
from localshield.models.factory import ModelFactory
from localshield.rag.ingestion import IngestionService
from localshield.rag.reranker import FallbackReranker, HTTPReranker, LexicalReranker, Reranker
from localshield.rag.retriever import HybridRetriever
from localshield.rag.vectorstore import BaseVectorStoreAdapter, MemoryVectorStore


def build_vector_store(cfg: AppConfig, data_dir: str | Path = ".localshield") -> BaseVectorStoreAdapter:
    vs = cfg.rag.vector_store
    if vs.backend == "memory":
        return MemoryVectorStore(path=vs.path)
    if vs.backend == "qdrant":
        from localshield.rag.store_qdrant import QdrantVectorStore

        url = os.environ.get(vs.url_env or "QDRANT_URL", "http://localhost:6333")
        api_key = os.environ.get(vs.api_key_env) if vs.api_key_env else None
        try:
            return QdrantVectorStore(url=url, collection=vs.collection, api_key=api_key)
        except RuntimeError as e:
            raise RuntimeError(
                "VECTOR_BACKEND=qdrant needs `pip install 'localshield[qdrant]'` "
                "(or set VECTOR_BACKEND=memory in .env for local demos)."
            ) from e
    if vs.backend == "pgvector":
        from localshield.rag.store_pgvector import PgVectorStore

        url = os.environ.get(vs.url_env or "LOCALSHIELD_INTERNAL_DB_URL", "")
        if not url:
            raise RuntimeError(f"pgvector requires env var '{vs.url_env or 'LOCALSHIELD_INTERNAL_DB_URL'}'")
        try:
            return PgVectorStore(url=url, collection=vs.collection)
        except RuntimeError as e:
            raise RuntimeError(
                "VECTOR_BACKEND=pgvector needs `pip install 'localshield[postgres]'` "
                "(or set VECTOR_BACKEND=memory in .env for local demos)."
            ) from e
    if vs.backend == "chroma":
        from localshield.rag.store_chroma import ChromaVectorStore

        path = vs.path or str(Path(data_dir) / "chroma")
        try:
            return ChromaVectorStore(path=path, collection=vs.collection)
        except RuntimeError as e:
            raise RuntimeError(
                "VECTOR_BACKEND=chroma needs `pip install 'localshield[chroma]'` "
                "(or set VECTOR_BACKEND=memory in .env for local demos)."
            ) from e
    raise ValueError(f"unsupported vector_store backend '{vs.backend}'")


def build_reranker(cfg: AppConfig, models: ModelFactory) -> Reranker:
    if not cfg.rag.retrieval.reranker_enabled:
        return LexicalReranker()
    try:
        entry = models.entry("reranker")
        return FallbackReranker(HTTPReranker(entry, transport=models._transport))
    except KeyError:
        return LexicalReranker()


def build_rag_stack(
    cfg: AppConfig,
    models: ModelFactory,
    *,
    store: BaseVectorStoreAdapter | None = None,
    reranker: Reranker | None = None,
    data_dir: str | Path = ".localshield",
) -> tuple[BaseVectorStoreAdapter, HybridRetriever, IngestionService]:
    vs = store or build_vector_store(cfg, data_dir=data_dir)
    rr = reranker or build_reranker(cfg, models)
    embedder = models.embedder()
    retriever = HybridRetriever(
        cfg.rag.retrieval,
        vs,
        embedder,
        rr,
        fingerprint_lock=cfg.rag.embedding_fingerprint_lock,
        min_relevance_override=cfg.policies.grounding_policy.min_relevance_score,
    )
    ingestion = IngestionService(cfg.rag, cfg.roles, vs, embedder)
    return vs, retriever, ingestion
