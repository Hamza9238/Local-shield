"""Modular RAG: ACL-filtered vector stores, hybrid retrieval, reranking, and ingestion."""

from localshield.rag.factory import build_rag_stack, build_reranker, build_vector_store
from localshield.rag.ingestion import IngestionService, IngestReport, SyncReport
from localshield.rag.retriever import HybridRetriever, RetrievalResult
from localshield.rag.types import (
    ACLFilter,
    ChunkRecord,
    DocACL,
    EmbeddingFingerprint,
    EmbeddingMismatchError,
    ScoredChunk,
    matches_acl,
)
from localshield.rag.vectorstore import BaseVectorStoreAdapter, MemoryVectorStore

__all__ = [
    "ACLFilter", "BaseVectorStoreAdapter", "ChunkRecord", "DocACL", "EmbeddingFingerprint",
    "EmbeddingMismatchError", "HybridRetriever", "IngestReport", "IngestionService",
    "MemoryVectorStore", "RetrievalResult", "ScoredChunk", "SyncReport",
    "build_rag_stack", "build_reranker", "build_vector_store", "matches_acl",
]
