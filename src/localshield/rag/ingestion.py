"""Idempotent, ACL-enforced document ingestion service with ghost-chunk cleanup."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any

import yaml

from localshield.config.schemas import RAGConfig, RolesConfig
from localshield.models.embeddings import Embedder
from localshield.rag.chunking import chunk_text
from localshield.rag.loaders import LoaderError, load_document, safe_filename
from localshield.rag.types import ChunkRecord, DocACL, EmbeddingFingerprint
from localshield.rag.vectorstore import BaseVectorStoreAdapter

log = logging.getLogger("localshield.ingest")


@dataclass
class IngestReport:
    doc_id: str
    status: str  # ingested | unchanged | deleted | skipped | error
    chunks_written: int = 0
    ghost_chunks_deleted: int = 0
    error: str | None = None


@dataclass
class SyncReport:
    ingested: int = 0
    unchanged: int = 0
    deleted_docs: int = 0
    errors: list[str] = field(default_factory=list)
    reports: list[IngestReport] = field(default_factory=list)


def content_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_doc_id(tenant_id: str, visibility: str, owner_id: str | None, source_name: str) -> str:
    key = f"{tenant_id}:{visibility}:{owner_id or ''}:{source_name}"
    return "doc_" + hashlib.sha256(key.encode()).hexdigest()[:16]


class IngestionService:
    """Ingests files/bytes into the configured vector store with mandatory ACL stamps."""

    def __init__(
        self,
        cfg: RAGConfig,
        roles_cfg: RolesConfig,
        store: BaseVectorStoreAdapter,
        embedder: Embedder,
    ) -> None:
        self.cfg = cfg
        self.roles_cfg = roles_cfg
        self.store = store
        self.embedder = embedder

    @property
    def fingerprint(self) -> EmbeddingFingerprint:
        return EmbeddingFingerprint(embedding_model_id=self.embedder.model_id, dimensions=self.embedder.dimensions)

    def _validate_acl(self, acl: DocACL) -> None:
        if acl.classification not in self.roles_cfg.classification_levels:
            raise ValueError(
                f"unknown classification '{acl.classification}' "
                f"(allowed: {self.roles_cfg.classification_levels})"
            )
        bad_roles = [r for r in acl.allowed_roles if r not in self.roles_cfg.roles]
        if bad_roles:
            raise ValueError(f"unknown roles in ACL: {bad_roles}")

    def _validate_upload(self, filename: str, size_bytes: int) -> str:
        clean = safe_filename(filename)
        ext = PurePath(clean).suffix.lower()
        allowed = {e.lower() for e in self.cfg.ingestion.allowed_extensions}
        if ext not in allowed:
            raise LoaderError(f"extension '{ext}' is not allowed (permitted: {sorted(allowed)})")
        max_bytes = self.cfg.ingestion.max_upload_mb * 1024 * 1024
        if size_bytes > max_bytes:
            raise LoaderError(f"file exceeds max_upload_mb ({self.cfg.ingestion.max_upload_mb} MB)")
        return clean

    async def ingest_bytes(
        self,
        data: bytes,
        filename: str,
        acl: DocACL,
        *,
        doc_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        force: bool = False,
    ) -> IngestReport:
        self._validate_acl(acl)
        clean_name = self._validate_upload(filename, len(data))
        source_name = acl.source_name if acl.source_name != "unknown" else clean_name
        acl = acl.model_copy(update={"source_name": source_name})
        resolved_doc_id = doc_id or make_doc_id(acl.tenant_id, acl.visibility, acl.owner_id, source_name)

        await self.store.ensure_collection(self.fingerprint)
        digest = content_sha256(data)
        acl_digest = acl.sha256()

        if not force:
            existing = await self.store.doc_state(resolved_doc_id)
            if existing == (digest, acl_digest):
                return IngestReport(doc_id=resolved_doc_id, status="unchanged")

        text = load_document(data, clean_name, pdf_parser=self.cfg.pdf_parser)
        if not text.strip():
            return IngestReport(doc_id=resolved_doc_id, status="skipped", error="document contained no extractable text")

        pieces = await chunk_text(text, self.cfg.chunking, embedder=self.embedder if self.cfg.chunking.chunking_strategy == "semantic" else None)
        if not pieces:
            return IngestReport(doc_id=resolved_doc_id, status="skipped", error="no chunks generated")

        vectors = await self.embedder.embed(pieces)
        now = dt.datetime.now(dt.UTC).isoformat()
        records: list[ChunkRecord] = []
        keep_ids: set[str] = set()
        for idx, piece in enumerate(pieces):
            cid = f"{resolved_doc_id}:{idx}"
            keep_ids.add(cid)
            records.append(
                ChunkRecord(
                    chunk_id=cid,
                    doc_id=resolved_doc_id,
                    chunk_index=idx,
                    text=piece,
                    source_name=source_name,
                    content_sha256=digest,
                    acl_sha256=acl_digest,
                    tenant_id=acl.tenant_id,
                    visibility=acl.visibility,
                    allowed_roles=list(acl.allowed_roles),
                    owner_id=acl.owner_id,
                    classification=acl.classification,
                    ingested_at=now,
                    metadata=dict(metadata or {}),
                )
            )
        await self.store.upsert(records, vectors)
        ghosts = await self.store.delete_doc(resolved_doc_id, keep_chunk_ids=keep_ids)
        log.info("ingested %s (%d chunks, %d ghosts removed)", resolved_doc_id, len(records), ghosts)
        return IngestReport(
            doc_id=resolved_doc_id,
            status="ingested",
            chunks_written=len(records),
            ghost_chunks_deleted=ghosts,
        )

    async def ingest_directory(
        self,
        directory: str | Path,
        *,
        manifest_path: str | Path | None = None,
        default_acl: DocACL | None = None,
        prune_missing: bool = False,
        force: bool = False,
    ) -> SyncReport:
        """Ingest a folder of files using an optional ``manifest.yaml`` mapping file -> ACL."""
        root = Path(directory)
        mp = Path(manifest_path) if manifest_path else root / "manifest.yaml"

        def _scan_dir() -> tuple[dict[str, dict[str, Any]], list[tuple[str, str, bytes]]]:
            if not root.is_dir():
                raise FileNotFoundError(f"directory not found: {root}")
            mf: dict[str, dict[str, Any]] = {}
            if mp.is_file():
                raw = yaml.safe_load(mp.read_text(encoding="utf-8")) or {}
                docs = raw.get("documents", raw) if isinstance(raw, dict) else {}
                if isinstance(docs, dict):
                    mf = docs
                elif isinstance(docs, list):
                    mf = {str(item["file"]): item for item in docs if isinstance(item, dict) and "file" in item}
            allowed = {e.lower() for e in self.cfg.ingestion.allowed_extensions}
            items: list[tuple[str, str, bytes]] = []
            for p in sorted(root.rglob("*")):
                if not p.is_file() or p.name == "manifest.yaml" or p.suffix.lower() not in allowed:
                    continue
                items.append((p.relative_to(root).as_posix(), p.name, p.read_bytes()))
            return mf, items

        manifest, files = await asyncio.to_thread(_scan_dir)
        report = SyncReport()
        seen_ids: set[str] = set()
        tenant = default_acl.tenant_id if default_acl else self.cfg.ingestion.default_tenant

        for rel, fname, raw_bytes in files:
            entry = manifest.get(rel) or manifest.get(fname)
            try:
                if entry:
                    acl = DocACL(
                        tenant_id=entry.get("tenant_id", tenant),
                        visibility=entry.get("visibility", "company"),
                        allowed_roles=list(entry.get("allowed_roles", [])),
                        owner_id=entry.get("owner_id"),
                        classification=entry.get("classification", "internal"),
                        source_name=rel,
                    )
                elif default_acl is not None:
                    acl = default_acl.model_copy(update={"source_name": rel})
                else:
                    report.errors.append(f"{rel}: no ACL entry in manifest.yaml and no default ACL provided")
                    continue
                res = await self.ingest_bytes(raw_bytes, fname, acl, force=force)
                seen_ids.add(res.doc_id)
                report.reports.append(res)
                if res.status == "ingested":
                    report.ingested += 1
                elif res.status == "unchanged":
                    report.unchanged += 1
                elif res.error:
                    report.errors.append(f"{rel}: {res.error}")
            except Exception as e:  # noqa: BLE001
                report.errors.append(f"{rel}: {e}")

        if prune_missing:
            stored = await self.store.list_docs(tenant)
            for doc_id in stored:
                if doc_id not in seen_ids:
                    await self.store.delete_doc(doc_id)
                    report.deleted_docs += 1
        return report
