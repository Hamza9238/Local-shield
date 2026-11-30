"""RAG data types and the ACL filter that EVERY retrieval must carry."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from localshield.auth.base import UserContext
from localshield.config.schemas import RolesConfig

Visibility = Literal["company", "department", "private"]


class DocACL(BaseModel):
    """Mandatory ACL metadata stamped on every ingested document."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    visibility: Visibility
    allowed_roles: list[str] = Field(default_factory=list)
    owner_id: str | None = None
    classification: str
    source_name: str = "unknown"

    @model_validator(mode="after")
    def _consistent(self) -> DocACL:
        if self.visibility == "private":
            if not self.owner_id:
                raise ValueError("private documents require owner_id")
            if self.allowed_roles:
                raise ValueError("private documents cannot grant roles")
        elif not self.allowed_roles:
            raise ValueError(f"{self.visibility} documents require allowed_roles (default-deny)")
        return self

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.model_dump(), sort_keys=True).encode()).hexdigest()


class ChunkRecord(BaseModel):
    chunk_id: str
    doc_id: str
    chunk_index: int
    text: str
    source_name: str
    content_sha256: str
    acl_sha256: str = ""
    tenant_id: str
    visibility: Visibility
    allowed_roles: list[str]
    owner_id: str | None
    classification: str
    ingested_at: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScoredChunk(BaseModel):
    record: ChunkRecord
    score: float


class ACLFilter(BaseModel):
    """Mandatory vector-DB pre-filter derived ONLY from the verified UserContext.

    ``(allowed_roles ∩ roles ≠ ∅  OR  owner_id == user_id)  AND  classification ∈ allowed
      AND  tenant_id == tenant_id``
    """

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    user_id: str
    roles: tuple[str, ...]
    allowed_classifications: tuple[str, ...]

    @classmethod
    def from_user(cls, user: UserContext, roles_cfg: RolesConfig) -> ACLFilter:
        eff = roles_cfg.resolve(list(user.roles))
        levels = roles_cfg.classification_levels
        ok = tuple(
            c for c in levels
            if c in eff.allowed_doc_classifications and levels.index(c) <= user.clearance_level
        )
        return cls(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            roles=tuple(eff.roles),
            allowed_classifications=ok,
        )

    def cache_key(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


def matches_acl(rec: ChunkRecord, acl: ACLFilter) -> bool:
    """In-process re-check used as defence-in-depth after EVERY backend query."""
    if rec.tenant_id != acl.tenant_id:
        return False
    if rec.classification not in acl.allowed_classifications:
        return False
    if rec.owner_id is not None and rec.owner_id == acl.user_id:
        return True
    if rec.visibility == "private":
        return False
    return bool(set(rec.allowed_roles) & set(acl.roles))


class EmbeddingFingerprint(BaseModel):
    embedding_model_id: str
    dimensions: int


class EmbeddingMismatchError(RuntimeError):
    """The configured embedding model differs from the one used to build the index."""
