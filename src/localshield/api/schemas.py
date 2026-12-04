"""Pydantic request/response models for the LocalShield HTTP API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=16_000)
    session_id: str | None = Field(default=None, max_length=128)


class ChatResponse(BaseModel):
    request_id: str
    thread_id: str
    status: str
    route: str
    response: str
    citations: list[dict[str, Any]] = Field(default_factory=list)
    policy_violations: list[dict[str, Any]] = Field(default_factory=list)
    validated_sql: str | None = None
    tokens_used: int = 0
    latency_ms: int = 0
    hitl_payload: dict[str, Any] | None = None


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool
    note: str | None = Field(default=None, max_length=1000)


class ApprovalView(BaseModel):
    thread_id: str
    request_id: str
    requester_user_id: str
    approver_roles: list[str]
    reason: str
    action_summary: dict[str, Any]
    status: str
    decided_by: str | None = None
    decision_note: str | None = None
    created_at: str
    decided_at: str | None = None
    expires_at: str | None = None


class DocumentUploadResponse(BaseModel):
    doc_id: str
    status: str
    chunks_written: int
    ghost_chunks_deleted: int
    visibility: str
    classification: str


class HealthResponse(BaseModel):
    status: str
    version: str
    air_gapped: bool
    models: list[str]
    databases: dict[str, bool]
    vector_backend: str


class PolicyUpdateResponse(BaseModel):
    applied: bool
    extractor: str
    summary: str
    changes: list[str] = Field(default_factory=list)
    proposal: dict[str, Any] = Field(default_factory=dict)
    backup_path: str | None = None
