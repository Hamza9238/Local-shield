"""Shared plain-data types used in graph state (JSON-serialisable TypedDicts)."""

from __future__ import annotations

from typing import Literal, TypedDict


class RetrievedChunk(TypedDict):
    doc_id: str
    chunk_id: str
    chunk_index: int
    source_name: str
    text: str  # already PII-sanitised according to policy before entering state
    score: float
    classification: str


class Citation(TypedDict):
    kind: Literal["doc", "db", "tool"]
    ref: str  # "doc_id:chunk" | "db:table" | "tool:name"
    label: str


class PolicyViolation(TypedDict):
    stage: str  # input_guard | router | rag | sql | verification | tool | hook ...
    rule: str
    severity: Literal["info", "warn", "block"]
    message: str
