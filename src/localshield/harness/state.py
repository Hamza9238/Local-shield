"""LangGraph state schema and deterministic doom-loop detector."""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any, Literal, TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages

from localshield.types import Citation, PolicyViolation, RetrievedChunk

IntentRoute = Literal["direct", "rag", "database", "hybrid", "custom_tool", "blocked"]


class HarnessState(TypedDict, total=False):
    """Stateful execution context persisted by LangGraph checkpointers.

    SECURITY INVARIANT: Raw unmasked PII MUST NEVER be stored in any field of
    this state. All query/message/result strings are sanitised before checkpointing,
    and ``pii_vault_ref`` is an opaque request ID pointing to an ephemeral in-memory
    vault that is destroyed at request completion.
    """

    messages: Annotated[list[BaseMessage], add_messages]
    request_id: str
    thread_id: str
    original_query: str  # scrubbed/sanitised copy (raw query never checkpointed)
    sanitized_query: str
    pii_vault_ref: str
    intent_route: IntentRoute
    selected_db: str | None
    selected_tool: str | None
    tool_args: dict[str, Any]
    tool_results: dict[str, Any] | None
    retrieved_chunks: list[RetrievedChunk]
    rag_insufficient: bool
    rag_retry_count: int
    db_schema_text: str
    generated_query: str | None
    validated_query: str | None
    validated_placeholders: list[str]
    validated_mongo_spec: dict[str, Any] | None
    validated_mongo_blocked: list[str]
    validated_mongo_masked: list[str]
    touched_tables: list[str]
    query_error: str | None
    query_results: list[dict[str, Any]] | None
    query_columns: list[str]
    tool_call_history: list[str]
    retry_count: int
    regen_count: int
    groundedness_passed: bool
    groundedness_feedback: str
    policy_violations: list[PolicyViolation]
    citations: list[Citation]
    draft_response: str
    final_response: str
    tokens_used: int
    model_used: str
    reasoning_trace: str | None
    blocked: bool
    status: str  # ok | blocked | hitl_rejected | error
    started_at: float


def make_tool_signature(kind: str, payload: Any) -> str:
    """Deterministic fingerprint for doom-loop detection."""
    raw = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.strip().lower().encode("utf-8")).hexdigest()[:16]
    return f"{kind}:{digest}"


def is_doom_loop(history: list[str], signature: str, max_repeats: int = 2) -> bool:
    """True if ``signature`` has already appeared ``max_repeats`` times (or consecutive repeat)."""
    if not history:
        return False
    if history[-1] == signature:
        return True
    return history.count(signature) >= max_repeats
