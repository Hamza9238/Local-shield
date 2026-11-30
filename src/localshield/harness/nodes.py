"""LangGraph nodes and the deterministic database agent subgraph for LocalShield."""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any, Literal

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, RemoveMessage, SystemMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, Field

from localshield.audit.repository import AuditRecord, AuditRepository, hash_query
from localshield.audit.telemetry import TelemetryEmitter
from localshield.auth.base import UserContext
from localshield.config.schemas import AppConfig
from localshield.databases.base import DatabaseExecutionError
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.nosql_guard import validate_nosql
from localshield.databases.policy import resolve_db_policy
from localshield.databases.registry import DatabaseRegistry
from localshield.databases.sql_guard import SQLValidationError, query_signature, validate_and_rewrite
from localshield.harness.hitl import HITLManager
from localshield.harness.state import HarnessState, is_doom_loop, make_tool_signature
from localshield.models.client import LLMError, StructuredOutputError, estimate_tokens
from localshield.models.factory import ModelFactory
from localshield.rag.bm25 import tokenize
from localshield.rag.retriever import HybridRetriever
from localshield.rag.types import ACLFilter, EmbeddingMismatchError
from localshield.security.hooks import HookContext
from localshield.security.injection import InjectionGuard
from localshield.security.pii import PIIShield, VaultRegistry
from localshield.security.policy_engine import PolicyEngine
from localshield.security.rate_limiter import RateLimiter
from localshield.tools.base import ToolError
from localshield.tools.registry import ToolRegistry
from localshield.types import Citation, PolicyViolation, RetrievedChunk

log = logging.getLogger("localshield.harness")


# --------------------------------------------------------------------------- #
# Structured-output schemas used by LLM nodes
# --------------------------------------------------------------------------- #


class RouteDecision(BaseModel):
    route: Literal["direct", "rag", "database", "hybrid", "custom_tool"]
    selected_db: str | None = None
    selected_tool: str | None = None
    tool_args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class QueryProposal(BaseModel):
    query: str = Field(description="Read-only SQL SELECT statement or MongoDB JSON query object.")


class RewrittenQuery(BaseModel):
    query: str


class GroundednessVerdict(BaseModel):
    grounded: bool
    feedback: str = ""


# --------------------------------------------------------------------------- #
# Dependency bundle
# --------------------------------------------------------------------------- #


@dataclass
class HarnessDeps:
    cfg: AppConfig
    models: ModelFactory
    databases: DatabaseRegistry
    catalog: SchemaCatalog
    retriever: HybridRetriever
    tools: ToolRegistry
    pii: PIIShield
    vaults: VaultRegistry
    injection: InjectionGuard
    policy: PolicyEngine
    rate_limiter: RateLimiter
    audit: AuditRepository
    telemetry: TelemetryEmitter
    hitl: HITLManager


def _user_from_config(config: RunnableConfig) -> UserContext:
    """Extract verified UserContext strictly from RunnableConfig (never from state)."""
    configurable = config.get("configurable") or {}
    user = configurable.get("user_context")
    if not isinstance(user, UserContext):
        raise RuntimeError("missing verified UserContext in RunnableConfig['configurable']['user_context']")
    return user


def _msg_to_dict(m: BaseMessage) -> dict[str, str]:
    role = "user"
    if isinstance(m, AIMessage):
        role = "assistant"
    elif isinstance(m, SystemMessage):
        role = "system"
    return {"role": role, "content": str(m.content)}


def _lexical_groundedness(
    draft: str,
    evidence_texts: list[str],
    min_support: float,
    *,
    framing_text: str = "",
) -> tuple[bool, str]:
    """Deterministic local faithfulness check: verify draft terms & numbers appear in evidence."""
    if not evidence_texts:
        return False, "No supporting evidence was retrieved."
    cleaned = re.sub(r"\[[^\]]+\]", " ", draft)
    draft_tokens = [t for t in tokenize(cleaned) if len(t) >= 3]
    if not draft_tokens:
        return True, ""
    raw_ev_tokens = tokenize(" ".join(evidence_texts))
    evidence_vocab: set[str] = set(raw_ev_tokens)
    for tok in raw_ev_tokens:
        if "_" in tok:
            evidence_vocab.update(part for part in tok.split("_") if len(part) >= 2)
    # Numeric values in draft must exist in evidence or the user's query (prevents fabricated stats)
    query_tokens = set(tokenize(framing_text))
    for tok in draft_tokens:
        if tok.isdigit() and tok not in evidence_vocab and tok not in query_tokens:
            return False, f"Numeric value '{tok}' is not present in the retrieved evidence."
    allowed_vocab = evidence_vocab | query_tokens
    supported = sum(1 for t in draft_tokens if t in allowed_vocab)
    ratio = supported / len(draft_tokens)
    if ratio < min_support:
        missing = sorted({t for t in draft_tokens if t not in allowed_vocab})[:10]
        return False, (
            f"Only {ratio:.0%} of draft terms are supported by retrieved evidence (minimum {min_support:.0%}). "
            f"Unsupported terms: {', '.join(missing)}"
        )
    return True, ""


# --------------------------------------------------------------------------- #
# Node builders
# --------------------------------------------------------------------------- #


def build_nodes(deps: HarnessDeps) -> dict[str, Any]:
    """Create all graph node coroutines bound to ``deps``."""

    # 1. INPUT GUARD (deterministic) -----------------------------------------
    async def input_guard_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        eff = deps.cfg.roles.resolve(list(user.roles))
        configurable = config.get("configurable") or {}
        req_id = state.get("request_id") or configurable.get("request_id") or uuid.uuid4().hex
        thread_id = state.get("thread_id") or configurable.get("thread_id") or ""
        raw_query = str(configurable.get("raw_query") or state.get("original_query") or "").strip()
        started_at = state.get("started_at") or time.monotonic()

        violations: list[PolicyViolation] = []

        # Create ephemeral PII vault and sanitise IMMEDIATELY so raw PII never enters state or logs.
        vault = deps.pii.new_vault(req_id, can_unmask=eff.can_view_unmasked_pii)
        deps.vaults.put(vault)
        sanitized = deps.pii.sanitize(raw_query, where="user_input", vault=vault)

        base_reset: dict[str, Any] = {
            "request_id": req_id,
            "thread_id": thread_id,
            "original_query": sanitized,  # NEVER store raw PII in checkpointer
            "sanitized_query": sanitized,
            "pii_vault_ref": req_id,
            "retrieved_chunks": [],
            "rag_insufficient": False,
            "rag_retry_count": 0,
            "generated_query": None,
            "validated_query": None,
            "validated_placeholders": [],
            "validated_mongo_spec": None,
            "validated_mongo_blocked": [],
            "validated_mongo_masked": [],
            "touched_tables": [],
            "query_error": None,
            "query_results": None,
            "query_columns": [],
            "tool_call_history": [],
            "tool_results": None,
            "selected_db": None,
            "selected_tool": None,
            "tool_args": {},
            "retry_count": 0,
            "regen_count": 0,
            "groundedness_passed": True,
            "groundedness_feedback": "",
            "citations": [],
            "draft_response": "",
            "final_response": "",
            "tokens_used": 0,
            "model_used": deps.models.entry("chat_default").model_id,
            "reasoning_trace": None,
            "blocked": False,
            "status": "ok",
            "started_at": started_at,
        }

        if not raw_query:
            violations.append({"stage": "input_guard", "rule": "empty_query", "severity": "block", "message": "Empty query"})
            return {
                **base_reset,
                "intent_route": "blocked",
                "blocked": True,
                "status": "blocked",
                "policy_violations": violations,
                "final_response": "Please enter a non-empty question.",
            }

        # Rate limit (requests per minute)
        ok_rpm, retry_after = deps.rate_limiter.check(user.user_id, eff.requests_per_minute)
        if not ok_rpm:
            violations.append({
                "stage": "input_guard", "rule": "rate_limit", "severity": "block",
                "message": f"Rate limit exceeded ({eff.requests_per_minute} rpm); retry in {retry_after:.0f}s",
            })
            return {
                **base_reset,
                "intent_route": "blocked",
                "blocked": True,
                "status": "blocked",
                "policy_violations": violations,
                "final_response": f"Rate limit exceeded. Please retry in {max(1, int(retry_after))} seconds.",
            }

        # Daily token budget (from durable audit log)
        used_today = await deps.audit.tokens_used_today(user.user_id)
        if used_today >= eff.max_tokens_per_day:
            violations.append({
                "stage": "input_guard", "rule": "daily_token_budget", "severity": "block",
                "message": f"Daily token quota reached ({used_today}/{eff.max_tokens_per_day})",
            })
            return {
                **base_reset,
                "intent_route": "blocked",
                "blocked": True,
                "status": "blocked",
                "policy_violations": violations,
                "final_response": "Your daily token budget has been reached. Please try again tomorrow.",
            }

        # Prompt-injection guard (scan raw text so obfuscated attacks can't hide behind placeholders)
        inj = deps.injection.scan(raw_query)
        if inj.flagged:
            sev: Literal["warn", "block"] = "block" if deps.cfg.policies.injection.action == "block" else "warn"
            violations.append({
                "stage": "input_guard", "rule": "prompt_injection", "severity": sev,
                "message": f"Prompt injection detected (score={inj.score}, signals={','.join(inj.matched)})",
            })
            if deps.cfg.policies.injection.action == "block":
                return {
                    **base_reset,
                    "intent_route": "blocked",
                    "blocked": True,
                    "status": "blocked",
                    "policy_violations": violations,
                    "final_response": "Request blocked: potential prompt injection or instruction override detected.",
                }
            if deps.cfg.policies.injection.action == "hitl":
                reqs = deps.policy.hitl_requirements(injection_flagged=True)
                if reqs:
                    await deps.hitl.record_pending(
                        thread_id=thread_id, request_id=req_id, requester=user, requirements=reqs,
                        action_summary={"stage": "input_guard", "sanitized_query": sanitized, "signals": inj.matched},
                    )
                    decision = interrupt({
                        "type": "hitl_approval",
                        "thread_id": thread_id,
                        "reason": reqs[0].reason,
                        "approver_roles": reqs[0].approver_roles,
                        "sanitized_query": sanitized,
                    })
                    if not isinstance(decision, dict) or not decision.get("approved"):
                        return {
                            **base_reset,
                            "intent_route": "blocked",
                            "blocked": True,
                            "status": "hitl_rejected",
                            "policy_violations": violations,
                            "final_response": "Request was rejected during human review.",
                        }

        # Declarative blocked topics + input regex rules (checked on raw then applied to sanitized)
        raw_dec = deps.policy.check_input(raw_query, eff.roles)
        violations.extend(raw_dec.violations)
        if raw_dec.blocked:
            return {
                **base_reset,
                "intent_route": "blocked",
                "blocked": True,
                "status": "blocked",
                "policy_violations": violations,
                "final_response": raw_dec.refusal or deps.cfg.policies.default_refusal,
            }
        # Apply any input regex masking onto the sanitized text too
        sanitized = deps.policy.check_input(sanitized, eff.roles).text
        base_reset["original_query"] = sanitized
        base_reset["sanitized_query"] = sanitized

        # Custom Python policy hooks
        hook_v = await deps.policy.run_hooks(
            "check_input", HookContext(user=user, request_id=req_id, text=sanitized)
        )
        violations.extend(hook_v)
        if any(v["severity"] == "block" for v in hook_v):
            msg = next(v["message"] for v in hook_v if v["severity"] == "block")
            return {
                **base_reset,
                "intent_route": "blocked",
                "blocked": True,
                "status": "blocked",
                "policy_violations": violations,
                "final_response": msg or deps.cfg.policies.default_refusal,
            }

        return {
            **base_reset,
            "messages": [HumanMessage(content=sanitized)],
            "policy_violations": violations,
        }

    # 2. CONTEXT BUDGET (deterministic) --------------------------------------
    async def context_budget_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        entry = deps.models.entry("chat_default")
        cb = deps.cfg.models.context_budget
        available = max(256, entry.context_window - entry.max_output_tokens - cb.overhead_tokens)
        history_budget = int(available * cb.history_ratio)

        msgs = list(state.get("messages") or [])
        if len(msgs) <= 2:
            return {}

        total_toks = sum(estimate_tokens(str(m.content)) + 4 for m in msgs)
        if total_toks <= history_budget:
            return {}

        # Keep the newest messages within budget, compact older ones into a sanitized summary.
        kept: list[BaseMessage] = []
        used = 0
        for m in reversed(msgs):
            t = estimate_tokens(str(m.content)) + 4
            if kept and used + t > history_budget:
                break
            kept.append(m)
            used += t
        kept.reverse()
        dropped = msgs[: len(msgs) - len(kept)]
        if not dropped:
            return {}

        if cb.summarizer == "llm":
            try:
                transcript = "\n".join(f"{_msg_to_dict(m)['role']}: {m.content}" for m in dropped)[:4000]
                res = await deps.models.chat("fast_grader").chat(
                    [
                        {"role": "system", "content": "Summarize the prior conversation concisely in <= 4 bullet points. Do not invent facts."},
                        {"role": "user", "content": transcript},
                    ],
                    max_tokens=200,
                    temperature=0.0,
                )
                summary_text = res.text.strip()
            except LLMError:
                summary_text = _extractive_summary(dropped)
        else:
            summary_text = _extractive_summary(dropped)

        # Ensure summary is sanitized before entering persistent state
        vault = deps.vaults.get(state.get("pii_vault_ref"))
        summary_text = deps.pii.sanitize(summary_text, where="user_input", vault=vault)

        removals: list[BaseMessage] = [RemoveMessage(id=m.id) for m in dropped if m.id]
        summary_msg = SystemMessage(content=f"[Prior conversation summary]\n{summary_text}")
        return {"messages": [*removals, summary_msg]}

    # 3. ROUTER NODE ---------------------------------------------------------
    async def router_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        eff = deps.cfg.roles.resolve(list(user.roles))
        query = state["sanitized_query"]

        rag_ok = deps.tools.builtin_allowed("rag_search", user)
        sql_ok = deps.tools.builtin_allowed("sql_query", user) or deps.tools.builtin_allowed("nosql_query", user)

        # Advertise ONLY databases and tools permitted for this user's roles
        allowed_dbs = []
        if sql_ok:
            for db in deps.cfg.databases.databases:
                if eff.database_allowed(db.name):
                    pol = resolve_db_policy(db, deps.cfg.roles, user.roles)
                    if pol.allowed_tables:
                        allowed_dbs.append((db, sorted(pol.allowed_tables)))

        allowed_custom_tools = deps.tools.list_for_user(user)

        db_lines = "\n".join(
            f"- {db.name} ({db.dialect}): {db.description.strip()} [tables: {', '.join(tbls)}]"
            for db, tbls in allowed_dbs
        ) or "(none)"
        tool_lines = "\n".join(
            f"- {rt.tool.name}: {rt.tool.description} (schema: {json.dumps(rt.tool.input_schema.model_json_schema())})"
            for rt in allowed_custom_tools
        ) or "(none)"

        sys_prompt = (
            "You are a strict request router for an enterprise assistant.\n"
            "Choose the best route for the user's question:\n"
            "- 'direct': general conversation / reasoning needing no internal documents, databases, or tools.\n"
            "- 'rag': answer requires searching internal company or private documents.\n"
            "- 'database': answer requires querying structured data from an authorised database.\n"
            "- 'hybrid': answer requires BOTH internal documents AND a database query.\n"
            "- 'custom_tool': answer requires invoking one of the listed custom tools.\n\n"
            f"RAG search available: {rag_ok}\n"
            f"Authorised databases:\n{db_lines}\n"
            f"Authorised custom tools:\n{tool_lines}\n"
            "Only pick a database or tool from the authorised lists above."
        )

        tokens = state.get("tokens_used", 0)
        try:
            decision, usage = await deps.models.chat("fast_grader").structured(
                [{"role": "system", "content": sys_prompt}, {"role": "user", "content": query}],
                RouteDecision,
                max_tokens=256,
                retries=1,
            )
            tokens += usage.total_tokens
        except (LLMError, StructuredOutputError) as e:
            log.warning("router fallback due to model error: %s", e)
            decision = RouteDecision(route="rag" if rag_ok else "direct")

        # Deterministic post-check of router choice (NEVER trust LLM output)
        route = decision.route
        selected_db = decision.selected_db
        selected_tool = decision.selected_tool
        tool_args = dict(decision.tool_args or {})
        violations = list(state.get("policy_violations") or [])
        allowed_db_names = {db.name for db, _ in allowed_dbs}

        if route in ("database", "hybrid"):
            if not selected_db or selected_db not in allowed_db_names:
                if len(allowed_db_names) == 1:
                    selected_db = next(iter(allowed_db_names))
                else:
                    violations.append({
                        "stage": "router", "rule": "db_not_authorized", "severity": "warn",
                        "message": f"Database '{selected_db}' is not authorised for user roles",
                    })
                    route = "rag" if (route == "hybrid" and rag_ok) else "direct"
                    selected_db = None

        if route in ("rag", "hybrid") and not rag_ok:
            route = "database" if (route == "hybrid" and selected_db) else "direct"

        if route == "custom_tool":
            if not selected_tool or not deps.tools.is_allowed(selected_tool, user):
                violations.append({
                    "stage": "router", "rule": "tool_not_authorized", "severity": "warn",
                    "message": f"Tool '{selected_tool}' is not authorised for user roles",
                })
                route = "direct"
                selected_tool = None
                tool_args = {}

        return {
            "intent_route": route,
            "selected_db": selected_db,
            "selected_tool": selected_tool,
            "tool_args": tool_args,
            "policy_violations": violations,
            "tokens_used": tokens,
        }

    # 4. RBAC RAG NODE (Advanced + Corrective RAG) ---------------------------
    async def rbac_rag_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        acl = ACLFilter.from_user(user, deps.cfg.roles)
        vault = deps.vaults.get(state.get("pii_vault_ref"))
        query = state["sanitized_query"]
        violations = list(state.get("policy_violations") or [])
        tokens = state.get("tokens_used", 0)
        max_retries = deps.cfg.rag.retrieval.max_retries
        retries_done = 0

        try:
            res = await deps.retriever.retrieve(query, acl)
            # CRAG self-correction: rewrite query once if relevance < threshold
            while res.insufficient and retries_done < max_retries:
                retries_done += 1
                try:
                    rewritten, usage = await deps.models.chat("fast_grader").structured(
                        [
                            {"role": "system", "content": "Rewrite the search query with alternative keywords to improve internal document retrieval."},
                            {"role": "user", "content": query},
                        ],
                        RewrittenQuery,
                        max_tokens=128,
                    )
                    tokens += usage.total_tokens
                    if rewritten.query.strip() and rewritten.query.strip().lower() != query.lower():
                        query = rewritten.query.strip()
                        res = await deps.retriever.retrieve(query, acl)
                    else:
                        break
                except (LLMError, StructuredOutputError):
                    break
        except EmbeddingMismatchError as e:
            violations.append({"stage": "rag", "rule": "embedding_mismatch", "severity": "block", "message": str(e)})
            return {
                "retrieved_chunks": [],
                "rag_insufficient": True,
                "rag_retry_count": retries_done,
                "policy_violations": violations,
                "blocked": True,
                "status": "error",
                "final_response": str(e),
                "tokens_used": tokens,
            }

        chunks: list[RetrievedChunk] = []
        citations = list(state.get("citations") or [])
        for hit in res.chunks:
            raw_text = hit.record.text
            # Indirect prompt injection defence on retrieved chunks
            if deps.cfg.policies.injection.scan_retrieved_chunks:
                inj = deps.injection.scan(raw_text)
                if inj.flagged:
                    violations.append({
                        "stage": "rag", "rule": "indirect_prompt_injection", "severity": "warn",
                        "message": f"Quarantined chunk {hit.record.chunk_id} (score={inj.score})",
                    })
                    continue
            safe_text = deps.pii.sanitize(raw_text, where="rag_chunks", vault=vault)
            chunks.append({
                "doc_id": hit.record.doc_id,
                "chunk_id": hit.record.chunk_id,
                "chunk_index": hit.record.chunk_index,
                "source_name": hit.record.source_name,
                "text": safe_text,
                "score": round(hit.score, 4),
                "classification": hit.record.classification,
            })
            citations.append({
                "kind": "doc",
                "ref": f"{hit.record.doc_id}:{hit.record.chunk_index}",
                "label": hit.record.source_name,
            })

        return {
            "retrieved_chunks": chunks,
            "rag_insufficient": len(chunks) == 0,
            "rag_retry_count": retries_done,
            "policy_violations": violations,
            "citations": citations,
            "tokens_used": tokens,
        }

    # 5. DATABASE AGENT SUBGRAPH ---------------------------------------------
    async def db_schema_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        db_name = state.get("selected_db") or ""
        db_cfg = deps.cfg.databases.get(db_name)
        eff = deps.cfg.roles.resolve(list(user.roles))
        if db_cfg is None or not eff.database_allowed(db_name):
            return {"query_error": f"Database '{db_name}' is not authorised."}
        policy = resolve_db_policy(db_cfg, deps.cfg.roles, user.roles)
        if not policy.allowed_tables:
            return {"query_error": f"No tables in '{db_name}' are authorised for your roles."}
        cat = deps.catalog.load(db_name)
        if cat is None:
            try:
                adapter = deps.databases.get(db_name)
                cols = await adapter.introspect()
                cat = deps.catalog.save(db_name, cols)
            except Exception as e:  # noqa: BLE001
                log.warning("live schema introspection failed for %s: %s", db_name, e)
        schema_text = SchemaCatalog.render_for_prompt(db_cfg, policy, cat)
        return {"db_schema_text": schema_text, "query_error": None}

    async def db_generate_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        db_name = state.get("selected_db") or ""
        db_cfg = deps.cfg.databases.get(db_name)
        if db_cfg is None:
            return {"query_error": f"Unknown database '{db_name}'."}

        dialect_hint = (
            "Emit a single read-only MongoDB JSON query object with keys: "
            "collection, operation ('find'|'aggregate'|'count'), filter, projection, sort, limit (or pipeline)."
            if not db_cfg.is_sql
            else f"Emit a single read-only {db_cfg.dialect.upper()} SELECT statement. "
            f"Do NOT include comments, bind parameters, DDL/DML, or blocked columns. Limit <= {db_cfg.max_rows}."
        )
        err_feedback = ""
        if state.get("query_error"):
            err_feedback = f"\n\nYour previous query failed validation with:\n{state['query_error']}\nFix the query."

        prompt = (
            f"{dialect_hint}\n\n"
            f"Authorised schema:\n{state.get('db_schema_text', '')}\n\n"
            f"User question: {state['sanitized_query']}{err_feedback}"
        )
        tokens = state.get("tokens_used", 0)
        model_entry = deps.models.entry("sql_specialist")
        try:
            prop, usage = await deps.models.chat("sql_specialist").structured(
                [
                    {"role": "system", "content": "You generate strictly read-only database queries using only the provided schema."},
                    {"role": "user", "content": prompt},
                ],
                QueryProposal,
                max_tokens=512,
                retries=1,
            )
            tokens += usage.total_tokens
            return {
                "generated_query": prop.query.strip(),
                "query_error": None,
                "tokens_used": tokens,
                "model_used": model_entry.model_id,
            }
        except (LLMError, StructuredOutputError) as e:
            return {"generated_query": None, "query_error": f"Query generation failed: {e}", "tokens_used": tokens}

    async def sql_safety_sensor_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        db_name = state.get("selected_db") or ""
        db_cfg = deps.cfg.databases.get(db_name)
        raw_q = state.get("generated_query") or ""
        history = list(state.get("tool_call_history") or [])
        violations = list(state.get("policy_violations") or [])
        retries = state.get("retry_count", 0)

        if db_cfg is None or not raw_q:
            return {"validated_query": None, "query_error": state.get("query_error") or "No query generated.", "retry_count": retries + 1}

        # Doom-loop detection BEFORE retrying identical failing queries
        sig = make_tool_signature(f"db:{db_name}", query_signature(raw_q))
        if is_doom_loop(history, sig):
            msg = "Doom-loop detected: the model repeated an identical query signature. Halting retries."
            violations.append({"stage": "sql", "rule": "doom_loop", "severity": "block", "message": msg})
            return {
                "validated_query": None,
                "query_error": msg,
                "tool_call_history": [*history, sig],
                "policy_violations": violations,
                "retry_count": deps.cfg.policies.grounding_policy.max_retries + 1,
            }
        history.append(sig)

        policy = resolve_db_policy(db_cfg, deps.cfg.roles, user.roles)
        cat = deps.catalog.load(db_name)

        try:
            if db_cfg.is_sql:
                vq = validate_and_rewrite(raw_q, db_cfg, policy, cat)
                validated_sql = vq.sql
                placeholders = sorted(vq.placeholders)
                tables = vq.tables
                mongo_spec = None
                mongo_blocked: list[str] = []
                mongo_masked: list[str] = []
            else:
                vm = validate_nosql(raw_q, db_cfg, policy)
                validated_sql = vm.sql
                placeholders = []
                tables = vm.tables
                mongo_spec = vm.spec
                mongo_blocked = sorted(vm.blocked_fields)
                mongo_masked = sorted(vm.masked_fields)
        except SQLValidationError as e:
            violations.append({"stage": "sql", "rule": f"sql_guard:{e.code}", "severity": "warn", "message": e.message})
            return {
                "validated_query": None,
                "query_error": e.message,
                "tool_call_history": history,
                "policy_violations": violations,
                "retry_count": retries + 1,
            }

        # Custom Python query policy hooks
        hook_v = await deps.policy.run_hooks(
            "check_query",
            HookContext(
                user=user,
                request_id=state["request_id"],
                text=state["sanitized_query"],
                route=state.get("intent_route"),
                tables=tables,
                sql=validated_sql,
            ),
        )
        violations.extend(hook_v)
        if any(v["severity"] == "block" for v in hook_v):
            msg = next(v["message"] for v in hook_v if v["severity"] == "block")
            return {
                "validated_query": None,
                "query_error": msg,
                "tool_call_history": history,
                "policy_violations": violations,
                "retry_count": deps.cfg.policies.grounding_policy.max_retries + 1,
            }

        return {
            "validated_query": validated_sql,
            "validated_placeholders": placeholders,
            "validated_mongo_spec": mongo_spec,
            "validated_mongo_blocked": mongo_blocked,
            "validated_mongo_masked": mongo_masked,
            "touched_tables": tables,
            "query_error": None,
            "tool_call_history": history,
            "policy_violations": violations,
        }

    async def db_hitl_and_exec_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        db_name = state.get("selected_db") or ""
        db_cfg = deps.cfg.databases.get(db_name)
        tables = list(state.get("touched_tables") or [])
        validated_sql = state.get("validated_query") or ""
        violations = list(state.get("policy_violations") or [])
        citations = list(state.get("citations") or [])

        if db_cfg is None or not validated_sql:
            return {"query_error": "No validated query to execute."}

        # HITL gate before executing sensitive table queries
        reqs = deps.policy.hitl_requirements(db=db_cfg, tables=tables, route=state.get("intent_route"))
        if reqs:
            await deps.hitl.record_pending(
                thread_id=state["thread_id"],
                request_id=state["request_id"],
                requester=user,
                requirements=reqs,
                action_summary={
                    "kind": "database_query",
                    "database": db_name,
                    "tables": tables,
                    "validated_sql": validated_sql,
                },
            )
            decision = interrupt({
                "type": "hitl_approval",
                "thread_id": state["thread_id"],
                "database": db_name,
                "tables": tables,
                "validated_sql": validated_sql,
                "reason": "; ".join(r.reason for r in reqs),
                "approver_roles": sorted({role for r in reqs for role in r.approver_roles}),
            })
            if not isinstance(decision, dict) or not decision.get("approved"):
                violations.append({
                    "stage": "hitl", "rule": "hitl_rejected", "severity": "block",
                    "message": "Database query was rejected by human approver.",
                })
                return {
                    "query_results": None,
                    "query_error": "Query rejected during human approval.",
                    "policy_violations": violations,
                    "blocked": True,
                    "status": "hitl_rejected",
                    "final_response": "This database query required manager/admin approval and was rejected.",
                }

        # Read-only execution with verified UserContext bound parameters
        adapter = deps.databases.get(db_name)
        eff = deps.cfg.roles.resolve(list(user.roles))
        all_params = user.sql_params()
        try:
            if db_cfg.is_sql:
                needed = list(state.get("validated_placeholders") or [])
                bound = {k: all_params.get(k) for k in needed}
                qres = await adapter.execute(validated_sql, bound, user, eff.roles)
            else:
                qres = await adapter.execute(
                    (
                        state["validated_mongo_spec"],
                        set(state.get("validated_mongo_blocked") or []),
                        set(state.get("validated_mongo_masked") or []),
                    ),
                    all_params,
                    user,
                    eff.roles,
                )
        except DatabaseExecutionError as e:
            violations.append({"stage": "sql", "rule": "db_exec_error", "severity": "warn", "message": str(e)})
            return {"query_results": None, "query_error": str(e), "policy_violations": violations}

        # Row-count HITL check (e.g. min_rows threshold in policies.yaml)
        row_reqs = deps.policy.hitl_requirements(row_count=len(qres.rows))
        if row_reqs and not reqs:
            await deps.hitl.record_pending(
                thread_id=state["thread_id"],
                request_id=state["request_id"],
                requester=user,
                requirements=row_reqs,
                action_summary={"kind": "large_result_set", "database": db_name, "tables": tables, "row_count": len(qres.rows)},
            )
            decision = interrupt({
                "type": "hitl_approval",
                "thread_id": state["thread_id"],
                "database": db_name,
                "row_count": len(qres.rows),
                "reason": "; ".join(r.reason for r in row_reqs),
                "approver_roles": sorted({role for r in row_reqs for role in r.approver_roles}),
            })
            if not isinstance(decision, dict) or not decision.get("approved"):
                return {
                    "query_results": None,
                    "query_error": "Large result set release was rejected during human approval.",
                    "blocked": True,
                    "status": "hitl_rejected",
                    "final_response": "Release of this large result set required human approval and was rejected.",
                }

        # Pass returned rows through Presidio PII redaction before entering state / LLM
        vault = deps.vaults.get(state.get("pii_vault_ref"))
        safe_rows = deps.pii.sanitize_obj(qres.rows, where="sql_results", vault=vault)
        for t in tables:
            citations.append({"kind": "db", "ref": f"{db_name}:{t}", "label": f"{db_name}.{t}"})

        return {
            "query_results": safe_rows,
            "query_columns": qres.columns,
            "query_error": None,
            "citations": citations,
            "policy_violations": violations,
        }

    def _route_after_sql_sensor(state: HarnessState) -> str:
        if state.get("validated_query"):
            return "execute"
        if state.get("retry_count", 0) < deps.cfg.policies.grounding_policy.max_retries:
            return "retry"
        return "give_up"

    db_graph = StateGraph(HarnessState)
    db_graph.add_node("db_schema", db_schema_node)
    db_graph.add_node("db_generate", db_generate_node)
    db_graph.add_node("sql_safety_sensor", sql_safety_sensor_node)
    db_graph.add_node("db_hitl_and_exec", db_hitl_and_exec_node)
    db_graph.add_edge(START, "db_schema")
    db_graph.add_conditional_edges(
        "db_schema",
        lambda s: "end" if s.get("query_error") else "generate",
        {"end": END, "generate": "db_generate"},
    )
    db_graph.add_edge("db_generate", "sql_safety_sensor")
    db_graph.add_conditional_edges(
        "sql_safety_sensor",
        _route_after_sql_sensor,
        {"execute": "db_hitl_and_exec", "retry": "db_generate", "give_up": END},
    )
    db_graph.add_edge("db_hitl_and_exec", END)
    database_agent_subgraph = db_graph.compile()

    # 6. CUSTOM TOOL NODE ----------------------------------------------------
    async def custom_tool_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        tool_name = state.get("selected_tool") or ""
        tool_args = dict(state.get("tool_args") or {})
        history = list(state.get("tool_call_history") or [])
        violations = list(state.get("policy_violations") or [])
        citations = list(state.get("citations") or [])

        reg = deps.tools.get(tool_name)
        if reg is None or not deps.tools.is_allowed(tool_name, user):
            violations.append({
                "stage": "tool", "rule": "tool_not_authorized", "severity": "block",
                "message": f"Tool '{tool_name}' is not authorised.",
            })
            return {"tool_results": None, "policy_violations": violations}

        sig = make_tool_signature(f"tool:{tool_name}", tool_args)
        if is_doom_loop(history, sig):
            violations.append({"stage": "tool", "rule": "doom_loop", "severity": "block", "message": "Repeated tool call halted."})
            return {"tool_results": None, "tool_call_history": [*history, sig], "policy_violations": violations}
        history.append(sig)

        hook_v = await deps.policy.run_hooks(
            "check_tool_call",
            HookContext(user=user, request_id=state["request_id"], text=state["sanitized_query"], tool_name=tool_name, tool_args=tool_args),
        )
        violations.extend(hook_v)
        if any(v["severity"] == "block" for v in hook_v):
            return {"tool_results": None, "tool_call_history": history, "policy_violations": violations}

        reqs = deps.policy.hitl_requirements(tool=tool_name)
        if reg.gate.require_hitl and not reqs:
            from localshield.security.policy_engine import HITLRequirement

            reqs = [HITLRequirement(f"tool:{tool_name}", f"Tool '{tool_name}' requires approval", ["manager", "admin"], False)]
        if reqs:
            await deps.hitl.record_pending(
                thread_id=state["thread_id"], request_id=state["request_id"], requester=user, requirements=reqs,
                action_summary={"kind": "tool_call", "tool": tool_name, "args": tool_args},
            )
            decision = interrupt({
                "type": "hitl_approval",
                "thread_id": state["thread_id"],
                "tool": tool_name,
                "args": tool_args,
                "reason": "; ".join(r.reason for r in reqs),
                "approver_roles": sorted({r for req in reqs for r in req.approver_roles}),
            })
            if not isinstance(decision, dict) or not decision.get("approved"):
                return {
                    "tool_results": None,
                    "blocked": True,
                    "status": "hitl_rejected",
                    "final_response": f"Invocation of tool '{tool_name}' required human approval and was rejected.",
                    "tool_call_history": history,
                    "policy_violations": violations,
                }

        try:
            raw_out = await deps.tools.invoke(tool_name, tool_args, user)
        except ToolError as e:
            violations.append({"stage": "tool", "rule": "tool_error", "severity": "warn", "message": str(e)})
            return {"tool_results": {"error": str(e)}, "tool_call_history": history, "policy_violations": violations}

        vault = deps.vaults.get(state.get("pii_vault_ref"))
        safe_out = deps.pii.sanitize_obj(raw_out, where="tool_results", vault=vault)
        citations.append({"kind": "tool", "ref": f"tool:{tool_name}", "label": tool_name})
        return {"tool_results": safe_out, "tool_call_history": history, "citations": citations, "policy_violations": violations}

    # 7. SYNTHESIS NODE ------------------------------------------------------
    async def synthesis_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        if state.get("blocked"):
            return {"draft_response": state.get("final_response", deps.cfg.policies.default_refusal)}

        route = state.get("intent_route", "direct")
        chunks = list(state.get("retrieved_chunks") or [])
        db_rows = state.get("query_results")
        tool_res = state.get("tool_results")
        query_err = state.get("query_error")

        # Never hallucinate when RAG/DB returned no authorised evidence
        if route == "rag" and not chunks:
            return {
                "draft_response": "I could not find any authorised internal documents with sufficient relevance to answer your question.",
                "groundedness_passed": True,
            }
        if route == "database" and db_rows is None:
            return {
                "draft_response": f"I could not complete the database query safely ({query_err or 'no authorised data'}).",
                "groundedness_passed": True,
            }
        if route == "hybrid" and not chunks and db_rows is None:
            return {
                "draft_response": "I could not find relevant authorised documents or safely retrieve database records to answer your question.",
                "groundedness_passed": True,
            }

        # Build context block respecting dynamic token budget
        entry = deps.models.entry("chat_default")
        cb = deps.cfg.models.context_budget
        context_budget = max(512, int((entry.context_window - entry.max_output_tokens - cb.overhead_tokens) * (1.0 - cb.history_ratio)))

        context_parts: list[str] = []
        used_toks = 0
        if chunks:
            context_parts.append("=== RETRIEVED DOCUMENTS (cite as [doc_id:chunk_index]) ===")
            for ch in chunks:
                block = f"[{ch['doc_id']}:{ch['chunk_index']}] ({ch['source_name']}): {ch['text']}"
                t = estimate_tokens(block)
                if used_toks + t > context_budget:
                    break
                context_parts.append(block)
                used_toks += t

        if db_rows is not None:
            db_name = state.get("selected_db") or "db"
            tables = ",".join(state.get("touched_tables") or ["table"])
            header = f"=== DATABASE RESULTS (cite as [{db_name}:{tables}]) ==="
            body = json.dumps(db_rows[:50], ensure_ascii=False)
            # Truncate JSON representation if needed to stay in budget
            max_chars = max(400, (context_budget - used_toks) * 4)
            context_parts.append(f"{header}\n{body[:max_chars]}")

        if tool_res is not None:
            tname = state.get("selected_tool") or "tool"
            context_parts.append(f"=== TOOL RESULT (cite as [tool:{tname}]) ===\n{json.dumps(tool_res, ensure_ascii=False)[:2000]}")

        sys_text = (
            "You are LocalShield, an enterprise assistant. Answer concisely and accurately.\n"
            "Rules:\n"
            "1. When context sections are provided below, base every factual claim strictly on that context and include inline citations like [doc_id:chunk] or [db:table].\n"
            "2. Never fabricate facts, rows, or citations. If the context does not contain the answer, say so clearly.\n"
            "3. Preserve any redaction placeholders such as <EMAIL_ADDRESS_1> verbatim."
        )
        if state.get("groundedness_feedback"):
            sys_text += f"\n4. Previous draft failed grounding verification: {state['groundedness_feedback']}. Revise to stay strictly supported by the provided context."

        history_dicts = [_msg_to_dict(m) for m in (state.get("messages") or [])[:-1]]
        user_content = state["sanitized_query"]
        if context_parts:
            user_content = "\n\n".join(context_parts) + "\n\nUser question: " + user_content

        msgs = [{"role": "system", "content": sys_text}, *history_dicts, {"role": "user", "content": user_content}]
        tokens = state.get("tokens_used", 0)
        try:
            res = await deps.models.chat("chat_default").chat(msgs)
            tokens += res.total_tokens
            return {
                "draft_response": res.text.strip(),
                "tokens_used": tokens,
                "model_used": entry.model_id,
                "reasoning_trace": res.reasoning,
            }
        except LLMError as e:
            return {
                "draft_response": f"The local language model is currently unavailable ({e}).",
                "status": "error",
                "tokens_used": tokens,
            }

    # 8. VERIFICATION SENSOR NODE (Self-RAG Groundedness & Leak Check) -------
    async def verification_sensor_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        if state.get("blocked"):
            return {"final_response": state.get("final_response", deps.cfg.policies.default_refusal), "groundedness_passed": True}

        user = _user_from_config(config)
        draft = state.get("draft_response") or ""
        violations = list(state.get("policy_violations") or [])
        tokens = state.get("tokens_used", 0)
        regen = state.get("regen_count", 0)
        vault = deps.vaults.get(state.get("pii_vault_ref"))

        # 8a. Leak check: raw PII in model output -> sanitize
        if deps.pii.applies("llm_output"):
            leaks = deps.pii.detect(draft)
            if leaks:
                violations.append({
                    "stage": "verification", "rule": "output_pii_leak", "severity": "warn",
                    "message": f"Sanitised {len(leaks)} PII span(s) emitted by model",
                })
                draft = deps.pii.sanitize(draft, where="llm_output", vault=vault)

        # 8b. Output regex rules
        out_dec = deps.policy.check_output(draft)
        violations.extend(out_dec.violations)
        if out_dec.blocked:
            return {
                "final_response": out_dec.refusal or "Response blocked by company output policy.",
                "policy_violations": violations,
                "blocked": True,
                "status": "blocked",
                "groundedness_passed": False,
            }
        draft = out_dec.text

        # 8c. Output Python hooks
        hook_v = await deps.policy.run_hooks(
            "check_output",
            HookContext(user=user, request_id=state["request_id"], text=draft, route=state.get("intent_route"), tables=list(state.get("touched_tables") or [])),
        )
        violations.extend(hook_v)
        if any(v["severity"] == "block" for v in hook_v):
            msg = next(v["message"] for v in hook_v if v["severity"] == "block")
            return {
                "final_response": msg or "Response blocked by company output hook.",
                "policy_violations": violations,
                "blocked": True,
                "status": "blocked",
                "groundedness_passed": False,
            }

        # 8d. Groundedness / faithfulness check (when evidence was used)
        evidence_texts: list[str] = [ch["text"] for ch in (state.get("retrieved_chunks") or [])]
        if state.get("query_results"):
            evidence_texts.append(json.dumps(state["query_results"], ensure_ascii=False))
        if state.get("tool_results"):
            evidence_texts.append(json.dumps(state["tool_results"], ensure_ascii=False))

        gp = deps.cfg.policies.grounding_policy
        grounded_ok = True
        feedback = ""
        if evidence_texts and state.get("intent_route") in ("rag", "database", "hybrid"):
            if gp.checker in ("lexical", "both"):
                framing = f"{state.get('sanitized_query', '')} {' '.join(state.get('touched_tables') or [])}"
                grounded_ok, feedback = _lexical_groundedness(draft, evidence_texts, gp.min_support, framing_text=framing)
            if grounded_ok and gp.checker in ("llm", "both"):
                try:
                    verdict, usage = await deps.models.chat("fast_grader").structured(
                        [
                            {"role": "system", "content": "Verify whether every factual claim in the draft answer is supported by the evidence. Return grounded=true or false."},
                            {"role": "user", "content": f"Evidence:\n{' '.join(evidence_texts)[:4000]}\n\nDraft:\n{draft}"},
                        ],
                        GroundednessVerdict,
                        max_tokens=160,
                    )
                    tokens += usage.total_tokens
                    grounded_ok = verdict.grounded
                    feedback = verdict.feedback
                except (LLMError, StructuredOutputError):
                    pass

        if not grounded_ok:
            violations.append({
                "stage": "verification", "rule": "groundedness_failed",
                "severity": "block" if gp.mode == "strict" else "warn",
                "message": feedback or "Draft contains claims not supported by retrieved evidence.",
            })
            if gp.mode == "strict":
                if regen < gp.max_regenerations:
                    return {
                        "groundedness_passed": False,
                        "groundedness_feedback": feedback,
                        "regen_count": regen + 1,
                        "policy_violations": violations,
                        "tokens_used": tokens,
                    }
                draft = (
                    "I cannot verify that all claims in the response are supported by the authorised data available, "
                    "so I am declining to answer rather than risk inaccuracy."
                )

        # 8e. Mandatory compliance disclaimers
        classifications = [ch["classification"] for ch in (state.get("retrieved_chunks") or [])]
        disclaimers = deps.policy.disclaimers_for(
            text=f"{state.get('sanitized_query', '')}\n{draft}",
            tables=list(state.get("touched_tables") or []),
            classifications=classifications,
            route=state.get("intent_route", "direct"),
        )
        if disclaimers:
            footer = "\n\n---\n" + "\n".join(f"_Disclaimer: {d}_" for d in disclaimers)
            draft = draft + footer

        return {
            "final_response": draft,
            "groundedness_passed": grounded_ok,
            "groundedness_feedback": feedback,
            "policy_violations": violations,
            "tokens_used": tokens,
        }

    # 9. AUDIT AND RESPOND NODE (deterministic) ------------------------------
    async def audit_and_respond_node(state: HarnessState, config: RunnableConfig) -> dict[str, Any]:
        user = _user_from_config(config)
        sanitized_q = state.get("sanitized_query") or ""
        final_resp = state.get("final_response") or deps.cfg.policies.default_refusal
        latency_ms = int((time.monotonic() - (state.get("started_at") or time.monotonic())) * 1000)
        alias = "sql_specialist" if state.get("intent_route") == "database" else "chat_default"
        model_sha = await deps.models.digest(alias)
        model_id = state.get("model_used") or deps.models.entry("chat_default").model_id
        doc_ids = sorted({ch["doc_id"] for ch in (state.get("retrieved_chunks") or [])})
        violations = list(state.get("policy_violations") or [])
        status = state.get("status") or ("blocked" if state.get("blocked") else "ok")

        reasoning_excerpt = None
        if deps.cfg.policies.audit.record_reasoning and state.get("reasoning_trace"):
            reasoning_excerpt = deps.pii.sanitize(state["reasoning_trace"][:2000], where="audit_logs", force=True)

        # Ensure audit logs never contain raw PII
        safe_sql = deps.pii.sanitize(state.get("validated_query") or "", where="audit_logs") or None
        safe_violations = deps.pii.sanitize_obj(violations, where="audit_logs")

        rec = AuditRecord(
            request_id=state.get("request_id") or uuid.uuid4().hex,
            user_id=user.user_id,
            roles=list(user.roles),
            model_id=model_id,
            model_sha256=model_sha,
            sanitized_query_hash=hash_query(sanitized_q),
            route=state.get("intent_route") or "direct",
            retrieved_doc_ids=doc_ids,
            validated_sql=safe_sql,
            policy_violations=safe_violations,
            latency_ms=latency_ms,
            tokens_used=int(state.get("tokens_used") or 0),
            status=status,
            tenant_id=user.tenant_id,
            thread_id=state.get("thread_id"),
            reasoning_excerpt=reasoning_excerpt,
        )
        await deps.audit.append(rec)
        deps.telemetry.emit_request({
            "request_id": rec.request_id,
            "user_id": rec.user_id,
            "route": rec.route,
            "model_id": rec.model_id,
            "model_sha256": rec.model_sha256,
            "latency_ms": rec.latency_ms,
            "tokens_used": rec.tokens_used,
            "status": rec.status,
            "violations_count": len(safe_violations),
        })

        # Keep checkpointed AIMessage SANITIZED (unmasking happens ONLY at response boundary)
        return {
            "final_response": final_resp,
            "messages": [AIMessage(content=final_resp)],
        }

    return {
        "input_guard": input_guard_node,
        "context_budget": context_budget_node,
        "router": router_node,
        "rbac_rag": rbac_rag_node,
        "database_agent": database_agent_subgraph,
        "custom_tool": custom_tool_node,
        "synthesis": synthesis_node,
        "verification_sensor": verification_sensor_node,
        "audit_and_respond": audit_and_respond_node,
    }


def _extractive_summary(messages: list[BaseMessage]) -> str:
    lines: list[str] = []
    for m in messages[-8:]:
        role = "User" if isinstance(m, HumanMessage) else "Assistant" if isinstance(m, AIMessage) else "Note"
        snippet = str(m.content).replace("\n", " ").strip()[:160]
        lines.append(f"- {role}: {snippet}")
    return "\n".join(lines)
