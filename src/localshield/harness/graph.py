"""LangGraph StateGraph compilation and high-level HarnessRuntime."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command

from localshield.auth.base import UserContext
from localshield.harness.checkpointer import canonical_thread_id, verify_thread_owner
from localshield.harness.nodes import HarnessDeps, build_nodes
from localshield.harness.state import HarnessState
from localshield.types import Citation, PolicyViolation


@dataclass
class HarnessResponse:
    request_id: str
    thread_id: str
    status: str  # ok | blocked | hitl_pending | hitl_rejected | error
    response: str
    route: str = "direct"
    citations: list[Citation] = field(default_factory=list)
    policy_violations: list[PolicyViolation] = field(default_factory=list)
    validated_sql: str | None = None
    tokens_used: int = 0
    latency_ms: int = 0
    hitl_payload: dict[str, Any] | None = None


def compile_harness(deps: HarnessDeps, checkpointer: Any = None) -> Any:
    """Assemble and compile the LocalShield LangGraph StateGraph."""
    nodes = build_nodes(deps)
    g = StateGraph(HarnessState)
    for name, fn in nodes.items():
        g.add_node(name, fn)

    g.add_edge(START, "input_guard")
    g.add_conditional_edges(
        "input_guard",
        lambda s: "blocked" if s.get("blocked") else "ok",
        {"blocked": "audit_and_respond", "ok": "context_budget"},
    )
    g.add_edge("context_budget", "router")
    g.add_conditional_edges(
        "router",
        lambda s: s.get("intent_route", "direct"),
        {
            "blocked": "audit_and_respond",
            "direct": "synthesis",
            "rag": "rbac_rag",
            "database": "database_agent",
            "hybrid": "rbac_rag",
            "custom_tool": "custom_tool",
        },
    )
    g.add_conditional_edges(
        "rbac_rag",
        lambda s: (
            "blocked"
            if s.get("blocked")
            else ("database" if s.get("intent_route") == "hybrid" and s.get("selected_db") else "synthesis")
        ),
        {"blocked": "audit_and_respond", "database": "database_agent", "synthesis": "synthesis"},
    )
    g.add_edge("database_agent", "synthesis")
    g.add_edge("custom_tool", "synthesis")
    g.add_edge("synthesis", "verification_sensor")

    def _after_verification(s: HarnessState) -> str:
        gp = deps.cfg.policies.grounding_policy
        if (
            not s.get("blocked")
            and gp.mode == "strict"
            and not s.get("groundedness_passed", True)
            and s.get("regen_count", 0) <= gp.max_regenerations
            and not s.get("final_response")
        ):
            return "regenerate"
        return "audit"

    g.add_conditional_edges(
        "verification_sensor",
        _after_verification,
        {"regenerate": "synthesis", "audit": "audit_and_respond"},
    )
    g.add_edge("audit_and_respond", END)
    return g.compile(checkpointer=checkpointer)


class HarnessRuntime:
    """Executes compiled LangGraph runs with zero-trust identity propagation & PII vault lifecycle."""

    def __init__(self, deps: HarnessDeps, graph: Any) -> None:
        self.deps = deps
        self.graph = graph

    def _finalize_response(
        self,
        result: dict[str, Any],
        *,
        user: UserContext,
        request_id: str,
        thread_id: str,
        started: float,
    ) -> HarnessResponse:
        latency_ms = int((time.monotonic() - started) * 1000)
        interrupts = result.get("__interrupt__")
        if interrupts:
            first = interrupts[0]
            payload = getattr(first, "value", first)
            return HarnessResponse(
                request_id=request_id,
                thread_id=thread_id,
                status="hitl_pending",
                response="This request requires manager/admin approval before proceeding.",
                route=result.get("intent_route", "database"),
                policy_violations=list(result.get("policy_violations") or []),
                validated_sql=result.get("validated_query"),
                tokens_used=int(result.get("tokens_used") or 0),
                latency_ms=latency_ms,
                hitl_payload=payload if isinstance(payload, dict) else {"detail": payload},
            )

        text = str(result.get("final_response") or self.deps.cfg.policies.default_refusal)
        # Restore authorized PII ONLY in final HTTP payload, NEVER in checkpointer/logs
        eff = self.deps.cfg.roles.resolve(list(user.roles))
        vault = self.deps.vaults.get(result.get("pii_vault_ref") or request_id)
        if eff.can_view_unmasked_pii and vault is not None:
            text = vault.restore(text)

        return HarnessResponse(
            request_id=result.get("request_id") or request_id,
            thread_id=thread_id,
            status=result.get("status") or ("blocked" if result.get("blocked") else "ok"),
            response=text,
            route=result.get("intent_route") or "direct",
            citations=list(result.get("citations") or []),
            policy_violations=list(result.get("policy_violations") or []),
            validated_sql=result.get("validated_query"),
            tokens_used=int(result.get("tokens_used") or 0),
            latency_ms=latency_ms,
        )

    async def chat(
        self,
        query: str,
        user: UserContext,
        *,
        session_id: str | None = None,
    ) -> HarnessResponse:
        started = time.monotonic()
        request_id = uuid.uuid4().hex
        sid = session_id or uuid.uuid4().hex[:12]
        thread_id = canonical_thread_id(user.user_id, sid)
        verify_thread_owner(thread_id, user.user_id)
        await self.deps.audit.register_or_verify_thread(
            thread_id, user.user_id, user.tenant_id, ttl_days=self.deps.cfg.policies.audit.thread_ttl_days
        )
        eff = self.deps.cfg.roles.resolve(list(user.roles))

        config: RunnableConfig = {
            "configurable": {
                "thread_id": thread_id,
                "user_context": user,
                "request_id": request_id,
                "raw_query": query,
            },
            "recursion_limit": max(12, eff.max_agent_steps * 3),
        }
        try:
            result = await self.graph.ainvoke(
                {"request_id": request_id, "thread_id": thread_id, "started_at": started},
                config=config,
            )
            return self._finalize_response(result, user=user, request_id=request_id, thread_id=thread_id, started=started)
        finally:
            # Always destroy vault unless paused on HITL (in which case TTL bounds it)
            if not self._is_pending_hitl(thread_id):
                self.deps.vaults.destroy(request_id)

    def _is_pending_hitl(self, thread_id: str) -> bool:
        try:
            rec = self.deps.audit._get_approval(thread_id)
            return rec is not None and rec.status == "pending"
        except Exception:  # noqa: BLE001
            return False

    async def astream_chat(
        self,
        query: str,
        user: UserContext,
        *,
        session_id: str | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield structured progress & final events suitable for SSE streaming."""
        started = time.monotonic()
        request_id = uuid.uuid4().hex
        sid = session_id or uuid.uuid4().hex[:12]
        thread_id = canonical_thread_id(user.user_id, sid)
        verify_thread_owner(thread_id, user.user_id)
        await self.deps.audit.register_or_verify_thread(
            thread_id, user.user_id, user.tenant_id, ttl_days=self.deps.cfg.policies.audit.thread_ttl_days
        )
        eff = self.deps.cfg.roles.resolve(list(user.roles))
        config: RunnableConfig = {
            "configurable": {
                "thread_id": thread_id,
                "user_context": user,
                "request_id": request_id,
                "raw_query": query,
            },
            "recursion_limit": max(12, eff.max_agent_steps * 3),
        }
        yield {"event": "meta", "data": {"request_id": request_id, "thread_id": thread_id}}
        last_state: dict[str, Any] = {}
        try:
            async for chunk in self.graph.astream(
                {"request_id": request_id, "thread_id": thread_id, "started_at": started},
                config=config,
                stream_mode="updates",
            ):
                for node_name, update in chunk.items():
                    if node_name == "__interrupt__":
                        last_state["__interrupt__"] = update
                        yield {"event": "hitl_pending", "data": {"thread_id": thread_id}}
                    elif isinstance(update, dict):
                        last_state.update(update)
                        yield {"event": "stage", "data": {"node": node_name}}
            final = self._finalize_response(last_state, user=user, request_id=request_id, thread_id=thread_id, started=started)
            yield {
                "event": "final",
                "data": {
                    "request_id": final.request_id,
                    "thread_id": final.thread_id,
                    "status": final.status,
                    "route": final.route,
                    "response": final.response,
                    "citations": final.citations,
                    "policy_violations": final.policy_violations,
                    "validated_sql": final.validated_sql,
                    "tokens_used": final.tokens_used,
                    "latency_ms": final.latency_ms,
                    "hitl_payload": final.hitl_payload,
                },
            }
        finally:
            if not self._is_pending_hitl(thread_id):
                self.deps.vaults.destroy(request_id)

    async def resume_approval(
        self,
        thread_id: str,
        approver: UserContext,
        *,
        approved: bool,
        note: str | None = None,
    ) -> HarnessResponse:
        """Authorize approver, record decision, and resume the interrupted LangGraph thread."""
        started = time.monotonic()
        rec = await self.deps.hitl.authorize_decision(thread_id, approver, approved=approved, note=note)
        # Reconstruct the original requester's verified UserContext (saved server-side at interrupt time)
        # so execution binds requester row filters and PII unmasking rules, never escalating to approver's scope.
        req_ctx_data = rec.action_summary.get("_requester_context")
        exec_user = UserContext.model_validate(req_ctx_data) if isinstance(req_ctx_data, dict) else approver
        config: RunnableConfig = {
            "configurable": {
                "thread_id": thread_id,
                "user_context": exec_user,
                "request_id": rec.request_id,
            },
        }
        try:
            result = await self.graph.ainvoke(
                Command(resume={"approved": approved, "decided_by": approver.user_id, "note": note or ""}),
                config=config,
            )
            return self._finalize_response(
                result, user=exec_user, request_id=rec.request_id, thread_id=thread_id, started=started
            )
        finally:
            self.deps.vaults.destroy(rec.request_id)
