"""Database agent LangGraph subgraph: schema fetch -> SQL/NoSQL gen -> AST sensor -> HITL & read-only exec."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, Field

from localshield.auth.base import UserContext
from localshield.databases.base import DatabaseExecutionError
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.nosql_guard import validate_nosql
from localshield.databases.policy import resolve_db_policy
from localshield.databases.sql_guard import SQLValidationError, query_signature, validate_and_rewrite
from localshield.harness.state import HarnessState, is_doom_loop, make_tool_signature
from localshield.models.client import LLMError, StructuredOutputError
from localshield.security.hooks import HookContext

if TYPE_CHECKING:
    from localshield.harness.nodes import HarnessDeps

log = logging.getLogger("localshield.harness.db")


class QueryProposal(BaseModel):
    query: str = Field(description="Read-only SQL SELECT statement or MongoDB JSON query object.")


def _user_from_config(config: RunnableConfig) -> UserContext:
    configurable = config.get("configurable") or {}
    user = configurable.get("user_context")
    if not isinstance(user, UserContext):
        raise RuntimeError("missing verified UserContext in RunnableConfig['configurable']['user_context']")
    return user


def build_database_subgraph(deps: HarnessDeps) -> Any:
    """Compile the deterministic SQL/NoSQL validation, retry, doom-loop, HITL, and execution subgraph."""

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
            return {
                "validated_query": None,
                "query_error": state.get("query_error") or "No query generated.",
                "retry_count": retries + 1,
            }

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
    return db_graph.compile()
