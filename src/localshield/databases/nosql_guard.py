"""Deterministic guard for LLM-generated MongoDB queries (JSON spec)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from localshield.config.schemas import DatabaseConfig
from localshield.databases.policy import DBPolicy, TablePolicy
from localshield.databases.sql_guard import SQLValidationError

MAX_SPEC_CHARS = 10_000
ALLOWED_OPERATIONS = {"find", "aggregate", "count"}
ALLOWED_STAGES = {"$match", "$group", "$sort", "$limit", "$skip", "$project", "$count", "$unwind", "$addFields", "$set", "$sample"}
FORBIDDEN_KEYS = {
    "$where", "$function", "$accumulator", "$out", "$merge", "$lookup", "$graphLookup", "$unionWith",
    "$facet", "$collStats", "$indexStats", "$currentOp", "$listSessions", "$planCacheStats", "$changeStream",
    "$getField", "$setField", "$jsonSchema",
}


@dataclass
class ValidatedMongoQuery:
    spec: dict[str, Any]  # contains ":placeholder" strings in row filters (bound at execution)
    collection: str
    tables: list[str]
    blocked_fields: set[str] = field(default_factory=set)
    masked_fields: set[str] = field(default_factory=set)
    limit: int = 0

    @property
    def sql(self) -> str:  # uniform accessor for audit/state
        return json.dumps(self.spec, sort_keys=True, default=str)


def _scan(node: Any, hidden: set[str], path: str = "") -> None:
    """Reject forbidden operators, placeholder smuggling, and references to blocked/masked fields."""
    if isinstance(node, dict):
        for k, v in node.items():
            ks = str(k)
            if ks in FORBIDDEN_KEYS:
                raise SQLValidationError("forbidden_operator", f"MongoDB operator '{ks}' is not allowed.")
            if not ks.startswith("$") and ks.split(".")[0].lower() in hidden:
                raise SQLValidationError("blocked_column", f"Field '{ks}' is not available to you.")
            _scan(v, hidden, f"{path}.{ks}")
    elif isinstance(node, list):
        for v in node:
            _scan(v, hidden, path)
    elif isinstance(node, str):
        if node.startswith(":"):
            raise SQLValidationError("bind_parameter", "Placeholders are not allowed in queries; use literals.")
        if node.startswith("$") and node.lstrip("$").split(".")[0].lower() in hidden:
            raise SQLValidationError("blocked_column", f"Field '{node}' is not available to you.")


def _row_filter(tpol: TablePolicy) -> dict[str, Any] | None:
    if tpol.unrestricted_rows:
        return None
    preds = []
    for g in tpol.grants:
        if not isinstance(g.predicate, dict):
            raise SQLValidationError("policy_error", "MongoDB row filters must be filter documents.")
        preds.append(g.predicate)
    return preds[0] if len(preds) == 1 else {"$or": preds}


def validate_nosql(raw: str, db: DatabaseConfig, policy: DBPolicy) -> ValidatedMongoQuery:
    if db.dialect != "mongodb":
        raise SQLValidationError("wrong_dialect", f"Database '{db.name}' is not MongoDB.")
    if not raw or len(raw) > MAX_SPEC_CHARS:
        raise SQLValidationError("bad_query", "Query is empty or too long.")
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SQLValidationError("parse_error", f"Query must be valid JSON: {e.msg}") from e
    if not isinstance(spec, dict):
        raise SQLValidationError("bad_query", "Query must be a JSON object.")
    unknown = set(spec) - {"collection", "operation", "filter", "projection", "sort", "limit", "pipeline"}
    if unknown:
        raise SQLValidationError("bad_query", f"Unknown query keys: {sorted(unknown)}")
    op = spec.get("operation", "find")
    if op not in ALLOWED_OPERATIONS:
        raise SQLValidationError("forbidden_statement", f"Operation '{op}' is not allowed (read-only: find, aggregate, count).")
    coll = str(spec.get("collection", "")).lower()
    tpol = policy.table(coll)
    if not coll or tpol is None:
        raise SQLValidationError("table_not_allowed", f"Collection '{coll}' does not exist or is not available to you.")

    # Most restrictive treatment for document stores (no per-row CASE possible).
    fields: set[str] = set()
    for g in tpol.grants:
        fields |= set(g.blocked) | set(g.masked)
    blocked = {f for f in fields if tpol.worst_status(f) == "blocked"}
    masked = {f for f in fields if tpol.worst_status(f) == "masked"}
    hidden = blocked | masked

    for key in ("filter", "projection", "sort", "pipeline"):
        if key in spec:
            _scan(spec[key], hidden)

    row = _row_filter(tpol)
    limit = spec.get("limit", db.max_rows)
    limit = db.max_rows if not isinstance(limit, int) or limit <= 0 else min(limit, db.max_rows)

    out: dict[str, Any] = {"collection": coll, "operation": op, "limit": limit}
    flt = spec.get("filter") or {}
    if not isinstance(flt, dict):
        raise SQLValidationError("bad_query", "'filter' must be an object.")
    if op in ("find", "count"):
        out["filter"] = {"$and": [flt, row]} if row else flt
        if op == "find":
            proj = spec.get("projection") or {}
            if not isinstance(proj, dict):
                raise SQLValidationError("bad_query", "'projection' must be an object.")
            inclusive = any(v in (1, True) for k, v in proj.items() if k != "_id")
            if inclusive:
                proj = {k: v for k, v in proj.items() if k.split(".")[0].lower() not in hidden}
            else:
                proj = {**proj, **dict.fromkeys(sorted(hidden), 0)}
            out["projection"] = proj
            if spec.get("sort"):
                out["sort"] = spec["sort"]
    else:  # aggregate
        pipeline = spec.get("pipeline")
        if not isinstance(pipeline, list) or not pipeline:
            raise SQLValidationError("bad_query", "'pipeline' must be a non-empty array.")
        for stage in pipeline:
            if not isinstance(stage, dict) or len(stage) != 1 or next(iter(stage)) not in ALLOWED_STAGES:
                raise SQLValidationError(
                    "forbidden_operator", f"Pipeline stages must be one of {sorted(ALLOWED_STAGES)}."
                )
        pre = [{"$match": row}] if row else []
        out["pipeline"] = [*pre, *pipeline, {"$limit": limit}]
    return ValidatedMongoQuery(spec=out, collection=coll, tables=[coll], blocked_fields=blocked, masked_fields=masked, limit=limit)


def bind_placeholders(node: Any, params: dict[str, Any]) -> Any:
    """Replace ``":name"`` strings (only ever produced from config row filters) with bound values."""
    if isinstance(node, dict):
        return {k: bind_placeholders(v, params) for k, v in node.items()}
    if isinstance(node, list):
        return [bind_placeholders(v, params) for v in node]
    if isinstance(node, str) and node.startswith(":"):
        return params.get(node[1:])
    return node


def strip_hidden(doc: dict[str, Any], blocked: set[str], masked: set[str], mask_literal: str) -> dict[str, Any]:
    """Post-query defence: drop blocked fields, mask masked fields (top level)."""
    out: dict[str, Any] = {}
    for k, v in doc.items():
        kl = k.lower()
        if kl in blocked:
            continue
        out[k] = mask_literal if kl in masked else v
    return out
