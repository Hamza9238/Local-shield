"""Universal ``sqlglot`` AST gateway for LLM-generated SQL.

Pipeline (all deterministic; the LLM only proposes a string):

1. Parse (dialect-aware); exactly ONE statement; must be a read-only query.
2. Reject write/DDL/admin nodes anywhere in the tree (CTE write tricks, ``SELECT INTO``,
   ``FOR UPDATE``, ``PRAGMA``, ``EXEC`` ...), bind-parameter smuggling, and dangerous functions.
3. Resolve every *real* table through sqlglot's scope analysis (CTE shadowing handled) and
   verify it is in the caller's role-authorised allowlist — fail closed on anything unscoped.
4. Reject any reference to columns blocked for the user.
5. Replace every authorised table with a *secure view*::

       (SELECT <visible cols | masked literal | CASE per grant> FROM t WHERE <row filters>) AS <alias>

   which injects row-level predicates (bound parameters from the verified ``UserContext``),
   removes blocked columns (so ``SELECT *`` is safe) and masks masked columns.
6. Clamp ``LIMIT`` to ``max_rows``; emit SQL without comments.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import Scope, traverse_scope

from localshield.config.schemas import DatabaseConfig
from localshield.databases.catalog import DatabaseCatalog
from localshield.databases.policy import DBPolicy, Grant, TablePolicy

MAX_SQL_CHARS = 10_000


class SQLValidationError(Exception):
    """Deterministic rejection. ``message`` is safe to feed back to the model."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass
class ValidatedQuery:
    sql: str
    placeholders: set[str]
    tables: list[str]
    masked_columns: list[str] = field(default_factory=list)
    limit: int = 0

    def bind(self, params: dict[str, Any]) -> dict[str, Any]:
        """Select only the bind parameters this query uses (values come from UserContext)."""
        missing = [p for p in self.placeholders if p not in params]
        for p in missing:
            params = {**params, p: None}  # unknown attr => NULL => predicate matches nothing
        return {p: params[p] for p in self.placeholders}


_FORBIDDEN_NODE_NAMES = (
    "Insert", "Update", "Delete", "Drop", "Alter", "AlterTable", "AlterColumn", "Create", "Merge", "Command",
    "Copy", "Grant", "Revoke", "TruncateTable", "Set", "Use", "Transaction", "Commit", "Rollback", "Pragma",
    "Into", "Lock", "Attach", "Detach", "Kill", "LoadData", "Analyze", "Show", "Refresh", "Comment", "Cache",
    "Uncache", "Describe", "Export", "Declare", "Execute", "Call", "Vacuum",
)
FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = tuple(
    getattr(exp, n) for n in _FORBIDDEN_NODE_NAMES if hasattr(exp, n)
)
_BIND_NODES: tuple[type[exp.Expression], ...] = tuple(
    getattr(exp, n) for n in ("Placeholder", "Parameter", "SessionParameter") if hasattr(exp, n)
)
_SET_OP = getattr(exp, "SetOperation", exp.Union)

DANGEROUS_FUNCTIONS = frozenset(
    [
        "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_sleep",
        "pg_sleep_for", "pg_sleep_until", "pg_terminate_backend", "pg_cancel_backend",
        "pg_reload_conf", "pg_rotate_logfile", "pg_logdir_ls", "pg_advisory_lock",
        "pg_try_advisory_lock", "lo_import", "lo_export", "lo_get", "lo_put",
        "dblink", "dblink_exec", "dblink_connect", "set_config", "current_setting",
        "query_to_xml", "table_to_xml", "database_to_xml",
        "xp_cmdshell", "xp_dirtree", "xp_fileexist", "xp_regread", "xp_regwrite",
        "sp_executesql", "sp_oacreate", "sp_oamethod", "sp_configure",
        "openrowset", "opendatasource", "openquery", "load_file", "sys_exec", "sys_eval",
        "sleep", "benchmark", "get_lock", "release_lock", "load_extension",
        "readfile", "writefile", "edit", "fts3_tokenizer",
        "utl_file", "utl_http", "utl_tcp", "utl_smtp", "utl_inaddr",
        "httpuritype", "getclobval", "extractvalue", "updatexml",
        "read_csv", "read_csv_auto", "read_parquet", "read_json", "read_json_auto",
        "read_text", "read_blob", "glob", "copy_to", "sniff_csv",
        "parquet_scan", "json_scan", "csv_scan", "http_get", "http_post", "url_decode_exec",
        "system", "shell", "exec", "execute", "eval",
        "dbms_pipe", "dbms_lock", "dbms_scheduler", "dbms_random",
        # Memory / CPU amplification DoS functions (sqlglot maps lpad/rpad to exp.Pad -> "pad")
        "randomblob", "zeroblob", "generate_series", "repeat", "lpad", "rpad", "pad",
        "replicate", "space", "waitfor",
    ]
)
DANGEROUS_PREFIXES = ("pg_", "xp_", "dbms_", "utl_", "sys_exec", "lo_import", "lo_export")
DANGEROUS_QUALIFIERS = frozenset(
    {"pg_catalog", "information_schema", "sys", "master", "msdb", "mysql", "performance_schema",
     "sqlite_master", "sqlite_temp_master", "all_users", "dba_users", "v$session"}
)


def _fn_name(node: exp.Func) -> str:
    if isinstance(node, exp.Anonymous):
        return str(node.name).lower()
    try:
        return str(node.sql_name()).lower()
    except Exception:  # noqa: BLE001
        return type(node).__name__.lower()


def _parse_single(sql: str, dialect: str) -> Any:
    if not sql or not sql.strip():
        raise SQLValidationError("empty_query", "The query is empty.")
    if len(sql) > MAX_SQL_CHARS:
        raise SQLValidationError("query_too_long", f"The query exceeds {MAX_SQL_CHARS} characters.")
    try:
        stmts = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except SqlglotError as e:
        raise SQLValidationError("parse_error", f"The SQL could not be parsed for dialect '{dialect}': {str(e)[:200]}") from e
    if not stmts:
        raise SQLValidationError("empty_query", "The query is empty.")
    if len(stmts) > 1:
        raise SQLValidationError("multiple_statements", "Only a single SQL statement is allowed.")
    return stmts[0]


def _unwrap_root(root: Any) -> Any:
    while isinstance(root, (exp.Subquery, exp.Paren)):
        root = root.this
    return root


def check_read_only(root: Any) -> Any:
    """Structural allow/deny scan shared by the pre- and post-rewrite validation."""
    core = _unwrap_root(root)
    if not isinstance(core, (exp.Select, _SET_OP)):
        raise SQLValidationError(
            "not_select", f"Only read-only SELECT queries are allowed (got {type(core).__name__.upper()})."
        )
    for node in root.walk():
        if isinstance(node, FORBIDDEN_NODES):
            raise SQLValidationError(
                "forbidden_statement", f"'{type(node).__name__.upper()}' operations are not allowed; only SELECT is permitted."
            )
        if isinstance(node, exp.Func):
            name = _fn_name(node)
            if name in DANGEROUS_FUNCTIONS or name.startswith(DANGEROUS_PREFIXES):
                raise SQLValidationError("dangerous_function", f"Function '{name}' is not allowed.")
        if isinstance(node, exp.Dot):
            parts = [p.name.lower() for p in node.flatten() if isinstance(p, (exp.Identifier, exp.Column))]
            for part in parts:
                if part in DANGEROUS_QUALIFIERS or part.startswith(("dbms_", "utl_", "pg_")):
                    raise SQLValidationError("dangerous_function", f"Reference to '{part}' is not allowed.")
    return core


def _default_schemas(db: DatabaseConfig) -> set[str]:
    out = {db.schema_name.lower()} if db.schema_name else set()
    out |= {"sqlite": {"main"}, "duckdb": {"main"}, "postgresql": {"public"}, "mssql": {"dbo"}}.get(db.dialect, set())
    return out


def _resolve_table_key(t: exp.Table, policy: DBPolicy, db: DatabaseConfig) -> str:
    name = t.name.lower()
    db_arg = t.args.get("db")
    schema = db_arg.name.lower() if db_arg is not None else ""
    if t.args.get("catalog"):
        raise SQLValidationError("table_not_allowed", f"Cross-catalog reference to '{t.sql()}' is not allowed.")
    if schema:
        key = f"{schema}.{name}"
        if key in policy.tables:
            return key
        if schema in _default_schemas(db) and name in policy.tables:
            return name
        if schema in DANGEROUS_QUALIFIERS:
            raise SQLValidationError("table_not_allowed", f"Table '{t.sql()}' is not available.")
        raise SQLValidationError("table_not_allowed", f"Table '{schema}.{name}' is not available to you.")
    if name in policy.tables:
        return name
    qualified = [k for k in policy.tables if k.endswith(f".{name}")]
    if len(qualified) == 1:
        return qualified[0]
    raise SQLValidationError("table_not_allowed", f"Table '{name}' does not exist or you are not authorised to query it.")


def _all_table_names(policy: DBPolicy) -> set[str]:
    return set(policy.tables)


def _pred_expr(pred: str, dialect: str) -> Any:
    return sqlglot.parse_one(pred, read=dialect)


def _mask_expr(db: DatabaseConfig) -> Any:
    return exp.Null() if db.mask_strategy == "null" else exp.Literal.string(db.mask_literal)


def _column_expr(col: str, tpol: TablePolicy, db: DatabaseConfig, dialect: str) -> Any:
    """Expression for one output column of the secure view (None => column omitted)."""
    statuses = {g.status(col) for g in tpol.grants}
    if statuses == {"blocked"}:
        return None
    ident = exp.column(exp.to_identifier(col))
    if statuses == {"visible"}:
        return ident
    if statuses == {"masked"}:
        return _mask_expr(db)
    # Mixed treatment across grants => per-row CASE, most permissive grant first.
    ordered: list[tuple[Grant, str]] = sorted(
        ((g, g.status(col)) for g in tpol.grants), key=lambda x: {"visible": 0, "masked": 1, "blocked": 2}[x[1]]
    )
    needs_text_cast = db.mask_strategy == "literal" and any(s == "masked" for _, s in ordered)
    value_visible: Any = ident
    if needs_text_cast:
        value_visible = exp.Cast(this=ident.copy(), to=exp.DataType.build("varchar"))
    ifs: list[exp.If] = []
    for g, status in ordered:
        if status == "blocked":
            continue
        value = value_visible.copy() if status == "visible" else _mask_expr(db)
        if g.predicate is None:
            ifs.append(exp.If(this=exp.true(), true=value))
            break
        assert isinstance(g.predicate, str)
        ifs.append(exp.If(this=exp.Paren(this=_pred_expr(g.predicate, dialect)), true=value))
    return exp.Case(ifs=ifs, default=exp.Null())


def _build_view(
    t: exp.Table, key: str, tpol: TablePolicy, db: DatabaseConfig, catalog: DatabaseCatalog | None, dialect: str
) -> tuple[Any, list[str]]:
    """Return ``(replacement_node, masked_column_names)`` for a table reference."""
    alias_node = t.args.get("alias")
    alias_name = alias_node.name if alias_node is not None and alias_node.name else t.name
    db_arg = t.args.get("db")
    base = exp.Table(this=exp.to_identifier(t.name), db=db_arg.copy() if db_arg is not None else None)
    needs_view = (not tpol.unrestricted_rows) or tpol.has_column_rules
    if not needs_view:
        return t, []
    masked: list[str] = []
    select = exp.Select()
    if tpol.has_column_rules:
        cols = catalog.columns(key.split(".")[-1]) if catalog else None
        if not cols:
            raise SQLValidationError(
                "schema_unavailable",
                f"Column policy for '{key}' requires the schema catalog; run `shield db introspect` first.",
            )
        exprs: list[Any] = []
        for c in cols:
            e = _column_expr(c, tpol, db, dialect)
            if e is None:
                continue
            if tpol.best_status(c) != "visible" or any(g.status(c) == "masked" for g in tpol.grants):
                masked.append(f"{key}.{c}")
            exprs.append(e if isinstance(e, exp.Column) and e.name == c else exp.alias_(e, exp.to_identifier(c)))
        if not exprs:
            raise SQLValidationError("table_not_allowed", f"All columns of '{key}' are blocked for you.")
        select = select.select(*exprs, copy=False)
    else:
        select = select.select(exp.Star(), copy=False)
    select = select.from_(base, copy=False)
    if not tpol.unrestricted_rows:
        preds = []
        for g in tpol.grants:
            assert isinstance(g.predicate, str), "SQL tables require string predicates"
            preds.append(exp.Paren(this=_pred_expr(g.predicate, dialect)))
        cond = preds[0] if len(preds) == 1 else exp.or_(*preds)
        select = select.where(cond, copy=False)
    sub = exp.Subquery(this=select, alias=exp.TableAlias(this=exp.to_identifier(alias_name)))
    return sub, masked


def _enforce_limit(core: Any, max_rows: int) -> int:
    existing: int | None = None
    lim = core.args.get("limit")
    if isinstance(lim, exp.Limit):
        e = lim.args.get("expression")
        if isinstance(e, exp.Literal) and e.is_int:
            existing = int(e.name)
    elif isinstance(lim, exp.Fetch):
        c = lim.args.get("count")
        if isinstance(c, exp.Literal) and c.is_int:
            existing = int(c.name)
    new = min(existing, max_rows) if existing is not None and existing >= 0 else max_rows
    core.set("limit", None)
    core.limit(new, copy=False)
    return new


def validate_and_rewrite(
    sql: str,
    db: DatabaseConfig,
    policy: DBPolicy,
    catalog: DatabaseCatalog | None,
) -> ValidatedQuery:
    """Validate LLM SQL and return a safe, rewritten, parameterised query. Raises on any violation."""
    if not db.is_sql:
        raise SQLValidationError("wrong_dialect", f"Database '{db.name}' is not a SQL database.")
    dialect = db.sqlglot_dialect
    root = _parse_single(sql, dialect)
    core = check_read_only(root)

    for node in root.walk():
        if isinstance(node, exp.With) and node.args.get("recursive") and not db.allow_recursive_cte:
            raise SQLValidationError("recursive_cte", "Recursive CTEs (WITH RECURSIVE) are not allowed.")
        if isinstance(node, _BIND_NODES):
            raise SQLValidationError("bind_parameter", "Parameters/placeholders are not allowed in queries; use literals.")
        if isinstance(node, exp.Table):
            for bad in ("version", "sample", "pivots", "hints"):
                if node.args.get(bad):
                    raise SQLValidationError("unsupported_table_clause", f"Table clause '{bad}' is not allowed.")
            if not isinstance(node.this, exp.Identifier):
                raise SQLValidationError("table_function", "Table-valued functions are not allowed.")
            al = node.args.get("alias")
            if al is not None and al.args.get("columns"):
                raise SQLValidationError("unsupported_table_clause", "Table alias column lists are not supported.")

    join_count = sum(1 for _ in root.find_all(exp.Join))
    if join_count > db.max_joins:
        raise SQLValidationError(
            "too_many_joins", f"Query uses {join_count} JOINs, exceeding the maximum allowed ({db.max_joins})."
        )

    scopes = traverse_scope(core) if isinstance(core, (exp.Select, _SET_OP)) else []
    real: list[tuple[exp.Table, str]] = []
    seen: set[int] = set()
    for scope in scopes:
        for t in scope.tables:
            seen.add(id(t))
            src = scope.sources.get(t.alias_or_name)
            if isinstance(src, Scope):
                continue  # reference to a CTE / derived table (validated in its own scope)
            real.append((t, _resolve_table_key(t, policy, db)))
    for t in root.find_all(exp.Table):
        if id(t) not in seen:
            raise SQLValidationError("unscoped_table", f"Could not safely resolve table reference '{t.sql()}'.")

    # --- blocked column references -------------------------------------------------------------
    blocked_by_alias: dict[str, set[str]] = {}
    blocked_any: set[str] = set()
    for t, key in real:
        tpol = policy.tables[key]
        explicit: set[str] = (
            set.intersection(*(set(g.blocked) for g in tpol.grants)) if tpol.grants else set()
        )
        blocked_by_alias.setdefault(t.alias_or_name.lower(), set()).update(explicit)
        blocked_any |= explicit
    for col in root.find_all(exp.Column):
        cname = col.name.lower()
        if not cname or cname == "*":
            continue
        qual = col.table.lower() if col.table else ""
        if (qual and cname in blocked_by_alias.get(qual, set())) or (not qual and cname in blocked_any):
            raise SQLValidationError(
                "blocked_column", f"Column '{cname}' is not available to you. Remove it from the query."
            )

    # --- secure-view rewrite ----------------------------------------------------------------------
    masked_cols: list[str] = []
    tables_used: list[str] = []
    for t, key in real:
        tables_used.append(key)
        replacement, masked = _build_view(t, key, policy.tables[key], db, catalog, dialect)
        masked_cols += masked
        if replacement is not t:
            t.replace(replacement)
    # `root` may itself have been replaced if it was a bare table (impossible: root is a query).
    limit = _enforce_limit(core, db.max_rows)

    out_sql = root.sql(dialect=dialect, comments=False)
    check_read_only(_parse_single(out_sql, dialect))  # post-rewrite sanity (fail closed)
    placeholders = {str(p.name) for p in root.find_all(exp.Placeholder)}
    return ValidatedQuery(
        sql=out_sql,
        placeholders=placeholders,
        tables=sorted(set(tables_used)),
        masked_columns=sorted(set(masked_cols)),
        limit=limit,
    )


_WS = re.compile(r"\s+")


def query_signature(sql: str) -> str:
    """Normalised signature for doom-loop detection."""
    return _WS.sub(" ", sql.strip().rstrip(";").lower())
