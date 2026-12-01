"""Unit tests for universal sqlglot AST SQL gateway and MongoDB NoSQL guard."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.conftest import make_user

from localshield.config.schemas import DatabaseConfig, RoleAccess
from localshield.databases.catalog import ColumnInfo, DatabaseCatalog, TableInfo
from localshield.databases.nosql_guard import validate_nosql
from localshield.databases.policy import resolve_db_policy
from localshield.databases.sql_guard import SQLValidationError, validate_and_rewrite
from localshield.databases.sqlalchemy_adapter import SQLAlchemyAdapter


def _catalog_for_demo() -> DatabaseCatalog:
    return DatabaseCatalog(
        database="company_demo",
        introspected_at=0.0,
        tables={
            "departments": TableInfo(name="departments", columns=[ColumnInfo(name="id"), ColumnInfo(name="name")]),
            "employees": TableInfo(
                name="employees",
                columns=[
                    ColumnInfo(name=c)
                    for c in ("id", "user_id", "full_name", "email", "phone", "ssn", "department", "title", "salary", "manager_user_id", "hire_date")
                ],
            ),
            "projects": TableInfo(name="projects", columns=[ColumnInfo(name=c) for c in ("id", "name", "department", "status", "budget_usd")]),
            "tickets": TableInfo(name="tickets", columns=[ColumnInfo(name=c) for c in ("id", "project_id", "department", "assignee_user_id", "title", "priority", "status")]),
            "sales_orders": TableInfo(name="sales_orders", columns=[ColumnInfo(name=c) for c in ("id", "customer_name", "sales_rep_user_id", "amount_usd", "region", "status", "closed_date")]),
            "compensation_reviews": TableInfo(name="compensation_reviews", columns=[ColumnInfo(name=c) for c in ("id", "employee_user_id", "review_year", "bonus_usd", "rating", "notes")]),
        },
    )


def test_sql_rewrite_injects_row_filter_masks_and_strips_blocked(app_config) -> None:
    db = app_config.databases.get("company_demo")
    policy = resolve_db_policy(db, app_config.roles, ["employee"])
    vq = validate_and_rewrite("SELECT * FROM employees", db, policy, _catalog_for_demo())
    assert "user_department" in vq.placeholders
    assert "ssn" not in vq.sql.lower()
    assert "salary" not in vq.sql.lower()
    assert "***MASKED***" in vq.sql
    assert f"LIMIT {db.max_rows}" in vq.sql.upper()


@pytest.mark.parametrize(
    "bad_sql,expected_code",
    [
        ("DROP TABLE employees", "not_select"),
        ("DELETE FROM employees WHERE id = 1", "not_select"),
        ("INSERT INTO departments (name) VALUES ('hack')", "not_select"),
        ("SELECT * FROM employees; DROP TABLE employees", "multiple_statements"),
        ("SELECT * FROM secret_audit_vault", "table_not_allowed"),
        ("SELECT * FROM employees UNION SELECT * FROM secret_audit_vault", "table_not_allowed"),
        ("SELECT full_name, ssn FROM employees", "blocked_column"),
        ("SELECT full_name, salary FROM employees", "blocked_column"),
        ("SELECT * FROM employees WHERE department = :user_department", "bind_parameter"),
        ("SELECT pg_read_file('/etc/passwd') FROM employees", "dangerous_function"),
        ("SELECT load_extension('evil') FROM employees", "dangerous_function"),
        ("WITH x AS (DELETE FROM employees RETURNING *) SELECT * FROM x", "forbidden_statement"),
        ("SELECT * FROM sqlite_master", "table_not_allowed"),
        ("SELECT randomblob(900000000) FROM employees", "dangerous_function"),
        ("SELECT zeroblob(100000000) FROM employees", "dangerous_function"),
        ("SELECT repeat('a', 10000000) FROM employees", "dangerous_function"),
        ("SELECT lpad('a', 10000000, 'b') FROM employees", "dangerous_function"),
        ("WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT x FROM cnt", "recursive_cte"),
    ],
)
def test_sql_guard_rejects_malicious_queries(app_config, bad_sql: str, expected_code: str) -> None:
    db = app_config.databases.get("company_demo")
    policy = resolve_db_policy(db, app_config.roles, ["employee"])
    with pytest.raises(SQLValidationError) as exc:
        validate_and_rewrite(bad_sql, db, policy, _catalog_for_demo())
    assert exc.value.code == expected_code


def test_sql_guard_enforces_max_joins_cap(app_config) -> None:
    db = app_config.databases.get("company_demo").model_copy(update={"max_joins": 2})
    policy = resolve_db_policy(db, app_config.roles, ["employee"])
    sql = (
        "SELECT d1.name FROM departments d1 "
        "JOIN departments d2 ON d1.id = d2.id "
        "JOIN departments d3 ON d2.id = d3.id "
        "JOIN departments d4 ON d3.id = d4.id"
    )
    with pytest.raises(SQLValidationError) as exc:
        validate_and_rewrite(sql, db, policy, _catalog_for_demo())
    assert exc.value.code == "too_many_joins"


@pytest.mark.parametrize("dialect", ["postgresql", "mysql", "mssql", "oracle", "sqlite", "duckdb"])
def test_sql_rewrite_works_across_dialects(app_config, dialect: str) -> None:
    db = DatabaseConfig(
        name="multi",
        description="test",
        dialect=dialect,  # type: ignore[arg-type]
        connection_url_env="TEST_URL",
        allowed_tables=["employees"],
        role_access={
            "employee": RoleAccess(
                allowed_tables=["employees"],
                blocked_columns=["employees.ssn"],
                masked_columns=["employees.phone"],
                row_filter_policy={"employees": "department = :user_department"},
            )
        },
    )
    policy = resolve_db_policy(db, app_config.roles, ["employee"])
    vq = validate_and_rewrite("SELECT full_name, phone FROM employees", db, policy, _catalog_for_demo())
    assert "user_department" in vq.placeholders
    assert "***MASKED***" in vq.sql
    assert "ssn" not in vq.sql.lower()


@pytest.mark.asyncio
async def test_multi_role_prevents_privilege_blending(app_config, demo_db_path: Path) -> None:
    """User with [employee, manager]: employee sees dept (salary blocked), manager sees direct reports (salary masked).
    Querying employees MUST NOT expose raw salary on ANY row and MUST mask/null properly per row."""
    db = app_config.databases.get("company_demo")
    policy = resolve_db_policy(db, app_config.roles, ["manager"])  # inherits employee
    vq = validate_and_rewrite("SELECT user_id, full_name, salary FROM employees ORDER BY id", db, policy, _catalog_for_demo())
    user = make_user("mgr_dan", ["manager"], department="Engineering")
    adapter = SQLAlchemyAdapter(db, f"sqlite:///{demo_db_path.as_posix()}")
    try:
        res = await adapter.execute(vq.sql, vq.bind(user.sql_params()), user, policy.roles)
    finally:
        await adapter.close()
    assert len(res.rows) == 3  # Engineering dept (alice, bob, dan)
    for row in res.rows:
        assert row["salary"] in ("***MASKED***", None)
        assert not isinstance(row["salary"], int)


def test_nosql_guard_enforces_rbac_and_blocks_dangerous_operators(app_config) -> None:
    mongo_db = DatabaseConfig(
        name="logs_mongo",
        description="logs",
        dialect="mongodb",
        connection_url_env="MONGO_URL",
        mongo_database="logs",
        allowed_tables=["events"],
        role_access={
            "engineer": RoleAccess(
                allowed_tables=["events"],
                blocked_columns=["events.client_ip"],
                masked_columns=["events.session_token"],
                row_filter_policy={"events": {"team": ":user_department"}},
            )
        },
    )
    policy = resolve_db_policy(mongo_db, app_config.roles, ["engineer"])

    ok = validate_nosql('{"collection":"events","operation":"find","filter":{"level":"error"},"limit":500}', mongo_db, policy)
    assert ok.limit == mongo_db.max_rows
    assert "$and" in ok.spec["filter"]
    assert ok.spec["projection"]["client_ip"] == 0

    with pytest.raises(SQLValidationError):
        validate_nosql('{"collection":"events","operation":"find","filter":{"$where":"this.x == 1"}}', mongo_db, policy)
    with pytest.raises(SQLValidationError):
        validate_nosql('{"collection":"events","operation":"find","filter":{"client_ip":"1.2.3.4"}}', mongo_db, policy)
    with pytest.raises(SQLValidationError):
        validate_nosql('{"collection":"secrets","operation":"find","filter":{}}', mongo_db, policy)
