"""Existing-database connectors with deterministic read-only / RBAC enforcement."""

from localshield.databases.base import BaseDatabaseAdapter, DatabaseExecutionError, QueryResult
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.policy import DBPolicy, resolve_db_policy
from localshield.databases.registry import DatabaseRegistry
from localshield.databases.sql_guard import SQLValidationError, ValidatedQuery, validate_and_rewrite

__all__ = [
    "BaseDatabaseAdapter", "DBPolicy", "DatabaseExecutionError", "DatabaseRegistry", "QueryResult",
    "SQLValidationError", "SchemaCatalog", "ValidatedQuery", "resolve_db_policy", "validate_and_rewrite",
]
