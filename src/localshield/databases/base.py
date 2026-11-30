"""Database adapter interface and result type."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from localshield.auth.base import UserContext
from localshield.config.schemas import DatabaseConfig
from localshield.databases.catalog import ColumnInfo


@dataclass
class QueryResult:
    columns: list[str]
    rows: list[dict[str, Any]]
    truncated: bool = False
    elapsed_ms: int = 0
    meta: dict[str, Any] = field(default_factory=dict)


class DatabaseExecutionError(Exception):
    """Execution failed (timeout, driver error). Message is sanitised for the model."""


class BaseDatabaseAdapter(ABC):
    """Non-invasive, read-only adapter to an EXISTING database (no schema changes, ever)."""

    def __init__(self, cfg: DatabaseConfig, url: str) -> None:
        self.cfg = cfg
        self._url = url

    @abstractmethod
    async def introspect(self) -> dict[str, list[ColumnInfo]]:
        """Return column metadata for ``allowed_tables`` ONLY."""

    @abstractmethod
    async def execute(self, query: Any, params: dict[str, Any], user: UserContext, roles: list[str]) -> QueryResult:
        """Execute an already-validated query in a read-only context."""

    @abstractmethod
    async def ping(self) -> bool: ...

    @abstractmethod
    async def close(self) -> None: ...
