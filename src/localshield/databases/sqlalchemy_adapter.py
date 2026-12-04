"""SQLAlchemy adapter covering PostgreSQL, MySQL/MariaDB, MSSQL, Oracle, SQLite, Snowflake, DuckDB.

Read-only is enforced at the session/transaction level *in addition to* the AST gateway.
Run with a dedicated read-only database account for defence in depth.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import decimal
import logging
import time
import uuid
from typing import Any

import sqlalchemy as sa
from sqlalchemy import event, text
from sqlalchemy.engine import Connection, Engine

from localshield.auth.base import UserContext
from localshield.config.schemas import DatabaseConfig
from localshield.databases.base import BaseDatabaseAdapter, DatabaseExecutionError, QueryResult
from localshield.databases.catalog import ColumnInfo

log = logging.getLogger("localshield.db")


def _jsonable(v: Any) -> Any:
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"<binary {len(bytes(v))} bytes>"
    if isinstance(v, uuid.UUID):
        return str(v)
    return str(v)


class SQLAlchemyAdapter(BaseDatabaseAdapter):
    def __init__(self, cfg: DatabaseConfig, url: str) -> None:
        super().__init__(cfg, url)
        self._deadlines: dict[int, dict[str, float]] = {}
        self._engine = self._make_engine()

    # ------------------------------------------------------------------ engine
    def _make_engine(self) -> Engine:
        d = self.cfg.dialect
        kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if d == "duckdb":
            kwargs["connect_args"] = {"read_only": True}
        elif d == "sqlite":
            kwargs["connect_args"] = {"timeout": float(self.cfg.query_timeout_seconds)}
        else:
            kwargs["pool_size"] = self.cfg.pool_size
            kwargs["max_overflow"] = 0
        engine = sa.create_engine(self._url, **kwargs)
        if d == "sqlite":
            @event.listens_for(engine, "connect")
            def _sqlite_guard(dbapi_conn: Any, _rec: Any) -> None:
                dbapi_conn.execute("PRAGMA query_only = ON")
                deadline = {"t": 0.0}
                self._deadlines[id(dbapi_conn)] = deadline
                dbapi_conn.set_progress_handler(lambda: 1 if deadline["t"] and time.monotonic() > deadline["t"] else 0, 1_000)
        return engine

    def _session_guards(self, conn: Connection, user: UserContext, roles: list[str]) -> None:
        """Statements executed at the start of every transaction."""
        d, ms = self.cfg.dialect, self.cfg.query_timeout_seconds * 1000
        if d == "postgresql":
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            conn.exec_driver_sql(f"SET LOCAL statement_timeout = {int(ms)}")
            if self.cfg.use_native_rls:  # parameterised equivalent of SET LOCAL app.*
                for key, val in (
                    ("app.user_id", user.user_id),
                    ("app.user_roles", ",".join(roles)),
                    ("app.user_department", user.department or ""),
                    ("app.tenant_id", user.tenant_id),
                ):
                    conn.execute(text("SELECT set_config(:k, :v, true)"), {"k": key, "v": val})
        elif d == "mysql":
            conn.exec_driver_sql("SET SESSION TRANSACTION READ ONLY")
            conn.exec_driver_sql(f"SET SESSION max_execution_time = {int(ms)}")
        elif d == "mariadb":
            conn.exec_driver_sql("SET SESSION TRANSACTION READ ONLY")
            conn.exec_driver_sql(f"SET SESSION max_statement_time = {int(self.cfg.query_timeout_seconds)}")
        elif d == "oracle":
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            try:
                conn.connection.dbapi_connection.call_timeout = int(ms)  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                log.debug("oracle call_timeout unavailable")
        elif d == "mssql":
            conn.exec_driver_sql(f"SET LOCK_TIMEOUT {int(ms)}")
            try:
                conn.connection.dbapi_connection.timeout = int(self.cfg.query_timeout_seconds)  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                log.debug("mssql timeout attr unavailable")
        elif d == "snowflake":
            conn.exec_driver_sql(f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {int(self.cfg.query_timeout_seconds)}")
        elif d == "sqlite":
            raw = conn.connection.dbapi_connection
            dl = self._deadlines.get(id(raw))
            if dl is not None:
                dl["t"] = time.monotonic() + self.cfg.query_timeout_seconds

    # ----------------------------------------------------------------- execute
    def _run(self, sql: str, params: dict[str, Any], user: UserContext, roles: list[str]) -> QueryResult:
        start = time.monotonic()
        max_rows = self.cfg.max_rows
        try:
            with self._engine.connect() as conn:
                trans = conn.begin()
                try:
                    self._session_guards(conn, user, roles)
                    res = conn.execute(text(sql), params)
                    cols = list(res.keys())
                    raw = res.fetchmany(max_rows + 1)
                finally:
                    if self.cfg.dialect == "sqlite":
                        dl = self._deadlines.get(id(conn.connection.dbapi_connection))
                        if dl is not None:
                            dl["t"] = 0.0
                    trans.rollback()  # never commit: read-only by construction
        except sa.exc.OperationalError as e:
            msg = str(e.orig) if e.orig else str(e)
            if "interrupt" in msg.lower() or "timeout" in msg.lower() or "canceling statement" in msg.lower():
                raise DatabaseExecutionError(f"Query exceeded the {self.cfg.query_timeout_seconds}s time limit.") from e
            raise DatabaseExecutionError(f"Database error: {msg[:300]}") from e
        except sa.exc.SQLAlchemyError as e:
            msg = str(getattr(e, "orig", None) or e)
            raise DatabaseExecutionError(f"Database error: {msg[:300]}") from e
        truncated = len(raw) > max_rows
        rows = [{c: _jsonable(v) for c, v in zip(cols, r, strict=False)} for r in raw[:max_rows]]
        return QueryResult(cols, rows, truncated, int((time.monotonic() - start) * 1000))

    async def execute(self, query: Any, params: dict[str, Any], user: UserContext, roles: list[str]) -> QueryResult:
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._run, str(query), params, user, roles),
                timeout=self.cfg.query_timeout_seconds + 2,
            )
        except TimeoutError as e:
            raise DatabaseExecutionError(f"Query exceeded the {self.cfg.query_timeout_seconds}s time limit.") from e

    # --------------------------------------------------------------- metadata
    def _introspect(self) -> dict[str, list[ColumnInfo]]:
        insp = sa.inspect(self._engine)
        out: dict[str, list[ColumnInfo]] = {}
        for key in self.cfg.allowed_tables:
            schema, _, table = key.rpartition(".")
            cols = insp.get_columns(table, schema=schema or self.cfg.schema_name)
            out[key] = [ColumnInfo(name=c["name"], type=str(c["type"]), nullable=bool(c.get("nullable", True))) for c in cols]
        return out

    async def introspect(self) -> dict[str, list[ColumnInfo]]:
        return await asyncio.to_thread(self._introspect)

    async def ping(self) -> bool:
        def _ping() -> bool:
            with self._engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True

        try:
            return await asyncio.to_thread(_ping)
        except Exception:  # noqa: BLE001
            return False

    async def close(self) -> None:
        self._engine.dispose()
