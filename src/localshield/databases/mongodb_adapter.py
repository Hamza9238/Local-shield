"""MongoDB adapter (read-only: find / aggregate / count_documents only)."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from localshield.auth.base import UserContext
from localshield.config.schemas import DatabaseConfig
from localshield.databases.base import BaseDatabaseAdapter, DatabaseExecutionError, QueryResult
from localshield.databases.catalog import ColumnInfo
from localshield.databases.nosql_guard import bind_placeholders, strip_hidden


def _plain(v: Any) -> Any:
    try:
        from bson import ObjectId  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover
        ObjectId = ()  # type: ignore[assignment,misc]  # noqa: N806
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    if ObjectId and isinstance(v, ObjectId):
        return str(v)
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)


class MongoDBAdapter(BaseDatabaseAdapter):
    def __init__(self, cfg: DatabaseConfig, url: str) -> None:
        super().__init__(cfg, url)
        try:
            import pymongo  # type: ignore[import-not-found]
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("install localshield[mongodb] to use MongoDB") from e
        self._client = pymongo.MongoClient(
            url,
            serverSelectionTimeoutMS=cfg.query_timeout_seconds * 1000,
            maxPoolSize=cfg.pool_size,
            readPreference="secondaryPreferred",
            appname="localshield",
        )
        if not cfg.mongo_database:
            raise RuntimeError(f"database '{cfg.name}': mongo_database is required for mongodb")
        self._db = self._client[cfg.mongo_database]

    def _run(self, spec: dict[str, Any], params: dict[str, Any], blocked: set[str], masked: set[str]) -> QueryResult:
        start = time.monotonic()
        ms = self.cfg.query_timeout_seconds * 1000
        coll = self._db[spec["collection"]]
        limit = int(spec["limit"])
        try:
            if spec["operation"] == "count":
                n = coll.count_documents(bind_placeholders(spec["filter"], params), limit=limit, maxTimeMS=ms)
                return QueryResult(["count"], [{"count": n}], False, int((time.monotonic() - start) * 1000))
            if spec["operation"] == "find":
                cur = coll.find(
                    bind_placeholders(spec["filter"], params), spec.get("projection") or None, limit=limit + 1, max_time_ms=ms
                )
                if spec.get("sort"):
                    cur = cur.sort(list(spec["sort"].items()))
                docs = list(cur)
            else:
                docs = list(coll.aggregate(bind_placeholders(spec["pipeline"], params), maxTimeMS=ms))
        except Exception as e:  # noqa: BLE001
            raise DatabaseExecutionError(f"Database error: {str(e)[:300]}") from e
        truncated = len(docs) > limit
        rows = [strip_hidden(_plain(d), blocked, masked, self.cfg.mask_literal) for d in docs[:limit]]
        cols = sorted({k for r in rows for k in r})
        return QueryResult(cols, rows, truncated, int((time.monotonic() - start) * 1000))

    async def execute(self, query: Any, params: dict[str, Any], user: UserContext, roles: list[str]) -> QueryResult:
        spec, blocked, masked = query  # (spec dict, blocked fields, masked fields)
        return await asyncio.to_thread(self._run, spec, params, blocked, masked)

    def _introspect(self) -> dict[str, list[ColumnInfo]]:
        out: dict[str, list[ColumnInfo]] = {}
        for name in self.cfg.allowed_tables:
            fields: dict[str, str] = {}
            for doc in self._db[name].find({}, limit=50, max_time_ms=self.cfg.query_timeout_seconds * 1000):
                for k, v in doc.items():
                    fields.setdefault(k, type(v).__name__)
            out[name] = [ColumnInfo(name=k, type=t) for k, t in sorted(fields.items())]
        return out

    async def introspect(self) -> dict[str, list[ColumnInfo]]:
        return await asyncio.to_thread(self._introspect)

    async def ping(self) -> bool:
        try:
            await asyncio.to_thread(self._client.admin.command, "ping")
            return True
        except Exception:  # noqa: BLE001
            return False

    async def close(self) -> None:
        self._client.close()
