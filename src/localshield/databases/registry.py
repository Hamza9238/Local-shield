"""Database registry: lazily builds adapters from ``databases.yaml`` + environment secrets."""

from __future__ import annotations

from localshield.config.loader import resolve_secret
from localshield.config.schemas import DatabaseConfig, DatabasesConfig
from localshield.databases.base import BaseDatabaseAdapter


def build_adapter(cfg: DatabaseConfig) -> BaseDatabaseAdapter:
    url = resolve_secret(cfg.connection_url_env) or ""
    if cfg.dialect == "mongodb":
        from localshield.databases.mongodb_adapter import MongoDBAdapter

        return MongoDBAdapter(cfg, url)
    from localshield.databases.sqlalchemy_adapter import SQLAlchemyAdapter

    return SQLAlchemyAdapter(cfg, url)


class DatabaseRegistry:
    def __init__(self, cfg: DatabasesConfig) -> None:
        self.cfg = cfg
        self._adapters: dict[str, BaseDatabaseAdapter] = {}

    def get(self, name: str) -> BaseDatabaseAdapter:
        if name not in self._adapters:
            db = self.cfg.get(name)
            if db is None:
                raise KeyError(f"unknown database '{name}'")
            self._adapters[name] = build_adapter(db)
        return self._adapters[name]

    def set_adapter(self, name: str, adapter: BaseDatabaseAdapter) -> None:
        """Inject an adapter (tests / custom connectors)."""
        self._adapters[name] = adapter

    async def close(self) -> None:
        for a in self._adapters.values():
            await a.close()
        self._adapters.clear()
