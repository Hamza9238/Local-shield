"""Application service container wiring config, auth, models, DBs, RAG, security, harness, and audit."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from localshield.audit.repository import AuditRepository
from localshield.audit.telemetry import TelemetryEmitter
from localshield.auth.gateway import AuthGateway, build_providers
from localshield.config.loader import AppSettings, ConfigManager
from localshield.config.schemas import AppConfig
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.registry import DatabaseRegistry
from localshield.harness.checkpointer import CheckpointerManager
from localshield.harness.graph import HarnessRuntime, compile_harness
from localshield.harness.hitl import HITLManager
from localshield.harness.nodes import HarnessDeps
from localshield.models.factory import ModelFactory
from localshield.rag.factory import build_rag_stack
from localshield.rag.ingestion import IngestionService
from localshield.rag.reranker import Reranker
from localshield.rag.retriever import HybridRetriever
from localshield.rag.vectorstore import BaseVectorStoreAdapter
from localshield.security.hooks import load_hooks
from localshield.security.injection import InjectionGuard
from localshield.security.pii import PIIShield, VaultRegistry
from localshield.security.policy_engine import PolicyEngine
from localshield.security.rate_limiter import RateLimiter
from localshield.tools.registry import ToolRegistry

log = logging.getLogger("localshield.container")


class AppContainer:
    """Owns every runtime dependency and manages startup/shutdown cleanly."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        *,
        cfg: AppConfig | None = None,
        base_dir: str | Path = ".",
        vector_store: BaseVectorStoreAdapter | None = None,
        reranker: Reranker | None = None,
        models: ModelFactory | None = None,
        audit: AuditRepository | None = None,
    ) -> None:
        self.settings = settings or AppSettings()
        self.base_dir = Path(base_dir).resolve()
        if cfg is not None:
            self.cfg_manager: ConfigManager | None = None
            self.cfg = cfg
        else:
            cfg_path = Path(self.settings.localshield_config_dir)
            if not cfg_path.is_absolute():
                cfg_path = self.base_dir / cfg_path
            self.cfg_manager = ConfigManager(cfg_path, app_env=self.settings.app_env)
            self.cfg = self.cfg_manager.config

        self.auth = AuthGateway(build_providers(self.cfg), self.cfg.roles)
        self.models = models or ModelFactory(self.cfg.models)
        self.databases = DatabaseRegistry(self.cfg.databases)
        self.catalog = SchemaCatalog(self.settings.localshield_data_dir)
        self.vector_store, self.retriever, self.ingestion = build_rag_stack(
            self.cfg, self.models, store=vector_store, reranker=reranker, data_dir=self.settings.localshield_data_dir
        )
        self.tools = ToolRegistry(self.cfg)
        self.tools.load_configured(self.base_dir)
        self.pii = PIIShield.from_config(self.cfg.policies.pii)
        self.vaults = VaultRegistry()
        self.injection = InjectionGuard(self.cfg.policies.injection)
        hooks = load_hooks(self.base_dir / self.cfg.policies.hooks.plugin_dir, self.cfg.policies.hooks.enabled)
        self.policy = PolicyEngine(self.cfg.policies, hooks=hooks)
        self.rate_limiter = RateLimiter()
        self.audit = audit or AuditRepository(self.settings.localshield_internal_db_url)
        self.telemetry = TelemetryEmitter(self.cfg.policies.audit.telemetry)
        self.hitl = HITLManager(self.cfg, self.audit)
        self.checkpointer = CheckpointerManager(self.settings)

        self.deps = HarnessDeps(
            cfg=self.cfg,
            models=self.models,
            databases=self.databases,
            catalog=self.catalog,
            retriever=self.retriever,
            tools=self.tools,
            pii=self.pii,
            vaults=self.vaults,
            injection=self.injection,
            policy=self.policy,
            rate_limiter=self.rate_limiter,
            audit=self.audit,
            telemetry=self.telemetry,
            hitl=self.hitl,
        )
        self.runtime: HarnessRuntime | None = None
        self._bg_tasks: list[asyncio.Task[Any]] = []

    async def start(self) -> None:
        saver = await self.checkpointer.start()
        graph = compile_harness(self.deps, checkpointer=saver)
        self.runtime = HarnessRuntime(self.deps, graph)
        if self.cfg_manager and self.settings.localshield_hot_reload:
            self._bg_tasks.append(asyncio.create_task(self.cfg_manager.watch()))
        self._bg_tasks.append(asyncio.create_task(self._nightly_cleanup_loop()))
        log.info("LocalShield container started (env=%s)", self.settings.app_env)

    async def _nightly_cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(3600 * 12)
            try:
                purged = await self.checkpointer.purge_expired(self.audit)
                if purged:
                    log.info("purged %d expired thread checkpoints", purged)
            except Exception as e:  # noqa: BLE001
                log.warning("checkpoint TTL cleanup error: %s", e)

    async def close(self) -> None:
        for t in self._bg_tasks:
            t.cancel()
        self._bg_tasks.clear()
        await self.checkpointer.close()
        await self.databases.close()
        await self.models.aclose()
        await self.vector_store.close()
        await self.audit.close()
