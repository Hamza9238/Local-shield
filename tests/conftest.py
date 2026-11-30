"""Shared pytest fixtures: mock local LLM, seeded demo SQLite DB, in-memory vector store, test app."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from localshield.api.app import create_app
from localshield.api.container import AppContainer
from localshield.audit.repository import AuditRepository
from localshield.auth.base import UserContext
from localshield.auth.dev import issue_dev_token
from localshield.config.loader import AppSettings, load_config
from localshield.config.schemas import DevLocalProviderConfig
from localshield.databases.sqlalchemy_adapter import SQLAlchemyAdapter
from localshield.models.client import LLMResult
from localshield.models.embeddings import HashingEmbedder
from localshield.models.factory import ModelFactory
from localshield.rag.reranker import LexicalReranker
from localshield.rag.vectorstore import MemoryVectorStore

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"
DOCS_DIR = REPO_ROOT / "examples" / "sample_docs"
DEV_SECRET = "test-dev-jwt-secret-must-be-at-least-32-bytes-long"


class FakeLLMClient:
    """Deterministic local mock LLM for unit, security, and integration tests."""

    def __init__(
        self,
        model_id: str = "mock-local-llm",
        handler: Callable[[list[dict[str, Any]], type[Any] | None], Any] | None = None,
    ) -> None:
        self.model_id = model_id
        self.handler = handler
        self.calls: list[dict[str, Any]] = []
        self.entry = type("Entry", (), {"model_id": model_id, "context_window": 8192, "max_output_tokens": 1024})()

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> LLMResult:
        self.calls.append({"kind": "chat", "messages": messages})
        if self.handler is not None:
            res = self.handler(messages, None)
            if isinstance(res, LLMResult):
                return res
            return LLMResult(text=str(res), prompt_tokens=20, completion_tokens=20)
        return LLMResult(text="Mock response.", prompt_tokens=15, completion_tokens=10)

    async def structured(
        self,
        messages: list[dict[str, Any]],
        schema: type[Any],
        *,
        max_tokens: int | None = None,
        retries: int = 1,
    ) -> tuple[Any, LLMResult]:
        self.calls.append({"kind": "structured", "schema": schema.__name__, "messages": messages})
        if self.handler is not None:
            payload = self.handler(messages, schema)
            if isinstance(payload, schema):
                return payload, LLMResult(text=payload.model_dump_json(), prompt_tokens=15, completion_tokens=15)
            return schema.model_validate(payload), LLMResult(text=json.dumps(payload), prompt_tokens=15, completion_tokens=15)
        raise RuntimeError(f"FakeLLMClient has no handler for schema {schema.__name__}")

    async def aclose(self) -> None:
        return None


@pytest.fixture
def demo_db_path(tmp_path: Path) -> Path:
    from examples.sample_company_db.seed import seed_sqlite

    return seed_sqlite(tmp_path / "company.db")


@pytest.fixture
def app_config(monkeypatch: pytest.MonkeyPatch, demo_db_path: Path):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LOCALSHIELD_DEV_JWT_SECRET", DEV_SECRET)
    monkeypatch.setenv("LOCALSHIELD_PII_HASH_SALT", "unit-test-salt-1234567890")
    monkeypatch.setenv("COMPANY_DEMO_DB_URL", f"sqlite:///{demo_db_path.as_posix()}")
    monkeypatch.setenv("VECTOR_BACKEND", "memory")
    return load_config(CONFIG_DIR, app_env="development")


def make_user(
    user_id: str,
    roles: list[str],
    department: str = "Engineering",
    tenant_id: str = "default",
    clearance_level: int = 1,
) -> UserContext:
    return UserContext(
        user_id=user_id,
        email=f"{user_id}@corp.local",
        roles=tuple(roles),
        department=department,
        clearance_level=clearance_level,
        tenant_id=tenant_id,
        provider="test",
    )


def mint_token(cfg, *, user_id: str, roles: list[str], department: str = "Engineering", tenant_id: str = "default") -> str:
    dev_cfg = next(p for p in cfg.auth.providers if isinstance(p, DevLocalProviderConfig))
    return issue_dev_token(dev_cfg, DEV_SECRET, user_id=user_id, roles=roles, department=department, tenant_id=tenant_id)


async def build_test_container(
    tmp_path: Path,
    cfg,
    demo_db_path: Path,
    llm_handler: Callable[[list[dict[str, Any]], type[Any] | None], Any],
    *,
    ingest_sample_docs: bool = True,
) -> tuple[AppContainer, FakeLLMClient]:
    settings = AppSettings(
        app_env="development",
        localshield_config_dir=str(CONFIG_DIR),
        localshield_data_dir=str(tmp_path / "data"),
        localshield_internal_db_url=f"sqlite:///{(tmp_path / 'internal.db').as_posix()}",
        localshield_checkpoint_backend="memory",
    )
    models = ModelFactory(cfg.models)
    fake = FakeLLMClient(handler=llm_handler)
    models.register_client("chat_default", fake)
    models.register_client("sql_specialist", fake)
    models.register_client("fast_grader", fake)
    models.set_embedder(HashingEmbedder(dimensions=128))

    vs = MemoryVectorStore()
    audit = AuditRepository(settings.localshield_internal_db_url)
    container = AppContainer(
        settings=settings,
        cfg=cfg,
        base_dir=REPO_ROOT,
        vector_store=vs,
        reranker=LexicalReranker(),
        models=models,
        audit=audit,
    )
    # Attach seeded SQLite adapter and cache introspected schema
    db_cfg = cfg.databases.get("company_demo")
    assert db_cfg is not None
    adapter = SQLAlchemyAdapter(db_cfg, f"sqlite:///{demo_db_path.as_posix()}")
    container.databases.set_adapter("company_demo", adapter)
    cols = await adapter.introspect()
    container.catalog.save("company_demo", cols)

    if ingest_sample_docs:
        await container.ingestion.ingest_directory(DOCS_DIR)

    await container.start()
    return container, fake


__all__ = ["CONFIG_DIR", "DEV_SECRET", "DOCS_DIR", "FakeLLMClient", "REPO_ROOT", "build_test_container", "create_app", "make_user", "mint_token"]
