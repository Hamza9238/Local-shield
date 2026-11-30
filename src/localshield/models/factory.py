"""ModelFactory: alias-based routing, digest recording, embedder/reranker construction."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from localshield.config.schemas import ModelEntry, ModelsConfig, RoutingAlias
from localshield.models.client import LLMClient
from localshield.models.embeddings import HASHING_MODEL_ID, Embedder, HashingEmbedder, OpenAICompatEmbedder

log = logging.getLogger("localshield.models")


class ModelFactory:
    def __init__(self, cfg: ModelsConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.cfg = cfg
        self._transport = transport
        self._clients: dict[str, Any] = {}
        self._digests: dict[str, str] = {}
        self._embedder: Embedder | None = None

    # -- chat ---------------------------------------------------------------- #
    def entry(self, alias: RoutingAlias) -> ModelEntry:
        return self.cfg.resolve(alias)

    def chat(self, alias: RoutingAlias = "chat_default") -> LLMClient:
        name = self.cfg.resolve_name(alias)
        client = self._clients.get(name)
        if client is None:
            client = LLMClient(name, self.cfg.models[name], self._transport)
            self._clients[name] = client
        return client

    def register_client(self, alias: RoutingAlias, client: Any) -> None:
        """Inject a client (tests, custom engines). Replaces the routed model for ``alias``."""
        self._clients[self.cfg.resolve_name(alias)] = client

    # -- embeddings ------------------------------------------------------------ #
    def embedder(self) -> Embedder:
        if self._embedder is None:
            entry = self.cfg.resolve("embedding")
            if entry.model_id == HASHING_MODEL_ID:
                self._embedder = HashingEmbedder(entry.embedding_dimensions or 256)
            else:
                self._embedder = OpenAICompatEmbedder(entry, self._transport)
        return self._embedder

    def set_embedder(self, embedder: Embedder) -> None:
        self._embedder = embedder

    # -- supply chain ----------------------------------------------------------- #
    async def digest(self, alias: RoutingAlias = "chat_default") -> str:
        """Active model digest recorded in audit logs (pinned in config, else asked from Ollama)."""
        if not self.cfg.supply_chain.record_model_sha256:
            return "not-recorded"
        name = self.cfg.resolve_name(alias)
        if name in self._digests:
            return self._digests[name]
        entry = self.cfg.models[name]
        digest = entry.model_sha256 or ""
        if not digest and entry.engine == "ollama":
            try:
                root = entry.base_url.removesuffix("/v1")
                async with httpx.AsyncClient(timeout=httpx.Timeout(2.0, connect=0.5), transport=self._transport) as c:
                    r = await c.get(f"{root}/api/tags")
                    for m in r.json().get("models", []):
                        if m.get("name") == entry.model_id or m.get("model") == entry.model_id:
                            digest = str(m.get("digest", ""))
                            break
            except Exception:  # noqa: BLE001
                log.debug("could not resolve ollama digest for %s", entry.model_id)
        digest = digest or f"unpinned:{entry.model_id}"
        self._digests[name] = digest
        return digest

    async def aclose(self) -> None:
        for c in self._clients.values():
            if hasattr(c, "aclose"):
                await c.aclose()
        if self._embedder is not None and hasattr(self._embedder, "aclose"):
            await self._embedder.aclose()
