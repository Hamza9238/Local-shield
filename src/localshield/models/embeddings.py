"""Embedding clients (OpenAI-compatible /v1/embeddings) and an offline hashing embedder."""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Protocol

import httpx

from localshield.config.schemas import ModelEntry
from localshield.models.client import ModelBackendUnavailableError

HASHING_MODEL_ID = "localshield-hashing"


class Embedder(Protocol):
    model_id: str
    dimensions: int

    async def embed(self, texts: list[str]) -> list[list[float]]: ...


class OpenAICompatEmbedder:
    def __init__(self, entry: ModelEntry, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.model_id = entry.model_id
        self.base_url = entry.base_url
        self.dimensions = int(entry.embedding_dimensions or 0)
        headers = {}
        if entry.api_key_env and os.environ.get(entry.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[entry.api_key_env]}"
        self._http = httpx.AsyncClient(
            base_url=entry.base_url, headers=headers, timeout=entry.timeout_seconds,
            transport=transport, follow_redirects=False,
        )

    async def embed(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), 32):
            batch = texts[i : i + 32]
            try:
                r = await self._http.post("/embeddings", json={"model": self.model_id, "input": batch})
                r.raise_for_status()
            except (httpx.ConnectError, httpx.ConnectTimeout) as ex:
                raise ModelBackendUnavailableError(self.base_url, self.model_id) from ex
            data = sorted(r.json()["data"], key=lambda d: d["index"])
            out += [d["embedding"] for d in data]
        if out and len(out[0]) != self.dimensions:
            raise RuntimeError(
                f"embedding model returned {len(out[0])} dims but models.yaml declares {self.dimensions}"
            )
        return out

    async def aclose(self) -> None:
        await self._http.aclose()


_TOKEN = re.compile(r"[a-z0-9]+")


class HashingEmbedder:
    """Deterministic, offline feature-hashing embedder (tests / zero-GPU demos).

    Select with ``model_id: localshield-hashing`` in models.yaml. Quality is lexical, not semantic.
    """

    def __init__(self, dimensions: int = 256) -> None:
        self.model_id = HASHING_MODEL_ID
        self.dimensions = dimensions

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dimensions
        toks = _TOKEN.findall(text.lower())
        for t in toks:
            h = int.from_bytes(hashlib.blake2b(t.encode(), digest_size=8).digest(), "big")
            v[h % self.dimensions] += 1.0 if (h >> 63) & 1 else -1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]
