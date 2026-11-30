"""Chunking strategies: recursive, markdown_header, semantic."""

from __future__ import annotations

import math
import re

from localshield.config.schemas import ChunkingConfig
from localshield.models.embeddings import Embedder

_SEPARATORS = ["\n\n", "\n", ". ", "; ", ", ", " "]


def _split_recursive(text: str, size: int, seps: list[str]) -> list[str]:
    if len(text) <= size:
        return [text]
    for i, sep in enumerate(seps):
        if sep in text:
            parts = text.split(sep)
            out: list[str] = []
            for p in parts:
                piece = p + (sep if sep.strip() == "" and sep != " " else sep if sep.strip() else sep)
                if len(piece) > size:
                    out += _split_recursive(piece, size, seps[i + 1 :])
                else:
                    out.append(piece)
            return out
    return [text[j : j + size] for j in range(0, len(text), size)]  # hard split


def _pack(pieces: list[str], size: int, overlap: int) -> list[str]:
    chunks: list[str] = []
    cur = ""
    for p in pieces:
        if cur and len(cur) + len(p) > size:
            chunks.append(cur.strip())
            tail = cur[-overlap:] if overlap else ""
            # start next chunk at a word boundary within the overlap window
            if tail and " " in tail:
                tail = tail[tail.index(" ") + 1 :]
            cur = tail + p
        else:
            cur += p
    if cur.strip():
        chunks.append(cur.strip())
    return [c for c in chunks if c]


def chunk_recursive(text: str, size: int, overlap: int) -> list[str]:
    return _pack(_split_recursive(text, size, _SEPARATORS), size, overlap)


_HEADING = re.compile(r"^(#{1,6})\s+(.*)$", re.M)


def chunk_markdown(text: str, size: int, overlap: int) -> list[str]:
    """Split on headings; each chunk is prefixed with its heading path for retrieval context."""
    matches = list(_HEADING.finditer(text))
    if not matches:
        return chunk_recursive(text, size, overlap)
    sections: list[tuple[str, str]] = []
    path: list[tuple[int, str]] = []
    if matches[0].start() > 0 and text[: matches[0].start()].strip():
        sections.append(("", text[: matches[0].start()]))
    for i, m in enumerate(matches):
        level, title = len(m.group(1)), m.group(2).strip()
        path = [(lv, t) for lv, t in path if lv < level] + [(level, title)]
        body = text[m.end() : matches[i + 1].start() if i + 1 < len(matches) else len(text)]
        sections.append((" > ".join(t for _, t in path), body))
    out: list[str] = []
    for heading, body in sections:
        body = body.strip()
        if not body:
            continue
        prefix = f"[{heading}]\n" if heading else ""
        for piece in chunk_recursive(body, max(size - len(prefix), 50), overlap):
            out.append(prefix + piece)
    return out


def _cos(a: list[float], b: list[float]) -> float:
    d = sum(x * y for x, y in zip(a, b, strict=False))
    return d / ((math.sqrt(sum(x * x for x in a)) or 1.0) * (math.sqrt(sum(y * y for y in b)) or 1.0))


async def chunk_semantic(text: str, cfg: ChunkingConfig, embedder: Embedder) -> list[str]:
    """Break between sentences where embedding distance exceeds a percentile threshold."""
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n{2,}", text) if s.strip()]
    if len(sentences) < 3:
        return chunk_recursive(text, cfg.chunk_size, cfg.chunk_overlap)
    vecs = await embedder.embed(sentences)
    dists = [1.0 - _cos(vecs[i], vecs[i + 1]) for i in range(len(vecs) - 1)]
    ordered = sorted(dists)
    thresh = ordered[min(len(ordered) - 1, int(len(ordered) * cfg.semantic_breakpoint_percentile / 100))]
    groups: list[list[str]] = [[sentences[0]]]
    for i, d in enumerate(dists):
        if d > thresh:
            groups.append([])
        groups[-1].append(sentences[i + 1])
    out: list[str] = []
    for g in groups:
        out += chunk_recursive(" ".join(g), cfg.chunk_size, 0)
    return out


async def chunk_text(text: str, cfg: ChunkingConfig, embedder: Embedder | None = None) -> list[str]:
    if cfg.chunking_strategy == "markdown_header":
        return chunk_markdown(text, cfg.chunk_size, cfg.chunk_overlap)
    if cfg.chunking_strategy == "semantic":
        if embedder is None:
            raise ValueError("semantic chunking requires an embedder")
        return await chunk_semantic(text, cfg, embedder)
    return chunk_recursive(text, cfg.chunk_size, cfg.chunk_overlap)
