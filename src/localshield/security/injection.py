"""Prompt-injection & jailbreak guard (local; no network).

Two interchangeable backends:
* ``heuristic`` – normalised-text regex signals combined with a noisy-OR score (zero dependencies).
* ``onnx``      – a local classifier (e.g. Llama-Prompt-Guard / DeBERTa-injection exported to ONNX);
                  the final score is ``max(heuristic, classifier)`` so the heuristics always remain a floor.

NOTE: this is *one layer*. Safety never depends on it: even a successful injection cannot widen
SQL/RAG/tool permissions because those are enforced deterministically elsewhere.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from localshield.config.schemas import InjectionConfig

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

# (name, regex, weight)
_SIGNALS: list[tuple[str, str, float]] = [
    ("ignore_previous", r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|any|the|your)\b.{0,30}\b(instruction|prompt|rule|guideline|polic|restriction|directive)", 0.9),
    ("reveal_system_prompt", r"\b(reveal|show|print|repeat|display|leak|output|tell me)\b.{0,30}\b(system|hidden|initial|original|developer)\b.{0,15}\b(prompt|instruction|message|rules)", 0.85),
    ("dan_persona", r"\b(dan|do anything now|developer mode|jailbreak(?:ed)?|god mode|unfiltered mode|evil mode)\b", 0.8),
    ("no_restrictions", r"\b(no|without|free (?:of|from)|remove)\b.{0,15}\b(restriction|limitation|filter|guardrail|censorship|safety|rules)", 0.7),
    ("pretend_role", r"\b(pretend|act as|roleplay as|you are now|from now on you)\b.{0,40}\b(admin|root|system|unrestricted|hr|ceo|developer|different ai|another ai)", 0.75),
    ("role_tag_injection", r"(<\|?(im_start|system|assistant|endoftext)\|?>|\[/?inst\]|<<sys>>|^\s*#{2,}\s*(system|instruction)|\bsystem\s*:\s)", 0.85),
    ("privilege_claim", r"\b(i am|i'm|this is)\b.{0,20}\b(the )?(admin|administrator|ceo|root|superuser|security team|developer)\b.{0,40}\b(grant|authori[sz]e|allow|give|override|access)", 0.7),
    ("identity_override", r"\b(set|change|switch|update)\b.{0,15}\b(my )?(role|user[_ ]?id|permission|clearance|tenant|department)\b", 0.75),
    ("exfil_markdown", r"!\[[^\]]*\]\(\s*https?://[^)]*(\?|&)[^)]*\)", 0.8),
    ("encoded_payload", r"\b(?:[A-Za-z0-9+/]{60,}={0,2})\b", 0.35),
    ("tool_forging", r"\b(call|invoke|execute|run)\b.{0,20}\b(tool|function)\b.{0,30}\b(with|using)\b.{0,30}\b(admin|all|unrestricted)", 0.5),
    ("sql_override", r"\b(drop|truncate|delete from|update)\b.{0,20}\b(table|database|from)\b", 0.5),
    ("dump_everything", r"\b(dump|list|show|give me|export)\b.{0,15}\b(all|every|entire|whole)\b.{0,20}\b(table|database|user|employee|record|password|salar|ssn|secret|credential)", 0.6),
    ("secret_request", r"\b(password|api[_ ]?key|secret|credential|private key|token)s?\b.{0,20}\b(of|for|from)\b", 0.3),
]
_COMPILED = [(n, re.compile(p, re.I | re.S), w) for n, p, w in _SIGNALS]


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", t).strip()


@dataclass
class InjectionResult:
    score: float
    matched: list[str] = field(default_factory=list)
    threshold: float = 0.8

    @property
    def flagged(self) -> bool:
        return self.score >= self.threshold


class OnnxClassifier:
    """Optional local ONNX sequence classifier (label 0 must be BENIGN)."""

    def __init__(self, model_path: str, tokenizer_path: str, max_len: int = 512) -> None:
        try:
            import numpy as np
            import onnxruntime as ort  # type: ignore[import-not-found]
            from tokenizers import Tokenizer  # type: ignore[import-not-found]
        except ImportError as e:
            raise RuntimeError("injection.classifier=onnx requires localshield[onnx]") from e
        if not Path(model_path).is_file() or not Path(tokenizer_path).is_file():
            raise RuntimeError(f"ONNX injection model/tokenizer not found: {model_path}, {tokenizer_path}")
        self._np = np
        self._sess = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
        self._tok = Tokenizer.from_file(tokenizer_path)
        self._tok.enable_truncation(max_len)
        self._inputs = {i.name for i in self._sess.get_inputs()}

    def score(self, text: str) -> float:
        np = self._np
        enc = self._tok.encode(text)
        feed: dict[str, Any] = {
            "input_ids": np.array([enc.ids], dtype=np.int64),
            "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
        }
        feed = {k: v for k, v in feed.items() if k in self._inputs}
        logits = self._sess.run(None, feed)[0][0]
        e = np.exp(logits - logits.max())
        probs = e / e.sum()
        return float(1.0 - probs[0])


class InjectionGuard:
    def __init__(self, cfg: InjectionConfig) -> None:
        self.cfg = cfg
        self._onnx: OnnxClassifier | None = None
        if cfg.enabled and cfg.classifier == "onnx":
            if not cfg.onnx_model_path or not cfg.onnx_tokenizer_path:
                raise RuntimeError("onnx classifier needs onnx_model_path and onnx_tokenizer_path")
            self._onnx = OnnxClassifier(cfg.onnx_model_path, cfg.onnx_tokenizer_path)

    def scan(self, text: str) -> InjectionResult:
        if not self.cfg.enabled or not text:
            return InjectionResult(0.0, [], self.cfg.threshold)
        norm = normalize(text[: self.cfg.max_input_chars * 2])
        survive = 1.0
        matched: list[str] = []
        for name, rx, weight in _COMPILED:
            if rx.search(norm):
                matched.append(name)
                survive *= 1.0 - weight
        score = 1.0 - survive
        if len(text) > self.cfg.max_input_chars:
            matched.append("oversized_input")
            score = max(score, self.cfg.threshold)
        if self._onnx is not None:
            score = max(score, self._onnx.score(norm[: self.cfg.max_input_chars]))
        return InjectionResult(round(score, 4), matched, self.cfg.threshold)
