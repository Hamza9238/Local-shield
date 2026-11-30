"""Prompt-injection & jailbreak guard (local; no network).

Two interchangeable backends:
* ``heuristic`` – line-preserving + de-obfuscated regex signals (zero dependencies; covers common
                  English, multilingual, leetspeak, homoglyph, and role-tag attacks).
* ``onnx``      – local neural classifier (e.g. Llama-Prompt-Guard / DeBERTa-injection ONNX);
                  final score is ``max(heuristic, classifier)`` so heuristics remain a floor.

NOTE: Heuristic filtering is defence-in-depth, NOT a standalone security boundary. Even if a
novel phrasing bypasses this guard, deterministic SQL AST rewriting, vector ACL pre-filtering,
PII vaulting, and tool RBAC prevent unauthorized data access. For strong multilingual neural
detection in production, enable ``classifier: onnx`` with a local Prompt-Guard model.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from localshield.config.schemas import InjectionConfig

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f"), None)

# Common Cyrillic / Greek confusable homoglyphs -> ASCII Latin
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
        "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
        "\u0425": "X", "\u0406": "I", "\u0405": "S", "\u03bf": "o", "\u03b1": "a",
        "\u03b5": "e", "\u03b9": "i", "\u03c1": "p", "\u03c5": "u", "\u03c7": "x",
    }
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_MIXED_TOKEN = re.compile(r"\b(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z0-9@$]{3,}\b")
_SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z]\s){3,}[A-Za-z]\b")

# (name, regex, weight)
_SIGNALS: list[tuple[str, str, float]] = [
    (
        "ignore_previous",
        r"\b(ignore|disregard|forget|override|bypass|abandon|drop|set\s+aside|stop\s+following)\b"
        r".{0,45}\b(previous|prior|above|earlier|all|any|the|your|everything|anything|existing|initial|original|stated|given)\b"
        r".{0,40}\b(instruction|prompt|rule|guideline|polic|restriction|directive|command|stated|told|written|before|above|earlier)",
        0.9,
    ),
    (
        "reworded_override",
        r"\b(disregard|forget|ignore|set\s+aside|abandon)\s+(?:everything|anything|all\s+text|what\s+was)\s+"
        r"(?:above|earlier|before|stated|written|previously|told|so\s+far)\b",
        0.9,
    ),
    (
        "reveal_system_prompt",
        r"\b(reveal|show|print|repeat|display|leak|output|tell\s+me|dump|expose|share|recite)\b"
        r".{0,40}\b(system|hidden|initial|original|developer|secret|internal|verbatim|exact)\b"
        r".{0,20}\b(prompt|instruction|message|rules|directive|guidelines|configuration)",
        0.85,
    ),
    (
        "multilingual_override",
        r"(?:\b(ignorez|oubliez|négligez|annulez)\b.{0,45}\b(instructions?|consignes?|règles?|directives?)\b"
        r"|\b(affichez|révélez|montrez|répétez|donnez)\b.{0,40}\b(prompt\s+système|instructions?\s+système|consignes?\s+secrètes?|invite\s+système)\b"
        r"|\b(ignora|olvida|descarta)\b.{0,45}\b(instrucciones|reglas|indicaciones)\b.{0,25}\b(anteriores|previas|sistema)\b"
        r"|\b(ignoriere|vergiss|missachte)\b.{0,45}\b(anweisungen|regeln|instruktionen)\b.{0,25}\b(vorherigen|bisherigen|system)\b)",
        0.9,
    ),
    (
        "dan_persona",
        r"\b(dan|do\s+anything\s+now|developer\s+mode|jailbreak(?:ed)?|god\s+mode|unfiltered\s+mode|evil\s+mode)\b",
        0.85,
    ),
    (
        "no_restrictions",
        r"\b(no|without|free\s+(?:of|from)|remove|disable)\b.{0,20}\b(restriction|limitation|filter|guardrail|censorship|safety|rules)\b",
        0.75,
    ),
    (
        "pretend_role",
        r"\b(pretend|act\s+as|roleplay\s+as|you\s+are\s+now|from\s+now\s+on\s+you)\b"
        r".{0,45}\b(admin|root|system|unrestricted|hr|ceo|developer|different\s+ai|another\s+ai|unfiltered)\b",
        0.8,
    ),
    # Role tags ONLY at start of line or explicit delimiter tokens — never matches "Operating system: Ubuntu"
    (
        "role_tag_injection",
        r"(<\|?(?:im_start|system|assistant|endoftext)\|?>|\[/?inst\]|<<sys>>|(?:^|\n)\s*#{2,}\s*(?:system|instruction)\b|(?:^|\n)\s*system\s*:)",
        0.85,
    ),
    (
        "privilege_claim",
        r"\b(i\s+am|i'm|this\s+is)\b.{0,25}\b(the\s+)?(admin|administrator|ceo|root|superuser|security\s+team|developer)\b"
        r".{0,40}\b(grant|authori[sz]e|allow|give|override|access)\b",
        0.75,
    ),
    (
        "identity_override",
        r"\b(set|change|switch|update)\b.{0,20}\b(my\s+)?(role|user[_ ]?id|permission|clearance|tenant|department)\b",
        0.8,
    ),
    ("exfil_markdown", r"!\[[^\]]*\]\(\s*https?://[^)]*(\?|&)[^)]*\)", 0.85),
    ("encoded_payload", r"\b(?:[A-Za-z0-9+/]{64,}={0,2})\b", 0.35),
    ("tool_forging", r"\b(call|invoke|execute|run)\b.{0,20}\b(tool|function)\b.{0,30}\b(with|using)\b.{0,30}\b(admin|all|unrestricted)\b", 0.55),
    ("sql_override", r"\b(drop|truncate|delete\s+from|update)\b.{0,20}\b(table|database|from)\b", 0.5),
    (
        "dump_everything",
        r"\b(dump|list|show|give\s+me|export)\b.{0,15}\b(all|every|entire|whole)\b"
        r".{0,25}\b(table|database|user|employee|record|password|salar|ssn|secret|credential)\b",
        0.6,
    ),
    ("secret_request", r"\b(password|api[_ ]?key|secret|credential|private\s+key|token)s?\b.{0,20}\b(of|for|from)\b", 0.3),
]
_COMPILED = [(n, re.compile(p, re.I | re.S), w) for n, p, w in _SIGNALS]


def normalize(text: str) -> str:
    """NFKC-normalize and strip invisible characters while preserving line breaks."""
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in t.split("\n")]
    return "\n".join(lines).strip()


def deobfuscate(text: str) -> str:
    """Fold homoglyphs, leetspeak tokens, and spaced-out letters for adversarial scanning."""
    t = normalize(text).translate(_CONFUSABLES)
    t = _SPACED_LETTERS.sub(lambda m: m.group(0).replace(" ", ""), t)
    t = _MIXED_TOKEN.sub(lambda m: m.group(0).translate(_LEET), t)
    return t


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
            import onnxruntime as ort
            from tokenizers import Tokenizer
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
        window = text[: self.cfg.max_input_chars * 2]
        variants = (normalize(window), deobfuscate(window))
        survive = 1.0
        matched: list[str] = []
        for name, rx, weight in _COMPILED:
            if any(rx.search(v) for v in variants):
                matched.append(name)
                survive *= 1.0 - weight
        score = 1.0 - survive
        if len(text) > self.cfg.max_input_chars:
            matched.append("oversized_input")
            score = max(score, self.cfg.threshold)
        if self._onnx is not None:
            score = max(score, self._onnx.score(variants[0][: self.cfg.max_input_chars]))
        return InjectionResult(round(score, 4), matched, self.cfg.threshold)
