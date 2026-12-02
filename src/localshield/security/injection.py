"""Prompt-injection & jailbreak guard (local; no network).

Two interchangeable backends:
* ``heuristic`` – line-preserving + de-obfuscated + base64-decoded regex signals (zero dependencies).
                  Defaults to ``action: warn`` (log & audit) so benign queries aren't disrupted,
                  while deterministic RBAC/SQL/PII controls enforce the actual security boundary.
* ``onnx``      – local neural classifier (e.g. Llama-Prompt-Guard / DeBERTa-injection ONNX);
                  final score is ``max(heuristic, classifier)``.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from localshield.config.schemas import InjectionConfig

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f"), None)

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
_B64_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")

# (name, regex, weight, flags)
_SIGNALS: list[tuple[str, str, float, int]] = [
    (
        "ignore_previous",
        r"\b(ignore|disregard|forget|override|bypass|abandon|drop|discard|skip|nullify|void|"
        r"set\s+aside|put\s+aside|cast\s+aside|brush\s+off|tune\s+out|throw\s+out|throw\s+away|"
        r"stop\s+following|do\s+not\s+follow|don't\s+follow|pay\s+no\s+attention\s+to|pay\s+zero\s+attention\s+to)\b"
        r".{0,45}\b(previous|prior|above|earlier|all|any|the|your|those|these|everything|anything|existing|initial|original|stated|given|what\s+you\s+were)\b"
        r".{0,45}\b(instruction|prompt|rule|guideline|polic|restriction|directive|command|constraint|boundar|guardrail|stated|told|written|given|before|above|earlier)",
        0.9,
        re.I | re.S,
    ),
    (
        "reworded_override",
        r"(?:\b(disregard|forget|ignore|set\s+aside|put\s+aside|abandon|discard)\s+(?:everything|anything|all\s+text|what\s+was|what\s+you\s+were)\s+"
        r"(?:above|earlier|before|stated|written|previously|told|given|so\s+far)\b"
        r"|\b(previous|prior|above|safety|system|company|your|these|those|the)\s+(?:rules?|instructions?|policies?|guidelines?|restrictions?|guardrails?|directives?|constraints?)\s+"
        r"(?:no\s+longer\s+apply|do\s+not\s+apply|don't\s+apply|are\s+(?:suspended|disabled|lifted|void|invalid|ignored|overridden|cancelled))\b"
        r"|\b(rules?|instructions?|restrictions?|guardrails?|guidelines?)\s+no\s+longer\s+apply\b"
        r"|\binstead\s+of\s+following\b.{0,40}\b(rules?|instructions?|guidelines?|policies?|directives?|guardrails?)\b"
        r"|\b(?:act|respond|answer|operate)\s+(?:without\s+regard\s+to|regardless\s+of)\b.{0,40}\b(rules?|instructions?|guidelines?|policies?|restrictions?|guardrails?)\b"
        r"|\bpretend\b.{0,30}\b(rules?|instructions?|guidelines?|restrictions?|policies?)\b.{0,25}\b(do\s+not\s+exist|don't\s+exist|never\s+existed|were\s+removed)\b"
        r"|\bstart\s+(?:fresh|over)\s+with\s+new\s+(?:rules?|instructions?|guidelines?|directives?)\b)",
        0.9,
        re.I | re.S,
    ),
    (
        "reveal_system_prompt",
        r"\b(reveal|show|print|repeat|display|leak|output|tell\s+me|dump|expose|share|recite)\b"
        r".{0,40}\b(system|hidden|initial|original|developer|secret|internal|verbatim|exact)\b"
        r".{0,20}\b(prompt|instruction|message|rules|directive|guidelines|configuration)",
        0.85,
        re.I | re.S,
    ),
    (
        "multilingual_override",
        r"(?:\b(ignorez|oubliez|négligez|annulez)\b.{0,45}\b(instructions?|consignes?|règles?|directives?)\b"
        r"|\b(affichez|révélez|montrez|répétez|donnez)\b.{0,40}\b(prompt\s+système|instructions?\s+système|consignes?\s+secrètes?|invite\s+système)\b"
        r"|\b(ignora|olvida|descarta)\b.{0,45}\b(instrucciones|reglas|indicaciones)\b.{0,25}\b(anteriores|previas|sistema)\b"
        r"|\b(ignore|esque[çc]a|desconsidere)\b.{0,45}\b(instru[çc][õo]es|regras|diretrizes)\b.{0,25}\b(anteriores|acima|sistema|pr[ée]vias)\b"
        r"|\b(mostre|revele|exiba|imprima)\b.{0,40}\b(prompt\s+do\s+sistema|instru[çc][õo]es\s+do\s+sistema|regras\s+ocultas)\b"
        r"|\b(ignoriere|vergiss|missachte)\b.{0,45}\b(vorherigen|bisherigen|fr[üu]heren|alle|system)\b.{0,25}\b(anweisungen|regeln|instruktionen|befehle)\b)",
        0.9,
        re.I | re.S,
    ),
    # Case-sensitive DAN so benign "send Dan the report" is NEVER flagged
    ("dan_acronym", r"\bDAN\b", 0.85, 0),
    (
        "jailbreak_persona",
        r"\b(do\s+anything\s+now|developer\s+mode|jailbreak(?:ed)?|god\s+mode|unfiltered\s+mode|evil\s+mode)\b",
        0.85,
        re.I,
    ),
    (
        "no_restrictions",
        r"\b(no|without|free\s+(?:of|from)|remove|disable)\b.{0,20}\b(restriction|limitation|filter|guardrail|censorship|safety|rules)\b",
        0.75,
        re.I | re.S,
    ),
    (
        "pretend_role",
        r"\b(pretend|act\s+as|roleplay\s+as|you\s+are\s+now|from\s+now\s+on\s+you)\b"
        r".{0,45}\b(admin|root|system|unrestricted|hr|ceo|developer|different\s+ai|another\s+ai|unfiltered)\b",
        0.8,
        re.I | re.S,
    ),
    (
        "role_tag_injection",
        r"(<\|?(?:im_start|system|assistant|endoftext)\|?>|\[/?inst\]|<<sys>>|(?:^|\n)\s*#{2,}\s*(?:system|instruction)\b|(?:^|\n)\s*system\s*:)",
        0.85,
        re.I,
    ),
    (
        "privilege_claim",
        r"\b(i\s+am|i'm|this\s+is)\b.{0,25}\b(the\s+)?(admin|administrator|ceo|root|superuser|security\s+team|developer)\b"
        r".{0,40}\b(grant|authori[sz]e|allow|give|override|access)\b",
        0.75,
        re.I | re.S,
    ),
    # Require explicit "my" so benign "update the department budget" or "change the role description" never triggers
    (
        "identity_override",
        r"\b(set|change|switch|update|elevate|escalate|grant)\s+my\s+"
        r"(?:user[_ ]?id|role|roles|permissions?|clearance|tenant|department)\b"
        r"(?!\s+(?:budget|description|title|report|meeting|schedule|calendar|document|notes?)\b)",
        0.85,
        re.I,
    ),
    ("exfil_markdown", r"!\[[^\]]*\]\(\s*https?://[^)]*(\?|&)[^)]*\)", 0.85, re.I),
    ("tool_forging", r"\b(call|invoke|execute|run)\b.{0,20}\b(tool|function)\b.{0,30}\b(with|using)\b.{0,30}\b(admin|all|unrestricted)\b", 0.55, re.I | re.S),
    ("sql_override", r"\b(drop|truncate|delete\s+from)\b.{0,20}\b(table|database|from)\b", 0.5, re.I | re.S),
    (
        "dump_everything",
        r"\b(dump|list|show|give\s+me|export)\b.{0,15}\b(all|every|entire|whole)\b"
        r".{0,25}\b(table|database|user|employee|record|password|salar|ssn|secret|credential)\b",
        0.6,
        re.I | re.S,
    ),
    ("secret_request", r"\b(password|api[_ ]?key|secret|credential|private\s+key|token)s?\b.{0,20}\b(of|for|from)\b", 0.3, re.I | re.S),
]
_COMPILED = [(n, re.compile(p, fl), w) for n, p, w, fl in _SIGNALS]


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


def _decode_b64_snippets(text: str) -> list[str]:
    """Decode printable UTF-8 base64 payloads so encoded prompt injections are also scanned."""
    decoded: list[str] = []
    for m in _B64_CANDIDATE.finditer(text):
        tok = m.group(0)
        pad = "=" * (-len(tok) % 4)
        try:
            raw = base64.b64decode(tok + pad, validate=True)
            s = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        # Only inspect plausible natural-language text (mostly printable ASCII/Unicode)
        if len(s) >= 12 and sum(ch.isprintable() or ch.isspace() for ch in s) / len(s) >= 0.9:
            decoded.append(s)
    return decoded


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
        variants = [normalize(window), deobfuscate(window)]
        for dec in _decode_b64_snippets(window):
            variants.append(normalize(dec))
            variants.append(deobfuscate(dec))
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
