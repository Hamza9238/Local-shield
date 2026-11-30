"""Groundedness / faithfulness verification (polarity-aware lexical + optional LLM grader)."""

from __future__ import annotations

import re

from localshield.rag.bm25 import tokenize

_NEGATION_WORDS = frozenset(
    {
        "not", "no", "never", "none", "neither", "nor", "without", "zero",
        "cannot", "cant", "dont", "doesnt", "didnt", "isnt", "arent", "wasnt", "werent",
        "wont", "wouldnt", "shouldnt", "couldnt", "hasnt", "havent", "hadnt",
        "prohibited", "forbidden", "ineligible", "excluded", "denied", "false",
    }
)
_GLUE_WORDS = frozenset(
    {
        "receive", "receives", "received", "get", "gets", "got", "offer", "offers", "offered",
        "provide", "provides", "provided", "include", "includes", "included", "including",
        "allow", "allows", "allowed", "based", "according", "shows", "show", "shown",
        "states", "state", "stated", "lists", "list", "listed", "summary", "details",
        "total", "per", "each", "also", "plus", "only", "up", "into", "over", "under",
        "very", "more", "most", "some", "such", "than", "then", "them", "these", "those",
        "been", "being", "having", "make", "makes", "made", "take", "takes", "taken",
        "given", "give", "gives", "here", "there", "every", "both", "between",
    }
)
_SENTENCE_SPLIT = re.compile(r"[.!?;\n]+")
_RAW_WORD = re.compile(r"[a-z0-9']+")


def _stem(word: str) -> str:
    """Lightweight suffix normalizer so faithful inflections/paraphrases match cleanly."""
    if len(word) <= 4 or word.isdigit():
        return word
    for suffix in ("ings", "ing", "ied", "ies", "ed", "es", "ly", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            return word[: -len(suffix)]
    return word


def _has_negation(clause: str) -> bool:
    words = [w.replace("'", "") for w in _RAW_WORD.findall(clause.lower())]
    return any(w in _NEGATION_WORDS for w in words)


def _clause_key_terms(clause: str) -> set[str]:
    terms = set()
    for t in tokenize(clause):
        if len(t) >= 3 and t not in _GLUE_WORDS and t not in _NEGATION_WORDS:
            terms.add(_stem(t))
            if "_" in t:
                for p in t.split("_"):
                    if len(p) >= 2:
                        terms.add(_stem(p))
    return terms


def _polarity_contradiction(draft: str, evidence_texts: list[str]) -> str | None:
    """Detect direct negation/polarity inversion between draft clauses and matching evidence sentences."""
    ev_sentences = [
        (s.strip(), _has_negation(s), _clause_key_terms(s))
        for text in evidence_texts
        for s in _SENTENCE_SPLIT.split(text)
        if s.strip()
    ]
    if not ev_sentences:
        return None
    for d_sent in _SENTENCE_SPLIT.split(draft):
        d_sent = d_sent.strip()
        if not d_sent:
            continue
        d_neg = _has_negation(d_sent)
        d_terms = _clause_key_terms(d_sent)
        if len(d_terms) < 2:
            continue
        # Find the best-overlapping evidence sentence
        best_overlap = 0
        best_ev_neg: bool | None = None
        for _, e_neg, e_terms in ev_sentences:
            overlap = len(d_terms & e_terms)
            if overlap > best_overlap:
                best_overlap = overlap
                best_ev_neg = e_neg
        if best_overlap >= 2 and best_ev_neg is not None and d_neg != best_ev_neg:
            return "Negation/polarity mismatch detected against retrieved evidence."
    return None


def lexical_groundedness(
    draft: str,
    evidence_texts: list[str],
    min_support: float,
    *,
    framing_text: str = "",
) -> tuple[bool, str]:
    """Deterministic local faithfulness check: polarity check + number check + stemmed lexical support."""
    if not evidence_texts:
        return False, "No supporting evidence was retrieved."
    cleaned = re.sub(r"\[[^\]]+\]", " ", draft)

    contradiction = _polarity_contradiction(cleaned, evidence_texts)
    if contradiction:
        return False, contradiction

    raw_ev_tokens = tokenize(" ".join(evidence_texts))
    evidence_vocab: set[str] = set()
    for tok in raw_ev_tokens:
        evidence_vocab.add(tok)
        evidence_vocab.add(_stem(tok))
        if "_" in tok:
            for part in tok.split("_"):
                if len(part) >= 2:
                    evidence_vocab.add(part)
                    evidence_vocab.add(_stem(part))

    query_tokens: set[str] = set()
    for tok in tokenize(framing_text):
        query_tokens.add(tok)
        query_tokens.add(_stem(tok))

    all_draft_tokens = tokenize(cleaned)
    # Every numeric value (of any length, e.g. 5, 20, 35, 28000) must appear in evidence or query
    for tok in all_draft_tokens:
        if tok.isdigit() and tok not in evidence_vocab and tok not in query_tokens:
            return False, f"Numeric value '{tok}' is not present in the retrieved evidence."

    draft_tokens = [t for t in all_draft_tokens if len(t) >= 3 and t not in _GLUE_WORDS]
    if not draft_tokens:
        return True, ""

    allowed_vocab = evidence_vocab | query_tokens
    supported = sum(1 for t in draft_tokens if t in allowed_vocab or _stem(t) in allowed_vocab)
    ratio = supported / len(draft_tokens)
    if ratio < min_support:
        missing = sorted({t for t in draft_tokens if t not in allowed_vocab and _stem(t) not in allowed_vocab})[:10]
        return False, (
            f"Only {ratio:.0%} of draft terms are supported by retrieved evidence (minimum {min_support:.0%}). "
            f"Unsupported terms: {', '.join(missing)}"
        )
    return True, ""
