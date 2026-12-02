"""Groundedness / faithfulness verification (polarity-, scope-, number-, and synonym-aware lexical + optional LLM grader)."""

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
_RESTRICTIVE_QUALIFIERS = frozenset({"only", "solely", "exclusively", "unless", "except"})
_GLUE_WORDS = frozenset(
    {
        "receive", "receives", "received", "get", "gets", "got", "offer", "offers", "offered",
        "provide", "provides", "provided", "include", "includes", "included", "including",
        "allow", "allows", "allowed", "based", "according", "shows", "show", "shown",
        "states", "state", "stated", "lists", "list", "listed", "summary", "details",
        "total", "per", "each", "also", "plus", "up", "into", "over", "under",
        "very", "more", "most", "some", "such", "than", "then", "them", "these", "those",
        "been", "being", "having", "make", "makes", "made", "take", "takes", "taken",
        "given", "give", "gives", "here", "there", "every", "both", "between",
    }
)

_NUMBER_WORDS: dict[str, int] = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
    "seventy": 70, "eighty": 80, "ninety": 90,
}
_COMPOUND_NUM_RE = re.compile(
    r"\b(twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)[-\s](one|two|three|four|five|six|seven|eight|nine)\b",
    re.I,
)
_SINGLE_NUM_RE = re.compile(r"\b(" + "|".join(_NUMBER_WORDS) + r")\b", re.I)

_PHRASE_NORMALIZATIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bfull[\s-]+timers?\b", re.I), "fulltime"),
    (re.compile(r"\bfull[\s-]+time\b", re.I), "fulltime"),
    (re.compile(r"\bpart[\s-]+timers?\b", re.I), "parttime"),
    (re.compile(r"\bpart[\s-]+time\b", re.I), "parttime"),
    (re.compile(r"\bpaid\s+time\s+off\b", re.I), "pto"),
    (re.compile(r"\btime\s+off\b", re.I), "pto"),
    (re.compile(r"\bcalendar\s+year\b", re.I), "year"),
    (re.compile(r"\bper\s+year\b", re.I), "year"),
]

_SYNONYMS: dict[str, str] = {
    "vacation": "pto",
    "vacations": "pto",
    "leave": "pto",
    "pto": "pto",
    "annually": "year",
    "annual": "year",
    "yearly": "year",
    "year": "year",
    "years": "year",
    "monthly": "month",
    "month": "month",
    "months": "month",
    "weekly": "week",
    "week": "week",
    "weeks": "week",
    "staff": "employee",
    "worker": "employee",
    "workers": "employee",
    "personnel": "employee",
    "employee": "employee",
    "employees": "employee",
    "contractor": "contractor",
    "contractors": "contractor",
    "compensation": "salary",
    "pay": "salary",
    "wage": "salary",
    "wages": "salary",
    "salary": "salary",
    "salaries": "salary",
    "incentive": "bonus",
    "incentives": "bonus",
    "bonus": "bonus",
    "bonuses": "bonus",
    "holiday": "holiday",
    "holidays": "holiday",
    "accrue": "accrue",
    "accrues": "accrue",
    "accrued": "accrue",
    "earn": "accrue",
    "earns": "accrue",
    "earned": "accrue",
}

_ANTONYM_PAIRS: tuple[tuple[str, str], ...] = (
    ("fulltime", "parttime"),
    ("paid", "unpaid"),
    ("employee", "contractor"),
    ("internal", "external"),
    ("allowed", "prohibited"),
    ("eligible", "ineligible"),
    ("included", "excluded"),
    ("required", "optional"),
    ("minimum", "maximum"),
    ("increase", "decrease"),
)

_SENTENCE_SPLIT = re.compile(r"[.!?;\n]+")
_RAW_WORD = re.compile(r"[a-z0-9']+")


def _normalize_text(text: str) -> str:
    """Normalize spelled-out numbers and common multi-word enterprise phrases."""
    out = _COMPOUND_NUM_RE.sub(
        lambda m: str(_NUMBER_WORDS[m.group(1).lower()] + _NUMBER_WORDS[m.group(2).lower()]),
        text,
    )
    out = _SINGLE_NUM_RE.sub(lambda m: str(_NUMBER_WORDS[m.group(1).lower()]), out)
    for pat, repl in _PHRASE_NORMALIZATIONS:
        out = pat.sub(repl, out)
    return out


def _stem(word: str) -> str:
    """Lightweight suffix + synonym normalizer so faithful paraphrases match cleanly."""
    if word in _SYNONYMS:
        return _SYNONYMS[word]
    if len(word) <= 4 or word.isdigit():
        return word
    for suffix in ("ings", "ing", "ied", "ies", "ed", "es", "ly", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            stemmed = word[: -len(suffix)]
            return _SYNONYMS.get(stemmed, stemmed)
    return word


def _has_negation(clause: str) -> bool:
    words = [w.replace("'", "") for w in _RAW_WORD.findall(clause.lower())]
    return any(w in _NEGATION_WORDS for w in words)


def _restrictive_words(clause: str) -> set[str]:
    words = [w.replace("'", "") for w in _RAW_WORD.findall(clause.lower())]
    return {w for w in words if w in _RESTRICTIVE_QUALIFIERS}


def _clause_key_terms(clause: str) -> set[str]:
    terms = set()
    for t in tokenize(_normalize_text(clause)):
        if len(t) >= 3 and t not in _GLUE_WORDS and t not in _NEGATION_WORDS and t not in _RESTRICTIVE_QUALIFIERS:
            terms.add(_stem(t))
            if "_" in t:
                for p in t.split("_"):
                    if len(p) >= 2:
                        terms.add(_stem(p))
    return terms


def _semantic_contradiction(draft: str, evidence_texts: list[str]) -> str | None:
    """Detect negation inversion, opposing-scope antonyms, and unsupported restrictive qualifiers."""
    norm_evidence = [_normalize_text(t) for t in evidence_texts]
    ev_sentences = [
        (s.strip(), _has_negation(s), _clause_key_terms(s))
        for text in norm_evidence
        for s in _SENTENCE_SPLIT.split(text)
        if s.strip()
    ]
    if not ev_sentences:
        return None

    ev_all_terms: set[str] = set()
    for _, _, terms in ev_sentences:
        ev_all_terms |= terms
    ev_restrictive = _restrictive_words(" ".join(norm_evidence))

    norm_draft = _normalize_text(draft)
    for d_sent in _SENTENCE_SPLIT.split(norm_draft):
        d_sent = d_sent.strip()
        if not d_sent:
            continue
        d_neg = _has_negation(d_sent)
        d_terms = _clause_key_terms(d_sent)

        # 1. Opposing-scope antonym check (e.g. "part-time" in draft vs "full-time" in evidence)
        for left, right in _ANTONYM_PAIRS:
            if left in d_terms and right not in d_terms and right in ev_all_terms and left not in ev_all_terms:
                return f"Scope contradiction detected ('{left}' conflicts with '{right}' in retrieved evidence)."
            if right in d_terms and left not in d_terms and left in ev_all_terms and right not in ev_all_terms:
                return f"Scope contradiction detected ('{right}' conflicts with '{left}' in retrieved evidence)."

        # 2. Unsupported restrictive qualifier (e.g. "only if they are part-time" when evidence has no "only")
        d_restrictive = _restrictive_words(d_sent)
        new_restrictive = d_restrictive - ev_restrictive
        if new_restrictive:
            q = sorted(new_restrictive)[0]
            return f"Unsupported restrictive qualifier ('{q}') not present in retrieved evidence."

        if len(d_terms) < 2:
            continue

        # 3. Direct negation/polarity inversion against the best-matching evidence sentence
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
    """Deterministic local faithfulness check: polarity/scope/qualifier + numbers + stemmed synonym support."""
    if not evidence_texts:
        return False, "No supporting evidence was retrieved."
    cleaned = re.sub(r"\[[^\]]+\]", " ", draft)

    contradiction = _semantic_contradiction(cleaned, evidence_texts)
    if contradiction:
        return False, contradiction

    norm_evidence = _normalize_text(" ".join(evidence_texts))
    raw_ev_tokens = tokenize(norm_evidence)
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
    for tok in tokenize(_normalize_text(framing_text)):
        query_tokens.add(tok)
        query_tokens.add(_stem(tok))

    all_draft_tokens = tokenize(_normalize_text(cleaned))
    # Every numeric value (including normalized spelled-out numbers) must appear in evidence or query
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
