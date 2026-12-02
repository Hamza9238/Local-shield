"""PII & privacy shield: Presidio (when installed) or a built-in regex engine, plus an ephemeral vault.

Design rules
* Raw PII never reaches an LLM prompt, a persistent checkpoint, a log, or an audit row.
* The *vault* maps request-scoped placeholders (``<EMAIL_ADDRESS_1>``) back to originals. It lives in
  process memory only, is keyed by request id, expires after ``vault_ttl_seconds`` and is destroyed
  as soon as the response is produced. Restoration happens ONLY in the final HTTP payload and ONLY
  for users whose role has ``can_view_unmasked_pii``.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Protocol

from localshield.config.schemas import PIIConfig

log = logging.getLogger("localshield.pii")

_PII_ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f")


def _normalize_with_map(text: str) -> tuple[str, list[int], list[int]]:
    """NFKC-normalize and strip zero-width chars while preserving exact index mapping into ``text``."""
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for idx, ch in enumerate(text):
        if ch in _PII_ZERO_WIDTH:
            continue
        norm = unicodedata.normalize("NFKC", ch)
        for c in norm:
            chars.append(c)
            starts.append(idx)
            ends.append(idx + 1)
    return "".join(chars), starts, ends


@dataclass(frozen=True)
class Finding:
    entity: str
    start: int
    end: int
    score: float


# --------------------------------------------------------------------------- #
# Vault
# --------------------------------------------------------------------------- #


class PIIVault:
    """Request-scoped placeholder store. Never persisted."""

    def __init__(self, request_id: str, *, reversible: bool, ttl_seconds: int, salt: bytes) -> None:
        self.request_id = request_id
        self.reversible = reversible
        self.expires_at = time.monotonic() + ttl_seconds
        self._salt = salt
        self._counters: dict[str, int] = {}
        self._fwd: dict[str, str] = {}  # hmac(original) -> placeholder (no raw values)
        self._rev: dict[str, str] = {}  # placeholder -> original (ONLY when reversible)
        self._lock = threading.Lock()

    def _key(self, entity: str, original: str) -> str:
        return hmac.new(self._salt, f"{entity}\x00{original}".encode(), hashlib.sha256).hexdigest()

    def placeholder_for(self, entity: str, original: str) -> str:
        key = self._key(entity, original)
        with self._lock:
            ph = self._fwd.get(key)
            if ph is None:
                n = self._counters.get(entity, 0) + 1
                self._counters[entity] = n
                ph = f"<{entity}_{n}>"
                self._fwd[key] = ph
                if self.reversible:
                    self._rev[ph] = original
            return ph

    def restore(self, text: str) -> str:
        """Replace placeholders with originals (no-op unless reversible)."""
        if not self.reversible or not self._rev:
            return text
        pattern = re.compile("|".join(re.escape(p) for p in sorted(self._rev, key=len, reverse=True)))
        return pattern.sub(lambda m: self._rev[m.group(0)], text)

    @property
    def expired(self) -> bool:
        return time.monotonic() > self.expires_at

    def __len__(self) -> int:
        return len(self._fwd)

    def __repr__(self) -> str:  # never leak contents in logs
        return f"<PIIVault request={self.request_id} entries={len(self._fwd)} reversible={self.reversible}>"


class VaultRegistry:
    """Process-local registry of live vaults and ephemeral raw queries. Never persisted."""

    def __init__(self) -> None:
        self._vaults: dict[str, PIIVault] = {}
        self._raw_queries: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def put(self, vault: PIIVault) -> None:
        with self._lock:
            self._purge_locked()
            self._vaults[vault.request_id] = vault

    def get(self, request_id: str | None) -> PIIVault | None:
        if not request_id:
            return None
        with self._lock:
            v = self._vaults.get(request_id)
            if v and v.expired:
                self._vaults.pop(request_id, None)
                return None
            return v

    def put_raw_query(self, request_id: str, raw_query: str, ttl_seconds: int = 300) -> None:
        """Store raw user query ONLY in process memory so it NEVER reaches LangGraph checkpoints."""
        with self._lock:
            self._purge_locked()
            self._raw_queries[request_id] = (raw_query, time.monotonic() + ttl_seconds)

    def pop_raw_query(self, request_id: str | None) -> str:
        """Consume and immediately erase the raw query from memory."""
        if not request_id:
            return ""
        with self._lock:
            item = self._raw_queries.pop(request_id, None)
            if item is None or time.monotonic() > item[1]:
                return ""
            return item[0]

    def destroy(self, request_id: str | None) -> None:
        if request_id:
            with self._lock:
                self._raw_queries.pop(request_id, None)
                v = self._vaults.pop(request_id, None)
                if v:
                    v._rev.clear()
                    v._fwd.clear()

    def _purge_locked(self) -> None:
        now = time.monotonic()
        for rid in [r for r, v in self._vaults.items() if v.expired]:
            self._vaults.pop(rid, None)
        for rid in [r for r, (_, exp) in self._raw_queries.items() if now > exp]:
            self._raw_queries.pop(rid, None)

    def __len__(self) -> int:
        return len(self._vaults)


# --------------------------------------------------------------------------- #
# Detection engines
# --------------------------------------------------------------------------- #


def _luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_ok(raw: str) -> bool:
    s = re.sub(r"\s+", "", raw).upper()
    if not 15 <= len(s) <= 34:
        return False
    rearr = s[4:] + s[:4]
    try:
        num = "".join(str(int(c, 36)) for c in rearr)
    except ValueError:
        return False
    return int(num) % 97 == 1


def _ssn_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    return area not in {"000", "666"} and not area.startswith("9") and group != "00" and serial != "0000"


def _ip_ok(raw: str) -> bool:
    parts = raw.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


# Curated high-frequency international given names (Western, Hispanic, South Asian/Muslim, East Asian)
# used by the zero-dependency RegexEngine to catch uncued "FirstName LastName" spans without flagging
# capitalized enterprise phrases like "Staff Engineer", "Operating System", or "Company Policy".
# For full open-domain NER, install `localshield[presidio]` + `en_core_web_sm`.
_COMMON_FIRST_NAMES: frozenset[str] = frozenset(
    {
        "aaron", "abigail", "adam", "adrian", "adriana", "ahmed", "aisha", "alan", "albert",
        "alex", "alexander", "alexandra", "ali", "alice", "amanda", "amber", "amelia", "amit",
        "amna", "amy", "ana", "ananya", "andrea", "andres", "andrew", "angela", "anna", "anthony",
        "antonio", "arjun", "arthur", "asad", "ashley", "audrey", "austin", "ava", "ayesha",
        "barbara", "benjamin", "betty", "beverly", "bilal", "bob", "bobby", "bradley", "brandon",
        "brenda", "brian", "brittany", "bruce", "bryan", "camila", "carl", "carlos", "carmen",
        "carol", "caroline", "catherine", "charles", "charlotte", "cheryl", "chloe", "christian",
        "christina", "christine", "christopher", "claire", "claudia", "cynthia", "dan", "daniel",
        "danielle", "david", "deborah", "debra", "deepak", "denise", "dennis", "diana", "diane",
        "diego", "donald", "donna", "doris", "dorothy", "douglas", "dylan", "eduardo", "edward",
        "eleanor", "elena", "elizabeth", "ella", "emily", "emma", "eric", "ethan", "eugene",
        "eva", "eve", "evelyn", "faisal", "farhan", "fatima", "fernando", "frances", "francisco",
        "frank", "gabriel", "gabriela", "gary", "george", "gerald", "gloria", "grace", "gregory",
        "hamza", "hannah", "hans", "harold", "hassan", "heather", "helen", "henry", "hina",
        "imran", "irene", "isabella", "jack", "jacob", "jacqueline", "james", "jane", "janet",
        "janice", "jason", "javier", "jean", "jeffrey", "jennifer", "jeremy", "jerry", "jesse",
        "jessica", "joan", "joe", "john", "johnny", "jonathan", "jordan", "jorge", "jose",
        "joseph", "joshua", "joyce", "juan", "judith", "judy", "julia", "julie", "justin",
        "kamran", "karen", "kashif", "katherine", "kathleen", "kathryn", "katie", "kavita",
        "keith", "kelly", "kenneth", "kevin", "kimberly", "kyle", "larry", "laura", "lauren",
        "lawrence", "layla", "leah", "li", "liam", "lillian", "lily", "linda", "lisa", "logan",
        "lori", "louis", "lucia", "lucy", "luis", "lukas", "madison", "manuel", "marcus",
        "margaret", "maria", "marie", "marilyn", "mark", "martha", "martin", "mary", "matthew",
        "maya", "meera", "megan", "melissa", "mia", "michael", "michelle", "miguel", "muhammad",
        "nadia", "nancy", "naomi", "natalia", "natalie", "nathan", "naveed", "neha", "nicholas",
        "nicole", "nida", "noah", "nora", "oliver", "olivia", "omar", "pamela", "patricia",
        "patrick", "paul", "paula", "pedro", "penelope", "peter", "philip", "pooja", "priya",
        "rachel", "raj", "ramesh", "ravi", "raymond", "rebecca", "ricardo", "richard", "rizwan",
        "robert", "roberto", "roger", "rohan", "ronald", "rosa", "rose", "roy", "russell",
        "ruth", "ryan", "saad", "salman", "samantha", "samuel", "sana", "sandra", "sanjay",
        "sara", "sarah", "scott", "sean", "shahid", "sharon", "shirley", "sofia", "sophia",
        "sophie", "stefan", "stephanie", "stephen", "steven", "sunita", "suresh", "susan",
        "tammy", "tariq", "teresa", "terry", "theresa", "thomas", "timothy", "tyler", "usman",
        "valeria", "veronica", "victoria", "vikram", "vincent", "virginia", "walter", "waqas",
        "wayne", "wei", "william", "willie", "yousaf", "zachary", "zainab", "zoe",
    }
)

_NON_PERSON_SURNAMES: frozenset[str] = frozenset(
    {
        "avenue", "bank", "benefits", "bonus", "boulevard", "calendar", "center", "centre",
        "company", "corp", "corporation", "court", "days", "department", "director", "drive",
        "engineer", "engineering", "finance", "group", "guide", "handbook", "health", "hospital",
        "hours", "inc", "lane", "leave", "llc", "logistics", "ltd", "manager", "manual",
        "memo", "month", "office", "parkway", "pay", "place", "plan", "policy", "project",
        "quarter", "report", "resources", "review", "road", "salary", "service", "services",
        "solutions", "street", "support", "system", "systems", "team", "technologies", "terrace",
        "time", "university", "way", "year",
    }
)


_FIRST_NAME_ALT = "|".join(sorted(n.capitalize() for n in _COMMON_FIRST_NAMES))


def _person_not_non_name(raw: str) -> bool:
    parts = raw.split()
    return len(parts) >= 1 and all(p.lower().rstrip(".") not in _NON_PERSON_SURNAMES for p in parts)


def _uncued_person_ok(raw: str) -> bool:
    parts = raw.split()
    if len(parts) < 2:
        return False
    last = parts[-1].lower().rstrip(".")
    return last not in _NON_PERSON_SURNAMES


@dataclass
class _Rule:
    entity: str
    pattern: re.Pattern[str]
    score: float
    validate: Any = None
    group: int = 0


_BUILTIN_RULES: list[_Rule] = [
    _Rule("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), 0.95),
    # Spoken / obfuscated emails: "bob at corp dot com", "alice [at] company (dot) org", "user (at) corp.com"
    _Rule(
        "EMAIL_ADDRESS",
        re.compile(
            r"\b[A-Za-z0-9._%+\-]+(?:"
            r"\s+(?:at|\[at\]|\(at\))\s+[A-Za-z0-9\-]+"
            r"(?:\s+(?:dot|\[dot\]|\(dot\))\s+[A-Za-z0-9\-]+)*"
            r"\s+(?:dot|\[dot\]|\(dot\))\s+[A-Za-z]{2,10}"
            r"|\s*(?:\[at\]|\(at\))\s*[A-Za-z0-9.\-]+\.[A-Za-z]{2,10}"
            r")\b",
            re.I,
        ),
        0.85,
    ),
    _Rule("US_SSN", re.compile(r"\b\d{3}[- ]\d{2}[- ]\d{4}\b"), 0.85, _ssn_ok),
    # Undashed 9-digit SSN in explicit SSN context (e.g. "SSN: 123456789")
    _Rule(
        "US_SSN",
        re.compile(r"(?i:\b(?:ssn|social\s+security(?:\s+(?:num|no|number|#))?)\s*[:#=-]?\s*)(\d{9})\b"),
        0.85,
        _ssn_ok,
        group=1,
    ),
    # Pakistani CNIC / regional dashed national ID (XXXXX-XXXXXXX-X)
    _Rule("NATIONAL_ID", re.compile(r"\b\d{5}-\d{7}-\d\b"), 0.95),
    _Rule("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), 0.9, _luhn_ok),
    _Rule("IBAN_CODE", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b"), 0.9, _iban_ok),
    _Rule("IP_ADDRESS", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), 0.8, _ip_ok),
    # International / E.164 / Pakistani (+92 3XX XXXXXXX, 03XX-XXXXXXX, 03XXXXXXXXX) / North American phone numbers
    _Rule(
        "PHONE_NUMBER",
        re.compile(
            r"(?<![\w.])(?:"
            r"\+92[ .-]?\d{3}[ .-]?\d{7}"
            r"|03\d{2}[ .-]?\d{7}"
            r"|\+[1-9]\d{0,2}[ .-]?(?:\(\d{1,4}\)[ .-]?|\d{1,4}[ .-])\d{3,4}[ .-]?\d{3,4}"
            r"|(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])\d{3,4}[ .-]\d{3,4}"
            r")(?!\w)"
        ),
        0.75,
    ),
    # Street addresses (e.g. "742 Evergreen Terrace", "123 N. Main St, Apt 4B", "450 Market Ave.")
    _Rule(
        "STREET_ADDRESS",
        re.compile(
            r"\b\d{1,6}\s+(?:[A-Za-z0-9.#-]+\s+){1,5}"
            r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Parkway|Pkwy|Terrace|Ter|Place|Pl|Circle|Cir|Highway|Hwy|Trail|Trl)\.?"
            r"(?:(?:,\s*|\s+)(?:Apt|Suite|Ste|Unit|Floor|Fl|#)\s*[A-Za-z0-9-]+)?"
            r"(?=\s|,|;|\.|$)",
            re.I,
        ),
        0.75,
    ),
    # Fallback PERSON heuristic: honorifics or explicit name cues (full 2-3 part names). Install Presidio for open-text NER.
    _Rule(
        "PERSON",
        re.compile(
            r"\b(?:(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+([A-Z][a-z]+(?:\s+[A-Z]\.?)?(?:\s+[A-Z][a-z]+){0,2})"
            r"|(?:(?i:my name is|name is|employee|contact|manager|signed by|dear|hello|hi|patient|candidate|applicant|customer|user|author|owner|for|from|send|email|call|ask)\s+)"
            r"([A-Z][a-z]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?))\b"
        ),
        0.65,
        _person_not_non_name,
    ),
    # Uncued international "FirstName LastName" heuristic anchored on curated given names + non-person stoplist
    _Rule(
        "PERSON",
        re.compile(rf"\b(?:{_FIRST_NAME_ALT})(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{{1,24}}\b"),
        0.6,
        _uncued_person_ok,
    ),
]


class Engine(Protocol):
    def analyze(self, text: str, entities: list[str], language: str) -> list[Finding]: ...


class RegexEngine:
    """Zero-dependency detector for structured PII & fallback heuristics (install Presidio for full NER)."""

    def analyze(self, text: str, entities: list[str], language: str) -> list[Finding]:
        wanted = set(entities)
        out: list[Finding] = []
        for rule in _BUILTIN_RULES:
            if rule.entity not in wanted:
                continue
            for m in rule.pattern.finditer(text):
                if rule.group:
                    val = m.group(rule.group)
                    start, end = m.start(rule.group), m.end(rule.group)
                elif rule.entity == "PERSON" and m.lastindex:
                    # Prefer captured name span over cue prefix
                    grp = 1 if m.group(1) else 2
                    val = m.group(grp)
                    start, end = m.start(grp), m.end(grp)
                else:
                    val = m.group(0)
                    start, end = m.start(), m.end()
                if rule.validate and not rule.validate(val):
                    continue
                out.append(Finding(rule.entity, start, end, rule.score))
        return out


class PresidioEngine:
    """Thin wrapper over Microsoft Presidio's AnalyzerEngine (fully local, spaCy NER)."""

    def __init__(self, language: str) -> None:
        from presidio_analyzer import AnalyzerEngine

        self._analyzer = AnalyzerEngine(supported_languages=[language])

    def analyze(self, text: str, entities: list[str], language: str) -> list[Finding]:
        res = self._analyzer.analyze(text=text, entities=entities, language=language)
        return [Finding(r.entity_type, r.start, r.end, float(r.score)) for r in res]


def build_engine(cfg: PIIConfig) -> Engine:
    if cfg.engine in ("auto", "presidio"):
        try:
            return PresidioEngine(cfg.language)
        except Exception as e:  # ImportError or missing spaCy model
            if cfg.engine == "presidio":
                raise RuntimeError(f"pii.engine=presidio but Presidio is unavailable: {e}") from e
            log.warning(
                "Presidio unavailable (%s) — using built-in regex PII engine. PERSON detection is weak; "
                "install localshield[presidio] + a spaCy model for production.", e,
            )
    return RegexEngine()


# --------------------------------------------------------------------------- #
# Shield
# --------------------------------------------------------------------------- #


@dataclass
class PIIShield:
    cfg: PIIConfig
    engine: Engine = field(default_factory=RegexEngine)
    _salt: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        env_salt = os.environ.get(self.cfg.hash_salt_env)
        self._salt = env_salt.encode() if env_salt else secrets.token_bytes(32)
        self._custom = self._compile_custom()

    @classmethod
    def from_config(cls, cfg: PIIConfig) -> PIIShield:
        return cls(cfg=cfg, engine=build_engine(cfg) if cfg.enabled else RegexEngine())

    # -- vault -------------------------------------------------------------- #
    def new_vault(self, request_id: str, *, can_unmask: bool) -> PIIVault:
        reversible = self.cfg.mode == "reversible_vault" and can_unmask
        return PIIVault(request_id, reversible=reversible, ttl_seconds=self.cfg.vault_ttl_seconds, salt=self._salt)

    # -- detection ---------------------------------------------------------- #
    def _compile_custom(self) -> list[tuple[str, re.Pattern[str], float]]:
        out: list[tuple[str, re.Pattern[str], float]] = []
        for rec in self.cfg.custom_recognizers:
            for p in rec.patterns:
                out.append((rec.name, re.compile(p), rec.score))
            for term in rec.deny_list:
                out.append((rec.name, re.compile(re.escape(term), re.I), rec.score))
        return out

    def detect(self, text: str) -> list[Finding]:
        """Detect PII on NFKC + zero-width-stripped text and map spans back to original offsets."""
        if not self.cfg.enabled or not text:
            return []
        clean, starts, ends = _normalize_with_map(text)
        if not clean:
            return []
        raw_found = [
            f
            for f in self.engine.analyze(clean, self.cfg.entities, self.cfg.language)
            if f.score >= self.cfg.score_threshold
        ]
        for name, pat, score in self._custom:
            raw_found += [Finding(name, m.start(), m.end(), score) for m in pat.finditer(clean)]
        mapped: list[Finding] = []
        for f in raw_found:
            if 0 <= f.start < f.end <= len(clean):
                mapped.append(Finding(f.entity, starts[f.start], ends[f.end - 1], f.score))
        return _resolve_overlaps(mapped)

    # -- sanitisation -------------------------------------------------------- #
    def applies(self, where: str) -> bool:
        return self.cfg.enabled and where in self.cfg.apply_to

    def _replacement(self, f: Finding, original: str, vault: PIIVault | None) -> str:
        mode = self.cfg.mode
        if mode == "reversible_vault":
            if vault is not None:
                return vault.placeholder_for(f.entity, original)
            return f"<{f.entity}>"
        if mode == "redact":
            return f"[{f.entity}]"
        if mode == "hash":
            digest = hmac.new(self._salt, original.encode(), hashlib.sha256).hexdigest()[:10]
            return f"<{f.entity}:{digest}>"
        # mask: keep shape, keep last 4 of digit-like values
        if f.entity in {"CREDIT_CARD", "PHONE_NUMBER", "US_SSN", "IBAN_CODE"} and len(original) > 4:
            return "*" * (len(original) - 4) + original[-4:]
        return "*" * len(original)

    def sanitize(self, text: str, *, where: str, vault: PIIVault | None = None, force: bool = False) -> str:
        if not text or not (force or self.applies(where)):
            return text
        findings = self.detect(text)
        if not findings:
            return text
        out, last = [], 0
        for f in sorted(findings, key=lambda x: x.start):
            out.append(text[last : f.start])
            out.append(self._replacement(f, text[f.start : f.end], vault))
            last = f.end
        out.append(text[last:])
        return "".join(out)

    def sanitize_obj(self, obj: Any, *, where: str, vault: PIIVault | None = None) -> Any:
        """Recursively sanitise strings inside dicts/lists/tuples."""
        if isinstance(obj, str):
            return self.sanitize(obj, where=where, vault=vault)
        if isinstance(obj, dict):
            return {k: self.sanitize_obj(v, where=where, vault=vault) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.sanitize_obj(v, where=where, vault=vault) for v in obj]
        return obj


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep the highest-scoring / longest finding among overlapping spans."""
    ordered = sorted(findings, key=lambda f: (-(f.end - f.start), -f.score, f.start))
    kept: list[Finding] = []
    for f in ordered:
        if all(f.end <= k.start or f.start >= k.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)
