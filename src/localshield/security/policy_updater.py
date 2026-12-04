"""Policy Document Auto-Updater: read any company policy document and update LocalShield's policies.yaml safely.

Supports:
- Any format handled by ``localshield.rag.loaders.load_document`` (PDF, DOCX, Markdown, TXT, YAML, etc.) or raw text.
- Structured extraction via the configured local LLM (``chat_default``), with a deterministic heuristic fallback
  for offline / ``--demo`` mode.
- Strict Pydantic v2 validation + regex compilation check before writing.
- Atomic write with ``policies.yaml.bak`` backup and live hot-reload (no restart required).
"""

from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from localshield.config.schemas import (
    BlockedTopic,
    Disclaimer,
    DisclaimerTrigger,
    PoliciesConfig,
    RegexRule,
)
from localshield.models.client import LLMClient, LLMError
from localshield.rag.loaders import load_document

log = logging.getLogger("localshield.policy_updater")

_KNOWN_PII_ENTITIES = (
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "NATIONAL_ID",
    "STREET_ADDRESS",
    "IBAN_CODE",
    "IP_ADDRESS",
)


class PolicyUpdateProposal(BaseModel):
    """Structured policy diff proposed from reading a company policy document."""

    summary: str = Field(default="Extracted policy updates from document.")
    blocked_topics: list[BlockedTopic] = Field(default_factory=list)
    input_regex_rules: list[RegexRule] = Field(default_factory=list)
    output_regex_rules: list[RegexRule] = Field(default_factory=list)
    mandatory_disclaimers: list[Disclaimer] = Field(default_factory=list)
    add_pii_entities: list[str] = Field(default_factory=list)


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return (s[:40] or "custom_rule")


def _heuristic_extract(document_text: str) -> PolicyUpdateProposal:
    """Deterministic local parser for company policy documents (used in --demo mode or when no LLM is reachable)."""
    blocked_topics: list[BlockedTopic] = []
    input_regex: list[RegexRule] = []
    output_regex: list[RegexRule] = []
    disclaimers: list[Disclaimer] = []
    pii_entities: list[str] = []

    lines = [ln.strip(" \t-*•") for ln in document_text.splitlines() if ln.strip()]
    for idx, ln in enumerate(lines):
        low = ln.lower()

        # 1. Mandatory disclaimers
        m_disc = re.search(
            r"(?:mandatory\s+disclaimer|disclaimer|must\s+include\s+(?:the\s+)?(?:notice|disclaimer))"
            r"(?:\s+(?:for|when|regarding|about)\s+([a-z0-9 ,_-]{2,40}))?\s*[:\-]\s*(.+)",
            ln,
            re.I,
        )
        if m_disc:
            topic_hint = m_disc.group(1) or ""
            disc_text = m_disc.group(2).strip().strip('"\'')
            kws = [k.strip().lower() for k in re.split(r"[,/]| and ", topic_hint) if k.strip()] if topic_hint else []
            disclaimers.append(
                Disclaimer(
                    name=_slug(f"doc_disclaimer_{idx + 1}_{kws[0] if kws else 'general'}"),
                    text=disc_text,
                    when=DisclaimerTrigger(keywords=kws or ["policy"]),
                )
            )
            continue

        # 2. Regex / secret pattern rules (backticked or explicit `pattern: ...`)
        m_rx = re.search(r"`([^`]{4,120})`", ln)
        if m_rx and any(w in low for w in ("block", "mask", "redact", "flag", "secret", "pattern", "regex", "prefix")):
            pat = m_rx.group(1).strip()
            try:
                re.compile(pat)
            except re.error:
                pat = re.escape(pat)
            action: Any = "mask" if ("mask" in low or "redact" in low) else ("flag" if "flag" in low else "block")
            rule = RegexRule(
                name=_slug(f"doc_regex_{idx + 1}"),
                pattern=pat,
                action=action,
                replacement="[REDACTED]",
                message=f"Matched company policy rule: {ln[:120]}",
            )
            if "output" in low or "response" in low:
                output_regex.append(rule)
            else:
                input_regex.append(rule)
            continue

        # 3. Blocked / prohibited topics
        m_block = re.search(
            r"(?:blocked\s+topic|prohibited\s+topic|forbidden\s+topic|do\s+not\s+(?:discuss|provide|give|answer|share)|"
            r"must\s+not\s+(?:discuss|provide|give|answer|share)|never\s+(?:discuss|provide|give|advise\s+on))\s*[:\-]?\s*(.+)",
            ln,
            re.I,
        )
        if m_block:
            topic_phrase = m_block.group(1).strip().rstrip(".")
            # Split comma-separated keywords if present
            raw_kws = [k.strip().strip('"\'').lower() for k in re.split(r",|;| or ", topic_phrase) if len(k.strip()) >= 3]
            kws = raw_kws[:6] or [topic_phrase.lower()[:60]]
            name = _slug(kws[0])
            blocked_topics.append(
                BlockedTopic(
                    name=name,
                    description=ln[:200],
                    keywords=kws,
                    refusal_template=f"This topic is restricted by company policy ({name}).",
                )
            )

    upper = document_text.upper()
    for ent in _KNOWN_PII_ENTITIES:
        if ent in upper:
            pii_entities.append(ent)

    summary_parts = []
    if blocked_topics:
        summary_parts.append(f"{len(blocked_topics)} blocked topic(s)")
    if input_regex:
        summary_parts.append(f"{len(input_regex)} input regex rule(s)")
    if output_regex:
        summary_parts.append(f"{len(output_regex)} output regex rule(s)")
    if disclaimers:
        summary_parts.append(f"{len(disclaimers)} mandatory disclaimer(s)")
    if pii_entities:
        summary_parts.append(f"{len(pii_entities)} PII entity type(s)")
    summary = (
        "Extracted " + ", ".join(summary_parts) + " from policy document."
        if summary_parts
        else "No actionable policy rules were detected in the document."
    )
    return PolicyUpdateProposal(
        summary=summary,
        blocked_topics=blocked_topics,
        input_regex_rules=input_regex,
        output_regex_rules=output_regex,
        mandatory_disclaimers=disclaimers,
        add_pii_entities=pii_entities,
    )


async def extract_policy_updates(
    document_text: str,
    current: PoliciesConfig,
    llm: LLMClient | None = None,
) -> tuple[PolicyUpdateProposal, str]:
    """Read ``document_text`` and propose structured ``PoliciesConfig`` updates.

    Returns ``(proposal, extractor_mode)`` where ``extractor_mode`` is ``"llm"`` or ``"heuristic"``.
    """
    text = document_text.strip()
    if not text:
        raise ValueError("Policy document is empty.")

    if llm is not None:
        existing_topics = [t.name for t in current.blocked_topics]
        existing_disclaimers = [d.name for d in current.mandatory_disclaimers]
        messages = [
            {
                "role": "system",
                "content": (
                    "You are a corporate security policy compiler for LocalShield. "
                    "Read the uploaded company policy document and translate any prohibitions, "
                    "secret/pattern blocking or masking rules, mandatory disclaimers, or PII entity requirements "
                    "into structured LocalShield policy rules. Only emit rules explicitly stated in the document. "
                    "Use short snake_case names. Keep regex patterns valid Python regexes."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Existing blocked_topics: {existing_topics}\n"
                    f"Existing mandatory_disclaimers: {existing_disclaimers}\n"
                    f"Existing PII entities: {current.pii.entities}\n\n"
                    f"=== COMPANY POLICY DOCUMENT ===\n{text[:12000]}"
                ),
            },
        ]
        try:
            proposal, _ = await llm.structured(messages, PolicyUpdateProposal, max_tokens=1500, retries=1)
            return proposal, "llm"
        except (LLMError, ValueError, TypeError) as e:
            log.warning("LLM policy extraction unavailable (%s); falling back to deterministic parser.", e)

    return _heuristic_extract(text), "heuristic"


def extract_text_from_upload(data: bytes, filename: str) -> str:
    """Decode any supported company policy document (PDF, DOCX, MD, TXT, YAML, CSV, JSON) into plain text."""
    return load_document(data, filename)


def merge_policies(current: PoliciesConfig, proposal: PolicyUpdateProposal) -> tuple[PoliciesConfig, list[str]]:
    """Merge ``proposal`` into ``current`` policies and validate with Pydantic v2 + regex compilation."""
    raw = current.model_dump()
    changes: list[str] = []

    def _upsert(list_key: str, items: list[BaseModel], label: str) -> None:
        existing: list[dict[str, Any]] = list(raw.get(list_key, []))
        by_name = {entry["name"]: i for i, entry in enumerate(existing) if "name" in entry}
        for item in items:
            dumped = item.model_dump()
            # Pre-validate any regexes before accepting
            for rx_field in ("pattern",):
                if rx_field in dumped and dumped[rx_field]:
                    re.compile(dumped[rx_field])
            for rx in dumped.get("regex", []) or []:
                re.compile(rx)
            name = dumped["name"]
            if name in by_name:
                existing[by_name[name]] = dumped
                changes.append(f"updated {label}: {name}")
            else:
                existing.append(dumped)
                by_name[name] = len(existing) - 1
                changes.append(f"added {label}: {name}")
        raw[list_key] = existing

    _upsert("blocked_topics", list(proposal.blocked_topics), "blocked_topic")
    _upsert("input_regex_rules", list(proposal.input_regex_rules), "input_regex_rule")
    _upsert("output_regex_rules", list(proposal.output_regex_rules), "output_regex_rule")
    _upsert("mandatory_disclaimers", list(proposal.mandatory_disclaimers), "mandatory_disclaimer")

    if proposal.add_pii_entities:
        ents = list(raw["pii"]["entities"])
        for ent in proposal.add_pii_entities:
            clean = ent.strip().upper()
            if clean and clean not in ents:
                ents.append(clean)
                changes.append(f"added pii.entity: {clean}")
        raw["pii"]["entities"] = ents

    validated = PoliciesConfig.model_validate(raw)
    return validated, changes


def write_policies_yaml(policies_path: Path, merged: PoliciesConfig) -> Path:
    """Create a backup of ``policies.yaml`` and atomically write the validated policy configuration."""
    policies_path = Path(policies_path)
    backup_path = policies_path.with_suffix(".yaml.bak")
    if policies_path.exists():
        shutil.copy2(policies_path, backup_path)
    tmp_path = policies_path.with_suffix(".yaml.tmp")
    header = (
        "# =============================================================================\n"
        "# policies.yaml — Guardrails & company rules engine (policy-as-code)\n"
        "# Updated via LocalShield Policy Document Auto-Updater.\n"
        "# =============================================================================\n\n"
    )
    body = yaml.safe_dump(merged.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
    tmp_path.write_text(header + body, encoding="utf-8")
    tmp_path.replace(policies_path)
    return backup_path
