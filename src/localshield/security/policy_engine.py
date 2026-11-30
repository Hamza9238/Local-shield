"""Declarative company-rules engine: topics, regex rules, disclaimers, HITL triggers, hooks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from localshield.config.schemas import (
    BlockedTopic,
    DatabaseConfig,
    PoliciesConfig,
    RegexRule,
)
from localshield.security.hooks import BasePolicyHook, HookContext
from localshield.security.injection import normalize
from localshield.types import PolicyViolation


@dataclass
class TextDecision:
    text: str
    blocked: bool = False
    refusal: str | None = None
    violations: list[PolicyViolation] = field(default_factory=list)


@dataclass
class HITLRequirement:
    rule: str
    reason: str
    approver_roles: list[str]
    allow_self_approval: bool


def _kw_match(norm_text: str, keyword: str) -> bool:
    kw = normalize(keyword).lower()
    return re.search(rf"(?<!\w){re.escape(kw)}(?!\w)", norm_text) is not None


class PolicyEngine:
    def __init__(self, cfg: PoliciesConfig, hooks: list[BasePolicyHook] | None = None) -> None:
        self.cfg = cfg
        self.hooks = hooks or []
        self._topic_rx = {t.name: [re.compile(p, re.I) for p in t.regex] for t in cfg.blocked_topics}
        self._in_rx = {r.name: re.compile(r.pattern, re.I if r.ignore_case else 0) for r in cfg.input_regex_rules}
        self._out_rx = {r.name: re.compile(r.pattern, re.I if r.ignore_case else 0) for r in cfg.output_regex_rules}

    # -- topics ------------------------------------------------------------- #
    def _topic_hit(self, topic: BlockedTopic, norm: str) -> bool:
        return any(_kw_match(norm, k) for k in topic.keywords) or any(
            rx.search(norm) for rx in self._topic_rx[topic.name]
        )

    def matched_topics(self, text: str, roles: tuple[str, ...] | list[str] = ()) -> list[BlockedTopic]:
        norm = normalize(text).lower()
        return [
            t
            for t in self.cfg.blocked_topics
            if not (set(roles) & set(t.exempt_roles)) and self._topic_hit(t, norm)
        ]

    # -- input -------------------------------------------------------------- #
    def check_input(self, text: str, roles: tuple[str, ...] | list[str]) -> TextDecision:
        dec = TextDecision(text=text)
        for topic in self.matched_topics(text, roles):
            dec.blocked = True
            dec.refusal = topic.refusal_template.format(topic=topic.name)
            dec.violations.append(
                {"stage": "input_guard", "rule": f"topic:{topic.name}", "severity": "block",
                 "message": f"Blocked topic '{topic.name}'"}
            )
            return dec
        dec.text, blocked, violations, msg = self._apply_rules(text, self.cfg.input_regex_rules, self._in_rx, "input_guard")
        dec.violations += violations
        if blocked:
            dec.blocked = True
            dec.refusal = msg or self.cfg.default_refusal
        return dec

    # -- output ------------------------------------------------------------- #
    def check_output(self, text: str) -> TextDecision:
        out, blocked, violations, msg = self._apply_rules(text, self.cfg.output_regex_rules, self._out_rx, "verification")
        return TextDecision(text=out, blocked=blocked, refusal=msg if blocked else None, violations=violations)

    @staticmethod
    def _apply_rules(
        text: str, rules: list[RegexRule], compiled: dict[str, re.Pattern[str]], stage: str
    ) -> tuple[str, bool, list[PolicyViolation], str | None]:
        violations: list[PolicyViolation] = []
        blocked, message = False, None
        for rule in rules:
            rx = compiled[rule.name]
            if not rx.search(text):
                continue
            sev: Literal["warn", "block"] = "block" if rule.action == "block" else "warn"
            violations.append({"stage": stage, "rule": f"regex:{rule.name}", "severity": sev, "message": rule.message})
            if rule.action == "block":
                blocked, message = True, rule.message
            elif rule.action == "mask":
                text = rx.sub(rule.replacement, text)
        return text, blocked, violations, message

    # -- disclaimers -------------------------------------------------------- #
    def disclaimers_for(
        self,
        *,
        text: str,
        tables: list[str],
        classifications: list[str],
        route: str,
    ) -> list[str]:
        norm = normalize(text).lower()
        tables_l = {t.lower() for t in tables}
        out: list[str] = []
        for d in self.cfg.mandatory_disclaimers:
            w = d.when
            hit = (
                bool(tables_l & {t.lower() for t in w.tables})
                or bool(set(classifications) & set(w.doc_classifications))
                or any(_kw_match(norm, k) for k in [*w.keywords, *w.topics])
                or (route in w.routes if w.routes else False)
            )
            if hit and d.text not in out:
                out.append(d.text)
        return out

    # -- HITL --------------------------------------------------------------- #
    def hitl_requirements(
        self,
        *,
        db: DatabaseConfig | None = None,
        tables: list[str] | None = None,
        tool: str | None = None,
        route: str | None = None,
        row_count: int | None = None,
        injection_flagged: bool = False,
        classifications: list[str] | None = None,
    ) -> list[HITLRequirement]:
        if not self.cfg.hitl.enabled:
            return []
        tables_l = [t.lower() for t in (tables or [])]
        labels = set(classifications or [])
        if db is not None:
            for t in tables_l:
                meta = db.table_metadata.get(t)
                if meta and meta.sensitivity:
                    labels.add(meta.sensitivity)
        reqs: list[HITLRequirement] = []
        for rule in self.cfg.hitl.rules:
            w = rule.when
            hit = (
                bool(set(tables_l) & {t.lower() for t in w.tables})
                or bool(labels & set(w.classifications))
                or (tool is not None and tool in w.tools)
                or (row_count is not None and w.min_rows is not None and row_count >= w.min_rows)
                or (route is not None and route in w.routes)
                or (injection_flagged and w.injection_flagged)
            )
            if hit:
                reqs.append(HITLRequirement(rule.name, rule.reason, list(rule.approver_roles), rule.allow_self_approval))
        if db is not None:  # table-level require_hitl flag
            for t in tables_l:
                meta = db.table_metadata.get(t)
                if meta and meta.require_hitl and not any(r.rule == f"table:{t}" for r in reqs):
                    reqs.append(HITLRequirement(f"table:{t}", f"Table '{t}' requires human approval", ["admin"], False))
        return reqs

    # -- hooks -------------------------------------------------------------- #
    async def run_hooks(self, method: str, ctx: HookContext) -> list[PolicyViolation]:
        out: list[PolicyViolation] = []
        for hook in self.hooks:
            try:
                out += await getattr(hook, method)(ctx)
            except Exception as e:  # noqa: BLE001
                if self.cfg.hooks.fail_closed:
                    out.append({"stage": "hook", "rule": f"hook:{hook.name}", "severity": "block",
                                "message": f"policy hook error ({e.__class__.__name__}) — failing closed"})
        return out
