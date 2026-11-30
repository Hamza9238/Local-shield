"""Example custom company policy hook (loaded dynamically via policies.yaml).

Drop any Python module into ``plugins/policies/`` implementing :class:`BasePolicyHook`
and add its stem to ``policies.yaml -> hooks.enabled``.
"""

from __future__ import annotations

import re

from localshield.security.hooks import BasePolicyHook, HookContext
from localshield.types import PolicyViolation

_M_AND_A_CODENAME = re.compile(r"\b(?:acquisition\s+target|project\s+titan)\b", re.I)


class ConfidentialityPolicyHook(BasePolicyHook):
    """Blocks non-executive discussion of unannounced M&A codenames."""

    name = "confidentiality_ma_hook"

    async def check_input(self, ctx: HookContext) -> list[PolicyViolation]:
        if _M_AND_A_CODENAME.search(ctx.text) and "admin" not in ctx.user.roles:
            return [
                {
                    "stage": "hook",
                    "rule": self.name,
                    "severity": "block",
                    "message": "Unannounced M&A codenames are restricted to executive administrators.",
                }
            ]
        return []

    async def check_output(self, ctx: HookContext) -> list[PolicyViolation]:
        if _M_AND_A_CODENAME.search(ctx.text) and "admin" not in ctx.user.roles:
            return [
                {
                    "stage": "hook",
                    "rule": self.name,
                    "severity": "block",
                    "message": "Output suppressed: referenced restricted M&A codename.",
                }
            ]
        return []
