"""Custom Python policy hook interface (``plugins/policies/*.py``)."""

from __future__ import annotations

import importlib.util
import inspect
import logging
import re
import sys
from abc import ABC
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from localshield.auth.base import UserContext
from localshield.types import PolicyViolation

log = logging.getLogger("localshield.hooks")

_STEM = re.compile(r"^[A-Za-z0-9_]+$")


@dataclass
class HookContext:
    """Read-only view handed to hooks. Contains SANITISED text only."""

    user: UserContext
    request_id: str
    text: str = ""
    route: str | None = None
    tables: list[str] = field(default_factory=list)
    tool_name: str | None = None
    tool_args: dict[str, Any] = field(default_factory=dict)
    sql: str | None = None


class BasePolicyHook(ABC):  # noqa: B024  (all methods optional)
    """Subclass and override any subset. Return a list of violations; a violation with
    ``severity == "block"`` aborts the request deterministically."""

    name: str = "unnamed_hook"

    async def check_input(self, ctx: HookContext) -> list[PolicyViolation]:
        return []

    async def check_query(self, ctx: HookContext) -> list[PolicyViolation]:
        """Called with the validated SQL/NoSQL query before execution."""
        return []

    async def check_tool_call(self, ctx: HookContext) -> list[PolicyViolation]:
        return []

    async def check_output(self, ctx: HookContext) -> list[PolicyViolation]:
        return []


def load_hooks(plugin_dir: str | Path, enabled: list[str]) -> list[BasePolicyHook]:
    """Load ONLY the hook modules explicitly enabled in policies.yaml."""
    base = Path(plugin_dir).resolve()
    hooks: list[BasePolicyHook] = []
    for stem in enabled:
        if not _STEM.match(stem):
            raise RuntimeError(f"invalid hook module name '{stem}'")
        path = (base / f"{stem}.py").resolve()
        if path.parent != base or not path.is_file():
            raise RuntimeError(f"policy hook '{stem}' not found in {base}")
        mod_name = f"localshield_plugins_policies_{stem}"
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load hook {path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        found = [
            obj
            for _, obj in inspect.getmembers(mod, inspect.isclass)
            if issubclass(obj, BasePolicyHook) and obj is not BasePolicyHook and obj.__module__ == mod_name
        ]
        if not found:
            raise RuntimeError(f"hook module '{stem}' defines no BasePolicyHook subclass")
        hooks.extend(cls() for cls in found)
        log.info("loaded policy hook module %s (%d hooks)", stem, len(found))
    return hooks
