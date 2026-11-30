"""Tool registry: RBAC-gated lookup, plugin loading, strict I/O validation, timeout enforcement."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from localshield.auth.base import UserContext
from localshield.config.schemas import AppConfig, ToolGate
from localshield.tools.base import BaseTool, ToolError, ToolPermissionError
from localshield.tools.mcp_adapter import MCPToolAdapter

log = logging.getLogger("localshield.tools")

_STEM = re.compile(r"^[A-Za-z0-9_]+$")


@dataclass
class RegisteredTool:
    tool: BaseTool
    gate: ToolGate
    source: str  # "plugin" | "mcp"


class ToolRegistry:
    """Manages drop-in Python tools and MCP tools, enforcing dual RBAC gates."""

    def __init__(self, cfg: AppConfig) -> None:
        self.cfg = cfg
        self._tools: dict[str, RegisteredTool] = {}

    def load_configured(self, base_dir: str | Path = ".") -> None:
        """Load every enabled plugin and MCP tool listed in ``tools.yaml``."""
        root = Path(base_dir)
        plugin_dir = (root / self.cfg.tools.plugin_dir).resolve()
        for entry in self.cfg.tools.plugins:
            if not entry.enabled:
                continue
            if not _STEM.match(entry.module):
                raise RuntimeError(f"invalid tool plugin module name '{entry.module}'")
            path = (plugin_dir / f"{entry.module}.py").resolve()
            if path.parent != plugin_dir or not path.is_file():
                raise RuntimeError(f"tool plugin '{entry.module}' not found in {plugin_dir}")
            mod_name = f"localshield_plugins_tools_{entry.module}"
            spec = importlib.util.spec_from_file_location(mod_name, path)
            if spec is None or spec.loader is None:
                raise RuntimeError(f"cannot load tool plugin {path}")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            tools = getattr(mod, "TOOLS", None)
            if not isinstance(tools, list) or not tools:
                raise RuntimeError(f"tool plugin '{entry.module}' must expose a non-empty TOOLS list")
            for t in tools:
                if not isinstance(t, BaseTool):
                    raise RuntimeError(f"tool plugin '{entry.module}' contains non-BaseTool object: {t!r}")
                self.register(t, entry, source=f"plugin:{entry.module}")

        for server in self.cfg.tools.mcp_servers:
            for tcfg in server.tools:
                if not tcfg.enabled:
                    continue
                self.register(MCPToolAdapter(server, tcfg), tcfg, source=f"mcp:{server.name}")

    def register(self, tool: BaseTool, gate: ToolGate, *, source: str = "custom") -> None:
        self._tools[tool.name] = RegisteredTool(tool=tool, gate=gate, source=source)
        log.info("registered tool %s (%s)", tool.name, source)

    def builtin_allowed(self, name: str, user: UserContext) -> bool:
        eff = self.cfg.roles.resolve(list(user.roles))
        if not eff.tool_allowed(name):
            return False
        gates: dict[str, ToolGate] = {str(k): v for k, v in self.cfg.tools.builtin.items()}
        gate = gates.get(name)
        if gate is None:
            return True
        return gate.enabled and ("*" in gate.allowed_roles or bool(set(eff.roles) & set(gate.allowed_roles)))

    def is_allowed(self, name: str, user: UserContext) -> bool:
        reg = self._tools.get(name)
        if reg is None or not reg.gate.enabled:
            return False
        eff = self.cfg.roles.resolve(list(user.roles))
        if not eff.tool_allowed(name):
            return False
        return "*" in reg.gate.allowed_roles or bool(set(eff.roles) & set(reg.gate.allowed_roles))

    def list_for_user(self, user: UserContext) -> list[RegisteredTool]:
        return [reg for name, reg in self._tools.items() if self.is_allowed(name, user)]

    def get(self, name: str) -> RegisteredTool | None:
        return self._tools.get(name)

    async def invoke(self, name: str, raw_args: dict[str, Any], user: UserContext) -> dict[str, Any]:
        reg = self._tools.get(name)
        if reg is None:
            raise ToolError(f"unknown tool '{name}'")
        if not self.is_allowed(name, user):
            raise ToolPermissionError(f"user '{user.user_id}' is not permitted to invoke tool '{name}'")
        try:
            validated_in = reg.tool.input_schema.model_validate(raw_args)
        except ValidationError as e:
            raise ToolError(f"invalid arguments for tool '{name}': {e.errors()[0]['msg']}") from e
        try:
            raw_out = await asyncio.wait_for(
                reg.tool.execute(validated_in, user),
                timeout=reg.gate.timeout_seconds,
            )
        except TimeoutError as e:
            raise ToolError(f"tool '{name}' timed out after {reg.gate.timeout_seconds}s") from e
        try:
            out_model = (
                raw_out
                if isinstance(raw_out, reg.tool.output_schema)
                else reg.tool.output_schema.model_validate(raw_out)
            )
        except ValidationError as e:
            raise ToolError(f"tool '{name}' produced invalid output: {e.errors()[0]['msg']}") from e
        return out_model.model_dump()
