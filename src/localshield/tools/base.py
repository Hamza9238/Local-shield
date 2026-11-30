"""Custom tool interface for drop-in Python tools and MCP tool wrappers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel

from localshield.auth.base import UserContext


class ToolError(Exception):
    """Tool execution or validation failed."""


class ToolPermissionError(ToolError):
    """Caller is not authorised to invoke this tool."""


class BaseTool(ABC):
    """Drop-in Python tool contract.

    Subclass in ``plugins/tools/<module>.py`` and expose ``TOOLS = [MyTool()]``.
    Both ``input_schema`` and ``output_schema`` MUST be Pydantic v2 models;
    the registry validates inputs before calling ``execute()`` and outputs afterwards.
    """

    name: str
    description: str
    input_schema: type[BaseModel]
    output_schema: type[BaseModel]

    @abstractmethod
    async def execute(self, args: BaseModel, user: UserContext) -> BaseModel | dict[str, Any]:
        """Run the tool. ``user`` is the verified identity from RunnableConfig."""
