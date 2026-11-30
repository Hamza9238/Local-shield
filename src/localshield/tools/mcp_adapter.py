"""MCP (Model Context Protocol) tool wrapper with strict Pydantic I/O validation."""

from __future__ import annotations

import json
import os
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, create_model

from localshield.auth.base import UserContext
from localshield.config.schemas import FieldSpec, MCPServerConfig, MCPToolConfig
from localshield.tools.base import BaseTool, ToolError

_TYPE_MAP: dict[str, type[Any]] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
}


def build_schema_model(model_name: str, fields: dict[str, FieldSpec]) -> type[BaseModel]:
    """Compile a declarative ``tools.yaml`` field spec into a strict Pydantic v2 model."""
    defs: dict[str, Any] = {}
    for fname, spec in fields.items():
        py_type = _TYPE_MAP[spec.type]
        kwargs: dict[str, Any] = {"description": spec.description}
        if spec.max_length is not None and spec.type == "string":
            kwargs["max_length"] = spec.max_length
        if spec.pattern is not None and spec.type == "string":
            kwargs["pattern"] = spec.pattern
        default = ... if spec.required else None
        ann = py_type if spec.required else (py_type | None)
        defs[fname] = (ann, Field(default, **kwargs))
    cfg = ConfigDict(extra="forbid")
    return create_model(model_name, __config__=cfg, **defs)


class GenericMCPOutput(BaseModel):
    result: str


class MCPToolAdapter(BaseTool):
    """Wraps a single tool declared on an internal MCP server."""

    def __init__(self, server: MCPServerConfig, tool: MCPToolConfig) -> None:
        self.server = server
        self.tool = tool
        self.name = tool.name
        self.description = tool.description or f"MCP tool {server.name}.{tool.name}"
        self.input_schema = build_schema_model(f"MCP_{server.name}_{tool.name}_In", tool.input_schema)
        self.output_schema = (
            build_schema_model(f"MCP_{server.name}_{tool.name}_Out", tool.output_schema)
            if tool.output_schema
            else GenericMCPOutput
        )

    async def execute(self, args: BaseModel, user: UserContext) -> BaseModel | dict[str, Any]:
        try:
            from mcp import ClientSession, StdioServerParameters  # type: ignore[import-not-found]
            from mcp.client.stdio import stdio_client  # type: ignore[import-not-found]
        except ImportError as e:
            raise ToolError("MCP tools require `pip install localshield[mcp]`") from e

        payload = args.model_dump(exclude_none=True)
        # Validate enum constraints declaratively if set
        for fname, spec in self.tool.input_schema.items():
            if spec.enum and fname in payload and payload[fname] not in spec.enum:
                raise ToolError(f"invalid value for '{fname}' (allowed: {spec.enum})")

        if self.server.transport == "stdio":
            env = {k: os.environ[k] for k in self.server.env_passthrough if k in os.environ}
            params = StdioServerParameters(
                command=self.server.command or "",
                args=list(self.server.args),
                env=env or None,
            )
            async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(self.tool.name, arguments=payload)
        else:
            try:
                from mcp.client.sse import sse_client  # type: ignore[import-not-found]
            except ImportError as e:
                raise ToolError("SSE MCP transport unavailable in installed mcp package") from e
            async with sse_client(self.server.url or "") as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(self.tool.name, arguments=payload)

        text_parts = [getattr(c, "text", str(c)) for c in getattr(res, "content", [])]
        raw = "\n".join(text_parts).strip()
        if self.tool.output_schema:
            try:
                return json.loads(raw)
            except json.JSONDecodeError as e:
                raise ToolError(f"MCP tool '{self.name}' returned non-JSON output") from e
        return {"result": raw}
