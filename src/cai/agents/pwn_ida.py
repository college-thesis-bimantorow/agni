"""Shared IDA MCP helpers for the pwn pipeline."""

from __future__ import annotations

import json
import logging
import os
import shlex
from typing import Any

from cai.sdk.agents.mcp import MCPServer, MCPServerSse, MCPServerStdio

logger = logging.getLogger(__name__)


class _AutoConnectMCPServerSse(MCPServerSse):
    """SSE MCP server that auto-connects on first tool listing/call."""

    async def list_tools(self):
        if not self.session:
            await self.connect()
        return await super().list_tools()

    async def call_tool(self, tool_name: str, arguments: dict[str, Any] | None):
        if not self.session:
            await self.connect()
        return await super().call_tool(tool_name, arguments)


class _AutoConnectMCPServerStdio(MCPServerStdio):
    """STDIO MCP server that auto-connects on first tool listing/call."""

    async def list_tools(self):
        if not self.session:
            await self.connect()
        return await super().list_tools()

    async def call_tool(self, tool_name: str, arguments: dict[str, Any] | None):
        if not self.session:
            await self.connect()
        return await super().call_tool(tool_name, arguments)


def create_ida_mcp_server() -> MCPServer | None:
    """Create an IDA MCP server from env vars, or return None if not configured."""
    sse_url = os.getenv("CAI_IDA_MCP_SSE_URL", "").strip()
    if sse_url:
        headers_json = os.getenv("CAI_IDA_MCP_SSE_HEADERS_JSON", "").strip()
        headers = None
        if headers_json:
            try:
                parsed_headers = json.loads(headers_json)
                if isinstance(parsed_headers, dict):
                    headers = {str(k): str(v) for k, v in parsed_headers.items()}
                else:
                    logger.warning(
                        "CAI_IDA_MCP_SSE_HEADERS_JSON is not a JSON object; ignoring headers."
                    )
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Invalid JSON in CAI_IDA_MCP_SSE_HEADERS_JSON; ignoring headers. Error: %s",
                    exc,
                )

        return _AutoConnectMCPServerSse(
            name="ida-pro-mcp-auto",
            cache_tools_list=True,
            params={
                "url": sse_url,
                "headers": headers,
            },
        )

    stdio_command = os.getenv("CAI_IDA_MCP_STDIO_COMMAND", "").strip()
    if stdio_command:
        stdio_args_raw = os.getenv("CAI_IDA_MCP_STDIO_ARGS", "").strip()
        stdio_args = shlex.split(stdio_args_raw) if stdio_args_raw else []

        return _AutoConnectMCPServerStdio(
            name="ida-pro-mcp-auto",
            cache_tools_list=True,
            params={
                "command": stdio_command,
                "args": stdio_args,
            },
        )

    return None


async def call_ida_tool_text(
    server: MCPServer, tool_name: str, arguments: dict[str, Any] | None
) -> str:
    """Call an IDA MCP tool and normalize the first content item to text."""
    result = await server.call_tool(tool_name, arguments)
    if not result.content:
        raise RuntimeError(f"IDA MCP tool {tool_name} returned no content.")

    if len(result.content) != 1:
        return json.dumps([item.model_dump() for item in result.content])

    payload = result.content[0].model_dump()
    text = payload.get("text")
    if isinstance(text, str):
        return text

    return json.dumps(payload)


async def call_ida_tool_json(
    server: MCPServer, tool_name: str, arguments: dict[str, Any] | None
) -> dict[str, Any]:
    """Call an IDA MCP tool that returns a single JSON text payload."""
    text = await call_ida_tool_text(server, tool_name, arguments)
    return json.loads(text)
