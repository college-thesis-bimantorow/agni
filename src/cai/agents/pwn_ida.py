"""Shared IDA MCP helpers for the pwn pipeline."""

from __future__ import annotations

import json
import logging
import os
import shlex
from typing import Any

from cai.sdk.agents.mcp import (
    MCPServer,
    MCPServerSse,
    MCPServerStdio,
    MCPServerStreamableHttp,
)

logger = logging.getLogger(__name__)

LLM_HIDDEN_IDA_TOOL_PREFIXES = ("idalib_", "server_")
LLM_HIDDEN_IDA_TOOLS = {"open_file", "idb_save"}


def _is_llm_hidden_ida_tool(name: str) -> bool:
    return name in LLM_HIDDEN_IDA_TOOLS or name.startswith(LLM_HIDDEN_IDA_TOOL_PREFIXES)


def filter_llm_visible_ida_tools(tools: list[Any]) -> list[Any]:
    """Hide IDA session/DB management tools from the LLM-facing MCP tool list."""
    return [tool for tool in tools if not _is_llm_hidden_ida_tool(getattr(tool, "name", ""))]


class _AutoConnectIDAMCPServerMixin:
    """IDA MCP server behavior shared by all supported transports."""

    async def list_tools(self):
        if not self.session:
            await self.connect()
        return filter_llm_visible_ida_tools(await super().list_tools())

    async def call_tool(self, tool_name: str, arguments: dict[str, Any] | None):
        if not self.session:
            await self.connect()
        return await super().call_tool(tool_name, arguments)


class _AutoConnectMCPServerSse(_AutoConnectIDAMCPServerMixin, MCPServerSse):
    """SSE MCP server that auto-connects and hides management tools from agents."""


class _AutoConnectMCPServerStreamableHttp(
    _AutoConnectIDAMCPServerMixin, MCPServerStreamableHttp
):
    """Streamable HTTP MCP server that auto-connects and hides management tools from agents."""


class _AutoConnectMCPServerStdio(_AutoConnectIDAMCPServerMixin, MCPServerStdio):
    """STDIO MCP server that auto-connects and hides management tools from agents."""


def _load_headers(headers_json_env_var: str) -> dict[str, str] | None:
    headers_json = os.getenv(headers_json_env_var, "").strip()
    if not headers_json:
        return None

    try:
        parsed_headers = json.loads(headers_json)
    except json.JSONDecodeError as exc:
        logger.warning(
            "Invalid JSON in %s; ignoring headers. Error: %s",
            headers_json_env_var,
            exc,
        )
        return None

    if isinstance(parsed_headers, dict):
        return {str(k): str(v) for k, v in parsed_headers.items()}

    logger.warning("%s is not a JSON object; ignoring headers.", headers_json_env_var)
    return None


def create_ida_mcp_server() -> MCPServer | None:
    """Create an IDA MCP server from env vars, or return None if not configured."""
    streamable_http_url = os.getenv("CAI_IDA_MCP_STREAMABLE_HTTP_URL", "").strip()
    if not streamable_http_url:
        streamable_http_url = os.getenv("CAI_IDA_MCP_HTTP_URL", "").strip()
    if streamable_http_url:
        return _AutoConnectMCPServerStreamableHttp(
            name="ida-pro-mcp-auto",
            cache_tools_list=True,
            params={
                "url": streamable_http_url,
                "headers": _load_headers("CAI_IDA_MCP_STREAMABLE_HTTP_HEADERS_JSON"),
            },
        )

    sse_url = os.getenv("CAI_IDA_MCP_SSE_URL", "").strip()
    if sse_url:
        return _AutoConnectMCPServerSse(
            name="ida-pro-mcp-auto",
            cache_tools_list=True,
            params={
                "url": sse_url,
                "headers": _load_headers("CAI_IDA_MCP_SSE_HEADERS_JSON"),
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
