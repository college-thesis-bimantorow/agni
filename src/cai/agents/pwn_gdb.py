"""Shared GDB MCP helpers for the pwn pipeline."""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
from pathlib import Path

from cai.sdk.agents.mcp import MCPServer, MCPServerSse, MCPServerStdio

logger = logging.getLogger(__name__)

DEFAULT_GDB_MCP_DIR = Path("/home/nouxia/src/thesis/gdb-mcp")


class _AutoConnectMCPServerSse(MCPServerSse):
    """SSE MCP server that auto-connects on first tool listing/call."""

    async def list_tools(self):
        if not self.session:
            await self.connect()
        return await super().list_tools()

    async def call_tool(self, tool_name: str, arguments):
        if not self.session:
            await self.connect()
        return await super().call_tool(tool_name, arguments)


class _AutoConnectMCPServerStdio(MCPServerStdio):
    """STDIO MCP server that auto-connects on first tool listing/call."""

    async def list_tools(self):
        if not self.session:
            await self.connect()
        return await super().list_tools()

    async def call_tool(self, tool_name: str, arguments):
        if not self.session:
            await self.connect()
        return await super().call_tool(tool_name, arguments)


def create_gdb_mcp_server() -> MCPServer | None:
    """Create a GDB MCP server from env vars or the default local checkout."""
    sse_url = os.getenv("CAI_GDB_MCP_SSE_URL", "").strip()
    if sse_url:
        headers_json = os.getenv("CAI_GDB_MCP_SSE_HEADERS_JSON", "").strip()
        headers = None
        if headers_json:
            try:
                parsed_headers = json.loads(headers_json)
                if isinstance(parsed_headers, dict):
                    headers = {str(key): str(value) for key, value in parsed_headers.items()}
                else:
                    logger.warning(
                        "CAI_GDB_MCP_SSE_HEADERS_JSON is not a JSON object; ignoring headers."
                    )
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Invalid JSON in CAI_GDB_MCP_SSE_HEADERS_JSON; ignoring headers. Error: %s",
                    exc,
                )

        return _AutoConnectMCPServerSse(
            name="gdb-mcp-auto",
            cache_tools_list=True,
            params={"url": sse_url, "headers": headers},
        )

    stdio_command = os.getenv("CAI_GDB_MCP_STDIO_COMMAND", "").strip()
    if stdio_command:
        stdio_args_raw = os.getenv("CAI_GDB_MCP_STDIO_ARGS", "").strip()
        stdio_args = shlex.split(stdio_args_raw) if stdio_args_raw else []
        stdio_cwd = os.getenv("CAI_GDB_MCP_STDIO_CWD", "").strip() or None
        return _AutoConnectMCPServerStdio(
            name="gdb-mcp-auto",
            cache_tools_list=True,
            params={
                "command": stdio_command,
                "args": stdio_args,
                "cwd": stdio_cwd,
            },
        )

    server_dir = Path(os.getenv("CAI_GDB_MCP_SERVER_DIR", str(DEFAULT_GDB_MCP_DIR))).expanduser()
    venv_python = server_dir / ".venv" / "bin" / "python"
    if venv_python.exists():
        return _AutoConnectMCPServerStdio(
            name="gdb-mcp-auto",
            cache_tools_list=True,
            params={
                "command": str(venv_python),
                "args": ["-m", "gdb_mcp"],
                "cwd": str(server_dir),
            },
        )

    gdb_mcp_server = shutil.which("gdb-mcp-server")
    if gdb_mcp_server:
        return _AutoConnectMCPServerStdio(
            name="gdb-mcp-auto",
            cache_tools_list=True,
            params={"command": gdb_mcp_server, "args": []},
        )

    logger.warning("GDB MCP server is not configured and no default local checkout was found.")
    return None
