"""Readability improver subagent for pwn/re workflows."""

from __future__ import annotations

import json
import logging
import os
import shlex
from typing import Any
from typing import Literal

from dotenv import load_dotenv
from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from cai.sdk.agents.mcp import MCPServerSse, MCPServerStdio
from cai.sdk.agents import Agent, OpenAIChatCompletionsModel, RunResult
from cai.util import create_system_prompt_renderer, load_prompt_template

from cai.tools.reconnaissance.generic_linux_command import (  # pylint: disable=import-error # noqa: E501
    generic_linux_command
)
from cai.tools.reconnaissance.exec_code import (  # pylint: disable=import-error # noqa: E501
    execute_code
)


class ReadabilityImprovementReport(BaseModel):
    """Structured output for the readability stage."""

    binary_path: str
    entrypoint: str
    summary: str
    changes: list[str] = Field(default_factory=list)
    declared_types: list[str] = Field(default_factory=list)
    renamed_functions: list[str] = Field(default_factory=list)
    renamed_globals: list[str] = Field(default_factory=list)
    status: Literal["success", "partial", "failed"]
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


async def extract_readability_report_for_tool(run_result: RunResult) -> str:
    """Normalize readability subagent output into strict JSON for tool returns."""
    try:
        report = run_result.final_output_as(ReadabilityImprovementReport)
        return report.model_dump_json()
    except Exception as exc:  # pragma: no cover - defensive fallback
        fallback = ReadabilityImprovementReport(
            binary_path="",
            entrypoint="",
            summary="Readability stage failed to produce a valid structured report.",
            status="failed",
            errors=[f"Structured output validation error: {exc}"],
            warnings=[],
        )
        return fallback.model_dump_json()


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


def _create_ida_mcp_server():
    """Create an IDA MCP server from env vars, or return None if not configured."""
    # Priority 1: SSE configuration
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
                    headers = None
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Invalid JSON in CAI_IDA_MCP_SSE_HEADERS_JSON; ignoring headers. Error: %s",
                    exc,
                )
                headers = None

        return _AutoConnectMCPServerSse(
            name="ida-pro-mcp-auto",
            cache_tools_list=True,
            params={
                "url": sse_url,
                "headers": headers,
            },
        )

    # Priority 2: STDIO configuration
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


load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")
ida_mcp_server = _create_ida_mcp_server()
mcp_servers = [ida_mcp_server] if ida_mcp_server else []

readability_improver_prompt = load_prompt_template(
    "prompts/system_pwn_readability_improver.md"
)


readability_improver_agent = Agent(
    name="Readability Improver Agent",
    description=(
        "Specialized reverse-engineering subagent that only improves pseudocode readability "
        "in IDA and returns a strict 10-field report."
    ),
    instructions=create_system_prompt_renderer(readability_improver_prompt),
    tools=[
        generic_linux_command,
        execute_code
    ],
    mcp_servers=mcp_servers,
    output_type=ReadabilityImprovementReport,
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
    ),
)


readability_improver_tool = readability_improver_agent.as_tool(
    tool_name="improve_pseudocode_readability",
    tool_description=(
        "Run the dedicated readability stage in a fresh subagent context and return "
        "a strict JSON report."
    ),
    custom_output_extractor=extract_readability_report_for_tool,
)
logger = logging.getLogger(__name__)

