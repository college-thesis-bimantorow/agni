"""Readability improver subagent for pwn/re workflows."""

from __future__ import annotations

import logging
import os
from typing import Literal

from dotenv import load_dotenv
from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from cai.sdk.agents import Agent, OpenAIChatCompletionsModel, RunResult
from cai.agents.pwn_ida import create_ida_mcp_server
from cai.util import create_system_prompt_renderer, load_prompt_template

from cai.tools.reconnaissance.generic_linux_command import (  # pylint: disable=import-error # noqa: E501
    generic_linux_command
)
from cai.tools.reconnaissance.exec_code import (  # pylint: disable=import-error # noqa: E501
    execute_code
)


class AnalysisEntrypoint(BaseModel):
    """Primary user-defined analysis root for downstream traversal."""

    name: str
    addr: str


class FunctionSemanticSummary(BaseModel):
    """Lightweight RE-focused semantic summary for one internal function."""

    addr: str
    name: str
    purpose: str
    meaningful_inputs: list[str] = Field(default_factory=list)
    shared_state_touched: list[str] = Field(default_factory=list)
    key_side_effects: list[str] = Field(default_factory=list)


class ReadabilityImprovementReport(BaseModel):
    """Structured output for the readability stage."""

    binary_path: str
    entrypoint: AnalysisEntrypoint
    summary: str
    changes: list[str] = Field(default_factory=list)
    declared_types: list[str] = Field(default_factory=list)
    renamed_functions: list[str] = Field(default_factory=list)
    renamed_globals: list[str] = Field(default_factory=list)
    function_semantics: list[FunctionSemanticSummary] = Field(default_factory=list)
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
            entrypoint=AnalysisEntrypoint(name="", addr=""),
            summary="Readability stage failed to produce a valid structured report.",
            function_semantics=[],
            status="failed",
            errors=[f"Structured output validation error: {exc}"],
            warnings=[],
        )
        return fallback.model_dump_json()


load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")
ida_mcp_server = create_ida_mcp_server()
mcp_servers = [ida_mcp_server] if ida_mcp_server else []

readability_improver_prompt = load_prompt_template(
    "prompts/system_pwn_readability_improver.md"
)


readability_improver_agent = Agent(
    name="Readability Improver Agent",
    description=(
        "Specialized reverse-engineering subagent that only improves pseudocode readability "
        "in IDA and returns a strict structured report."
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
