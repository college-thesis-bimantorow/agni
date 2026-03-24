"""Pwn pipeline orchestrator agent."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from dotenv import load_dotenv
from openai import AsyncOpenAI

from cai.agents.pwn_re_artifacts import export_re_artifacts
from cai.agents.readability_improver_agent import (
    ReadabilityImprovementReport,
    readability_improver_tool,
)
from cai.agents.vulnerability_attack_chain_agent import (
    vulnerability_attack_chain_tool,
)
from cai.sdk.agents import (
    Agent,
    FunctionToolResult,
    OpenAIChatCompletionsModel,
    ToolsToFinalOutputResult,
)
from cai.util import create_system_prompt_renderer, load_prompt_template

load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")
logger = logging.getLogger(__name__)

orchestrator_prompt = load_prompt_template("prompts/system_pwn_orchestrator.md")


def _format_stage1_only_output(report: ReadabilityImprovementReport) -> str:
    return (
        f"Stage 1 returned status `{report.status}`. Artifact export and stage 2 were not run.\n\n"
        "How would you like to proceed?\n\n"
        "Stage-1 structured JSON report:\n"
        f"{report.model_dump_json()}"
    )


def _format_stage1_handoff_output(
    report: ReadabilityImprovementReport, manifest_path: Path
) -> str:
    payload = {
        "stage1_result": report.model_dump(),
        "manifest_path": str(manifest_path),
    }
    return json.dumps(payload)


def _update_tool_result_output(tool_result: FunctionToolResult, output: str) -> None:
    tool_result.output = output
    tool_result.run_item.output = output
    tool_result.run_item.raw_item["output"] = output


async def _pwn_orchestrator_tool_use_behavior(
    context_wrapper, tool_results: list[FunctionToolResult]
) -> ToolsToFinalOutputResult:
    if not tool_results:
        return ToolsToFinalOutputResult(is_final_output=False, final_output=None)

    stage1_tool_result = next(
        (
            tool_result
            for tool_result in tool_results
            if tool_result.tool.name == readability_improver_tool.name
        ),
        None,
    )
    if stage1_tool_result is None:
        return ToolsToFinalOutputResult(is_final_output=False, final_output=None)

    stage1_output = str(stage1_tool_result.output)
    try:
        report = ReadabilityImprovementReport.model_validate_json(stage1_output)
    except Exception as exc:  # pragma: no cover - defensive fallback
        return ToolsToFinalOutputResult(
            is_final_output=True,
            final_output=(
                "Stage 1 returned invalid structured output. The pipeline stopped before "
                f"artifact export.\n\nRaw stage-1 tool output:\n{stage1_output}\n\nError: {exc}"
            ),
        )

    if report.status != "success":
        return ToolsToFinalOutputResult(
            is_final_output=True,
            final_output=_format_stage1_only_output(report),
        )

    try:
        manifest_path = await export_re_artifacts(report)
        (Path.cwd() / "pwn-agent" / "vuln-analysis").mkdir(parents=True, exist_ok=True)
        _update_tool_result_output(
            stage1_tool_result,
            _format_stage1_handoff_output(report, manifest_path),
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.exception("Pwn orchestrator failed during post-stage-1 pipeline execution.")
        return ToolsToFinalOutputResult(
            is_final_output=True,
            final_output=(
                "Stage 1 succeeded, but the deterministic export or stage-2 execution failed.\n\n"
                f"Stage-1 structured JSON report:\n{report.model_dump_json()}\n\n"
                f"Error: {exc}"
            ),
        )

    return ToolsToFinalOutputResult(is_final_output=False, final_output=None)


pwn_orchestrator_agent = Agent(
    name="Pwn Orchestrator Agent",
    description=(
        "Pipeline orchestrator for pwn workflows. It runs readability improvement first, "
        "then vulnerability analysis and attack-chain planning via specialized subagent tools."
    ),
    instructions=create_system_prompt_renderer(orchestrator_prompt),
    tools=[
        readability_improver_tool,
        vulnerability_attack_chain_tool,
    ],
    tool_use_behavior=_pwn_orchestrator_tool_use_behavior,
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
    ),
)
