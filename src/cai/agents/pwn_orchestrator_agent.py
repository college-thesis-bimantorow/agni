"""Pwn pipeline orchestrator agent."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import AsyncOpenAI

from cai.agents.pwn_re_artifacts import export_re_artifacts
from cai.agents.readability_improver_agent import (
    ReadabilityImprovementReport,
    extract_readability_report_for_tool,
    readability_improver_agent,
)
from cai.agents.vulnerability_attack_chain_agent import (
    vulnerability_attack_chain_tool,
)
from cai.sdk.agents import (
    Agent,
    OpenAIChatCompletionsModel,
    RunContextWrapper,
    Runner,
    function_tool,
)
from cai.util import create_system_prompt_renderer, load_prompt_template

load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")
logger = logging.getLogger(__name__)

orchestrator_prompt = load_prompt_template("prompts/system_pwn_orchestrator.md")


def _build_stage1_wrapper_output(
    report: ReadabilityImprovementReport,
    *,
    artifact_status: str,
    manifest_path: Path | None = None,
    reason: str | None = None,
    error: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "stage1_result": report.model_dump(),
        "artifact_export": {
            "status": artifact_status,
            "manifest_path": str(manifest_path) if manifest_path else None,
            "reason": reason,
            "error": error,
        },
    }
    return json.dumps(payload)


@function_tool(name_override="run_readability_stage")
async def run_readability_stage(
    context: RunContextWrapper[Any], input: str
) -> str:
    """Run stage 1, validate its schema, and export RE artifacts on success."""
    run_result = await Runner.run(
        starting_agent=readability_improver_agent,
        input=input,
        context=context.context,
    )

    stage1_json = await extract_readability_report_for_tool(run_result)
    report = ReadabilityImprovementReport.model_validate_json(stage1_json)

    if report.status != "success":
        return _build_stage1_wrapper_output(
            report,
            artifact_status="not_exported",
            reason=f"stage1_status={report.status}",
        )

    try:
        manifest_path = await export_re_artifacts(report)
        (Path.cwd() / "pwn-agent" / "vuln-analysis").mkdir(parents=True, exist_ok=True)
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.exception("Stage-1 wrapper failed during deterministic export.")
        return _build_stage1_wrapper_output(
            report,
            artifact_status="failed",
            error=str(exc),
        )

    return _build_stage1_wrapper_output(
        report,
        artifact_status="success",
        manifest_path=manifest_path,
    )


pwn_orchestrator_agent = Agent(
    name="Pwn Orchestrator Agent",
    description=(
        "Pipeline orchestrator for pwn workflows. It runs readability improvement first, "
        "then vulnerability analysis and attack-chain planning via specialized subagent tools."
    ),
    instructions=create_system_prompt_renderer(orchestrator_prompt),
    tools=[
        run_readability_stage,
        vulnerability_attack_chain_tool,
    ],
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
    ),
)
