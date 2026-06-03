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
from cai.agents.pwn_exploiter_agent import (
    Stage3InputArtifacts,
    Stage3FinalResult,
    pwn_exploiter_agent,
    resolve_stage3_canonical_artifacts,
    validate_stage3_artifacts,
)
from cai.agents.pwn_exploiter_simple_agent import pwn_exploiter_simple_agent
from cai.agents.readability_improver_agent import (
    ReadabilityImprovementReport,
    extract_readability_report_for_tool,
    readability_improver_agent,
)
from cai.agents.vulnerability_attack_chain_agent import (
    VulnerabilityAttackChainReport,
    extract_vulnerability_attack_chain_report_for_tool,
    vulnerability_attack_chain_agent,
)
from cai.sdk.agents import (
    Agent,
    ModelSettings,
    OpenAIChatCompletionsModel,
    RunContextWrapper,
    Runner,
    function_tool,
)
from cai.sdk.agents.simple_agent_manager import AGENT_MANAGER
from cai.util import create_system_prompt_renderer, load_prompt_template

load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")
logger = logging.getLogger(__name__)

orchestrator_prompt = load_prompt_template("prompts/system_pwn_orchestrator.md")
PWN_AGENT_DIRNAME = "pwn-agent"
VULN_ANALYSIS_DIRNAME = "vuln-analysis"
VULNERABILITY_REPORT_FILENAME = "vulnerability_report.json"
VALID_STAGE3_IMPLS = {"full", "simple"}
PWN_MODEL_SETTINGS = ModelSettings(temperature=0, top_p=1)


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


def _write_vulnerability_report(path: Path, report: VulnerabilityAttackChainReport) -> None:
    path.write_text(report.model_dump_json(indent=2, by_alias=True) + "\n", encoding="utf-8")


def _build_stage2_wrapper_output(
    report: VulnerabilityAttackChainReport,
    *,
    artifact_status: str,
    report_path: Path | None = None,
    error: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "stage2_result": report.model_dump(by_alias=True),
        "artifact_export": {
            "status": artifact_status,
            "report_path": str(report_path) if report_path else None,
            "error": error,
        },
    }
    return json.dumps(payload)


def _build_stage3_failure_result(
    *,
    summary: str,
    solve_script_path: Path | None = None,
    flag_output_path: Path | None = None,
) -> str:
    result = Stage3FinalResult(
        status="failed",
        summary=summary,
        solve_script_path=str(solve_script_path) if solve_script_path else "",
        flag_output_path=str(flag_output_path) if flag_output_path else None,
    )
    return result.model_dump_json()


def _select_stage3_agent() -> Agent[Any]:
    impl = os.getenv("CAI_PWN_STAGE3_IMPL", "full").strip().lower() or "full"
    if impl == "full":
        return pwn_exploiter_agent
    if impl == "simple":
        return pwn_exploiter_simple_agent
    raise ValueError(
        "Invalid CAI_PWN_STAGE3_IMPL value "
        f"'{impl}'. Expected one of: {', '.join(sorted(VALID_STAGE3_IMPLS))}."
    )


def _reset_subagent_conversation_history(agent: Agent[Any]) -> None:
    """Force a delegated pwn subagent to start with no prior model messages."""
    model = getattr(agent, "model", None)
    history_keys = {
        getattr(agent, "name", None),
        getattr(model, "agent_name", None),
    }

    for key in history_keys:
        if key:
            AGENT_MANAGER.clear_history(key)

    message_history = getattr(model, "message_history", None)
    if isinstance(message_history, list):
        message_history.clear()

    converter = getattr(model, "_converter", None)
    for attr in ("recent_tool_calls", "tool_outputs"):
        value = getattr(converter, attr, None)
        if hasattr(value, "clear"):
            value.clear()


@function_tool(name_override="run_readability_stage")
async def run_readability_stage(
    context: RunContextWrapper[Any], input: str
) -> str:
    """Run stage 1, validate its schema, and export RE artifacts on success."""
    _reset_subagent_conversation_history(readability_improver_agent)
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


@function_tool(name_override="run_vulnerability_analysis_stage")
async def run_vulnerability_analysis_stage(
    context: RunContextWrapper[Any], input: str
) -> str:
    """Run stage 2, validate its schema, and export the final vulnerability report."""
    _reset_subagent_conversation_history(vulnerability_attack_chain_agent)
    run_result = await Runner.run(
        starting_agent=vulnerability_attack_chain_agent,
        input=input,
        context=context.context,
    )

    stage2_json = await extract_vulnerability_attack_chain_report_for_tool(run_result)
    report = VulnerabilityAttackChainReport.model_validate_json(stage2_json)

    report_dir = Path.cwd() / PWN_AGENT_DIRNAME / VULN_ANALYSIS_DIRNAME
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / VULNERABILITY_REPORT_FILENAME

    try:
        _write_vulnerability_report(report_path, report)
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.exception("Stage-2 wrapper failed while writing vulnerability report.")
        return _build_stage2_wrapper_output(
            report,
            artifact_status="failed",
            error=str(exc),
        )

    return _build_stage2_wrapper_output(
        report,
        artifact_status="success",
        report_path=report_path,
    )


@function_tool(name_override="run_exploit_stage")
async def run_exploit_stage(
    context: RunContextWrapper[Any], input: str
) -> str:
    """Run stage 3 and verify the canonical solve.py retrieves a flag."""
    try:
        stage3_input = Stage3InputArtifacts.model_validate_json(input)
        canonical_artifacts = resolve_stage3_canonical_artifacts(stage3_input.manifest_path)
    except Exception as exc:
        return _build_stage3_failure_result(
            summary=f"Invalid Stage 3 input or manifest: {exc}",
        )

    try:
        stage3_agent = _select_stage3_agent()
    except ValueError as exc:
        return _build_stage3_failure_result(
            summary=str(exc),
            solve_script_path=Path(canonical_artifacts.solve_script_path),
        )

    runner_error: str | None = None
    try:
        _reset_subagent_conversation_history(stage3_agent)
        await Runner.run(
            starting_agent=stage3_agent,
            input=input,
            context=context.context,
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        runner_error = str(exc)
        logger.exception("Stage-3 subagent failed before wrapper verification.")

    result = validate_stage3_artifacts(canonical_artifacts)
    if result.status == "success":
        return result.model_dump_json()

    if runner_error:
        result.summary = f"Stage 3 subagent failed: {runner_error}. {result.summary}"
    return result.model_dump_json()


pwn_orchestrator_agent = Agent(
    name="Pwn Orchestrator Agent",
    description=(
        "Pipeline orchestrator for pwn workflows. It runs readability improvement first, "
        "then vulnerability analysis, then stage-3 exploitation via specialized subagent tools."
    ),
    instructions=create_system_prompt_renderer(orchestrator_prompt),
    model_settings=PWN_MODEL_SETTINGS,
    tools=[
        run_readability_stage,
        run_vulnerability_analysis_stage,
        run_exploit_stage,
    ],
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
        agent_name="Pwn Orchestrator Agent",
    ),
)
