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
    Stage3FinalResult,
    extract_stage3_final_result_for_tool,
    pwn_exploiter_agent,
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
PWN_AGENT_DIRNAME = "pwn-agent"
VULN_ANALYSIS_DIRNAME = "vuln-analysis"
VULNERABILITY_REPORT_FILENAME = "vulnerability_report.json"
VALID_STAGE3_IMPLS = {"full", "simple"}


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
    exploit_report_path: Path | None = None,
    writeup_path: Path | None = None,
    flag_output_path: Path | None = None,
) -> str:
    result = Stage3FinalResult(
        status="failed",
        summary=summary,
        solve_script_path=str(solve_script_path) if solve_script_path else "",
        exploit_report_path=str(exploit_report_path) if exploit_report_path else "",
        writeup_path=str(writeup_path) if writeup_path else "",
        flag_output_path=str(flag_output_path) if flag_output_path else None,
        consistency_verified=False,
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


@function_tool(name_override="run_vulnerability_analysis_stage")
async def run_vulnerability_analysis_stage(
    context: RunContextWrapper[Any], input: str
) -> str:
    """Run stage 2, validate its schema, and export the final vulnerability report."""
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
    """Run stage 3, validate its final schema, and verify required artifacts."""
    try:
        stage3_agent = _select_stage3_agent()
    except ValueError as exc:
        return _build_stage3_failure_result(summary=str(exc))

    run_result = await Runner.run(
        starting_agent=stage3_agent,
        input=input,
        context=context.context,
    )

    stage3_json = await extract_stage3_final_result_for_tool(run_result)
    result = Stage3FinalResult.model_validate_json(stage3_json)

    try:
        validate_stage3_artifacts(result)
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.exception("Stage-3 wrapper failed during artifact validation.")
        solve_path = Path(result.solve_script_path) if result.solve_script_path else None
        report_path = Path(result.exploit_report_path) if result.exploit_report_path else None
        writeup_path = Path(result.writeup_path) if result.writeup_path else None
        flag_path = Path(result.flag_output_path) if result.flag_output_path else None
        return _build_stage3_failure_result(
            summary=f"Stage 3 artifact validation failed: {exc}",
            solve_script_path=solve_path,
            exploit_report_path=report_path,
            writeup_path=writeup_path,
            flag_output_path=flag_path,
        )

    return result.model_dump_json()


pwn_orchestrator_agent = Agent(
    name="Pwn Orchestrator Agent",
    description=(
        "Pipeline orchestrator for pwn workflows. It runs readability improvement first, "
        "then vulnerability analysis, then stage-3 exploitation via specialized subagent tools."
    ),
    instructions=create_system_prompt_renderer(orchestrator_prompt),
    tools=[
        run_readability_stage,
        run_vulnerability_analysis_stage,
        run_exploit_stage,
    ],
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
    ),
)
