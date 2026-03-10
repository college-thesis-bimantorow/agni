"""Pwn pipeline orchestrator agent."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from openai import AsyncOpenAI

from cai.agents.readability_improver_agent import readability_improver_tool
from cai.agents.vulnerability_attack_chain_agent import (
    vulnerability_attack_chain_tool,
)
from cai.sdk.agents import Agent, OpenAIChatCompletionsModel
from cai.util import create_system_prompt_renderer, load_prompt_template

from cai.tools.reconnaissance.generic_linux_command import (  # pylint: disable=import-error # noqa: E501
    generic_linux_command
)
from cai.tools.reconnaissance.exec_code import (  # pylint: disable=import-error # noqa: E501
    execute_code
)

load_dotenv()
model_name = os.getenv("CAI_MODEL", "alias1")

orchestrator_prompt = load_prompt_template("prompts/system_pwn_orchestrator.md")


pwn_orchestrator_agent = Agent(
    name="Pwn Orchestrator Agent",
    description=(
        "Pipeline orchestrator for pwn workflows. It runs readability improvement first, "
        "then vulnerability analysis and attack-chain planning via specialized subagent tools."
    ),
    instructions=create_system_prompt_renderer(orchestrator_prompt),
    tools=[
        generic_linux_command,
        execute_code,
        readability_improver_tool,
        vulnerability_attack_chain_tool,
    ],
    model=OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(),
    ),
)
