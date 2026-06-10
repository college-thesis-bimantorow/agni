# Agni: Automated Binary Exploitation Pipeline

A multi-agent pipeline for automated **pwn / binary-exploitation** CTF challenges,
built on top of the [CAI (Cybersecurity AI)](https://github.com/aliasrobotics/CAI)
framework. This repository is the artifact accompanying my thesis; it has been
trimmed from the upstream CAI distribution to the components used by the pwn
agent (see *Repository layout* below).

## Overview

The entrypoint is the **Pwn Orchestrator Agent**
(`src/cai/agents/pwn_orchestrator_agent.py`), a sequential pipeline that
coordinates specialized sub-agents, each exposed to the orchestrator as a tool:

| Stage | Tool | Sub-agent | Purpose |
|-------|------|-----------|---------|
| 1 | `run_readability_stage` | `readability_improver_agent` | Reverse-engineer the target with the **IDA MCP** server and export readable RE artifacts. |
| 2 | `run_vulnerability_analysis_stage` | `vulnerability_attack_chain_agent` | Analyze the RE artifacts and produce a structured vulnerability / attack-chain report (`pwn-agent/vuln-analysis/vulnerability_report.json`). |
| 3 | `run_exploit_stage` | `pwn_exploiter_agent` *(or `pwn_exploiter_simple_agent`)* | Develop and verify a `solve.py` exploit against the binary using the **GDB MCP** server, and capture the flag. |

Each stage validates its sub-agent's output against a Pydantic schema and persists
deterministic artifacts before the next stage runs.

## Repository layout

**Pwn agent (this work):**
- `src/cai/agents/pwn_orchestrator_agent.py` -> pipeline entrypoint
- `src/cai/agents/pwn_exploiter_agent.py`, `pwn_exploiter_simple_agent.py`
- `src/cai/agents/readability_improver_agent.py`, `vulnerability_attack_chain_agent.py`
- `src/cai/agents/pwn_re_artifacts.py`, `pwn_gdb.py`, `pwn_ida.py` -> MCP helpers / RE export
- `src/cai/prompts/system_pwn_*.md` -> agent system prompts
- `src/cai/tools/reconnaissance/pwn_exploit.py`, `pwn_probe.py` -> pwn tools

**CAI framework (dependency, retained to run the agent):**
`src/cai/sdk/` (agent engine + MCP client), `src/cai/repl/` (CLI/REPL),
`src/cai/util.py`, `src/cai/cli.py`, and the agent-discovery infrastructure
in `src/cai/agents/` (`__init__.py`, `factory.py`, `patterns/`, plus the
default `one_tool`/`guardrails`/`flag_discriminator` agents).

## Requirements

- Python ≥ 3.10 (the MCP client requires 3.10+)
- An LLM provider key (e.g. `OPENAI_API_KEY`)
- **External MCP servers (not included in this repo):**
  - **IDA MCP** ([mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)) -> for stage 1 reverse engineering
  - **GDB MCP** ([Ipiano/gdb-mcp](https://github.com/Ipiano/gdb-mcp)) -> for stage 3 dynamic exploitation

## Setup

```bash
# install (editable) with uv
uv sync
# or: pip install -e .

# configure environment
cp .env.example .env
# then edit .env and set at least OPENAI_API_KEY and CAI_MODEL
```

## Running

```bash
CAI_AGENT_TYPE="pwn_orchestrator_agent" CAI_MODEL="alias1" cai
```

### Relevant environment variables

| Variable | Purpose |
|----------|---------|
| `CAI_AGENT_TYPE` | Set to `pwn_orchestrator_agent` to start the pipeline. |
| `CAI_MODEL` | Model alias used by all agents (default `alias1`). |
| `CAI_PWN_STAGE3_IMPL` | `full` (default) or `simple`, selects the stage-3 exploiter. |
| `CAI_GDB_MCP_SSE_URL` / `CAI_GDB_MCP_STDIO_COMMAND` / `CAI_GDB_MCP_SERVER_DIR` | GDB MCP server connection (see `src/cai/agents/pwn_gdb.py`). |
| `CAI_IDA_MCP_SSE_URL` / `CAI_IDA_MCP_STDIO_COMMAND` / `CAI_IDA_MCP_HTTP_URL` | IDA MCP server connection (see `src/cai/agents/pwn_ida.py`). |

> **Note:** `src/cai/agents/pwn_gdb.py` contains a default local GDB-MCP checkout
> path; override it with the `CAI_GDB_MCP_*` variables for your environment.

## Attribution & License

This project is built on top of the **CAI (Cybersecurity AI)** framework by
**Alias Robotics** (<https://github.com/aliasrobotics/CAI>). The retained
framework code is the original CAI source. CAI is dual-licensed (MIT and
proprietary); see [`LICENSE`](LICENSE) and [`LICENSE-MIT`](LICENSE-MIT).
Please also read the [`DISCLAIMER`](DISCLAIMER) — these tools are intended for
authorized security research and CTF use only.
