from __future__ import annotations

import json
from pathlib import Path

import pytest
from mcp.types import CallToolResult, TextContent

from cai.agents.pwn_orchestrator_agent import pwn_orchestrator_agent, run_readability_stage
from cai.agents.pwn_re_artifacts import export_re_artifacts
from cai.agents.readability_improver_agent import (
    AnalysisEntrypoint,
    FunctionSemanticSummary,
    ReadabilityImprovementReport,
)
from cai.agents.vulnerability_attack_chain_agent import vulnerability_attack_chain_tool
from cai.sdk.agents import Runner
from tests.core.test_responses import get_final_output_message, get_function_tool_call
from tests.fake_model import FakeModel
from tests.helpers import FakeMCPServer


class FakeIDAExporterServer(FakeMCPServer):
    def __init__(self):
        super().__init__()
        self.function_graph = {
            "functions": [
                {"addr": "0x900", "name": "start", "size": "0x20", "segment": ".text", "is_thunk": False},
                {"addr": "0x1000", "name": "main", "size": "0x40", "segment": ".text", "is_thunk": False},
                {"addr": "0x1100", "name": "register_patient", "size": "0x50", "segment": ".text", "is_thunk": False},
                {"addr": "0x1200", "name": "change_patient_insurance", "size": "0x60", "segment": ".text", "is_thunk": False},
                {"addr": "0x2000", "name": "win", "size": "0x10", "segment": ".text", "is_thunk": False},
                {"addr": "0x3000", "name": ".puts", "size": "0xb", "segment": ".plt.sec", "is_thunk": True},
                {"addr": "0x5000", "name": "puts", "size": "0x8", "segment": "extern", "is_thunk": False},
            ],
            "edges": [
                {"from": "0x1000", "to": "0x1100"},
                {"from": "0x1000", "to": "0x1200"},
                {"from": "0x1000", "to": "0x3000"},
                {"from": "0x1100", "to": "0x1200"},
                {"from": "0x1200", "to": "0x5000"},
            ],
        }
        self.exported_functions = {
            "0x1000": {
                "addr": "0x1000",
                "name": "main",
                "prototype": "int main(void)",
                "size": "0x40",
                "code": "int main(void) { return register_patient(); }\n",
            },
            "0x1100": {
                "addr": "0x1100",
                "name": "register_patient",
                "prototype": "int register_patient(void)",
                "size": "0x50",
                "code": "int register_patient(void) { return change_patient_insurance(); }\n",
            },
            "0x1200": {
                "addr": "0x1200",
                "name": "change_patient_insurance",
                "prototype": "void change_patient_insurance(void)",
                "size": "0x60",
                "code": "void change_patient_insurance(void) {}\n",
            },
            "0x2000": {
                "addr": "0x2000",
                "name": "win",
                "prototype": "void win(void)",
                "size": "0x10",
                "code": "void win(void) {}\n",
            },
        }

    async def call_tool(self, tool_name: str, arguments: dict[str, object] | None) -> CallToolResult:
        self.tool_calls.append(tool_name)
        if tool_name == "py_eval":
            payload = {
                "result": "",
                "stdout": json.dumps(self.function_graph),
                "stderr": "",
            }
            return CallToolResult(content=[TextContent(text=json.dumps(payload), type="text")])

        if tool_name == "export_funcs":
            addrs = [addr for addr in str(arguments["addrs"]).split(",") if addr]
            payload = {
                "format": "json",
                "functions": [self.exported_functions[addr] for addr in addrs],
            }
            return CallToolResult(content=[TextContent(text=json.dumps(payload), type="text")])

        raise AssertionError(f"Unexpected tool invocation: {tool_name}")


@pytest.mark.asyncio
async def test_export_re_artifacts_writes_manifest_callgraph_and_decompilation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    report = ReadabilityImprovementReport(
        binary_path="/tmp/chall",
        entrypoint=AnalysisEntrypoint(name="main", addr="0x1000"),
        summary="Menu-driven hospital binary.",
        changes=["Renamed functions."],
        declared_types=["Applied AppointmentRecord."],
        renamed_functions=["0x1100 sub_1100 -> register_patient"],
        renamed_globals=["0x6000 qword_6000 -> g_patient_slots"],
        function_semantics=[
            FunctionSemanticSummary(
                addr="0x1000",
                name="main",
                purpose="Main menu dispatcher for the challenge.",
                meaningful_inputs=["menu choice"],
                shared_state_touched=[],
                key_side_effects=["dispatches to challenge handlers"],
            ),
            FunctionSemanticSummary(
                addr="0x1100",
                name="register_patient",
                purpose="Registers a patient record and advances the workflow.",
                meaningful_inputs=["patient registration input"],
                shared_state_touched=[],
                key_side_effects=["invokes insurance-change flow"],
            ),
            FunctionSemanticSummary(
                addr="0x1200",
                name="change_patient_insurance",
                purpose="Updates insurance-related state for an existing patient.",
                meaningful_inputs=[],
                shared_state_touched=[],
                key_side_effects=["mutates patient state"],
            ),
            FunctionSemanticSummary(
                addr="0x2000",
                name="win",
                purpose="Hidden direct-goal helper.",
                meaningful_inputs=[],
                shared_state_touched=[],
                key_side_effects=["direct challenge success path"],
            ),
        ],
        status="success",
        errors=[],
        warnings=[],
    )

    manifest_path = await export_re_artifacts(report, ida_mcp_server=FakeIDAExporterServer())
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    callgraph = json.loads(
        (manifest_path.parent / "callgraph_user_defined.json").read_text(encoding="utf-8")
    )

    assert manifest_path == tmp_path / "pwn-agent" / "re" / "re_manifest.json"
    assert manifest["binary_path"] == "/tmp/chall"
    assert manifest["entrypoint"] == {"name": "main", "addr": "0x1000"}
    assert manifest["artifacts"]["function_semantics"] == "function_semantics.json"
    assert manifest["stats"]["included_internal_functions"] == 4
    assert manifest["stats"]["reachable_from_main"] == 3
    assert manifest["stats"]["unreachable_internal_functions"] == 1
    assert manifest["stats"]["excluded_external"] == 1
    assert manifest["stats"]["excluded_thunk"] == 1
    assert manifest["stats"]["excluded_other"] == 1
    assert manifest["excluded_functions"][0]["name"] == "start"

    node_names = [node["name"] for node in callgraph["nodes"]]
    assert node_names == ["main", "register_patient", "change_patient_insurance", "win"]
    assert callgraph["nodes"][0]["callees"] == [
        {"addr": "0x1100", "name": "register_patient"},
        {"addr": "0x1200", "name": "change_patient_insurance"},
    ]
    assert callgraph["nodes"][2]["callers"] == [
        {"addr": "0x1000", "name": "main"},
        {"addr": "0x1100", "name": "register_patient"},
    ]
    assert callgraph["nodes"][3]["reachable_from_main"] is False

    decompilation_dir = manifest_path.parent / "decompilation"
    semantics = json.loads(
        (manifest_path.parent / "function_semantics.json").read_text(encoding="utf-8")
    )
    assert (decompilation_dir / "main__0x1000.c").read_text(encoding="utf-8") == (
        "int main(void) { return register_patient(); }\n"
    )
    assert (decompilation_dir / "win__0x2000.c").exists()
    assert semantics["functions"][0]["name"] == "main"
    assert semantics["functions"][3]["purpose"] == "Hidden direct-goal helper."


@pytest.mark.asyncio
async def test_pwn_orchestrator_success_path_exports_and_runs_stage2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    async def fake_readability_tool(context, input_json: str) -> str:
        del context, input_json
        return json.dumps(
            {
                "stage1_result": ReadabilityImprovementReport(
                    binary_path="/tmp/chall",
                    entrypoint=AnalysisEntrypoint(name="main", addr="0x1000"),
                    summary="Readable summary.",
                    changes=["Changed names."],
                    declared_types=["Applied type."],
                    renamed_functions=[],
                    renamed_globals=[],
                    function_semantics=[],
                    status="success",
                    errors=[],
                    warnings=[],
                ).model_dump(),
                "artifact_export": {
                    "status": "success",
                    "manifest_path": str(tmp_path / "pwn-agent" / "re" / "re_manifest.json"),
                    "reason": None,
                    "error": None,
                },
            }
        )

    async def fake_stage2_tool(context, input_json: str) -> str:
        del context
        payload = json.loads(input_json)
        assert json.loads(payload["input"]) == {
            "manifest_path": str(tmp_path / "pwn-agent" / "re" / "re_manifest.json")
        }
        return '{"identified_vulnerabilities":[],"checksec":{"ignored":["SHSTK","IBT"]},"seccomp":{"detected":false,"allowed_syscalls":[],"blocked_syscalls":[],"error":null},"exploitation_primitives":[],"mitigation_impact":{},"attack_chain":[],"coverage":null}'

    monkeypatch.setattr(run_readability_stage, "on_invoke_tool", fake_readability_tool)
    monkeypatch.setattr(vulnerability_attack_chain_tool, "on_invoke_tool", fake_stage2_tool)

    model = FakeModel(
        initial_output=[get_function_tool_call(run_readability_stage.name, '{"input":"/tmp/chall"}')]
    )
    model.add_multiple_turn_outputs(
        [
            [
                get_function_tool_call(
                    vulnerability_attack_chain_tool.name,
                    '{"input":"{\\"manifest_path\\":\\"'
                    + str(tmp_path / "pwn-agent" / "re" / "re_manifest.json")
                    + '\\"}"}',
                )
            ],
            [get_final_output_message("Pwn pipeline completed.")],
        ]
    )
    agent = pwn_orchestrator_agent.clone(model=model)
    result = await Runner.run(agent, input="/tmp/chall")

    assert result.final_output == "Pwn pipeline completed."
