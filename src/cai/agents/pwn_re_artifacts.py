"""Deterministic RE artifact exporter for the pwn pipeline."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any, TYPE_CHECKING

from cai.agents.pwn_ida import call_ida_tool_json, create_ida_mcp_server
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from cai.agents.readability_improver_agent import AnalysisEntrypoint
    from cai.sdk.agents.mcp import MCPServer
    from cai.agents.readability_improver_agent import ReadabilityImprovementReport

PWN_AGENT_DIRNAME = "pwn-agent"
RE_STAGE_DIRNAME = "re"
DECOMPILATION_DIRNAME = "decompilation"
CALLGRAPH_FILENAME = "callgraph_user_defined.json"
FUNCTION_SEMANTICS_FILENAME = "function_semantics.json"
MANIFEST_FILENAME = "re_manifest.json"
PLT_SEGMENTS = {".plt", ".plt.sec", ".plt.got"}
RUNTIME_HELPER_NAMES = {
    ".init_proc",
    "_init",
    "_fini",
    "_start",
    "start",
    "__do_global_dtors_aux",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
    "__libc_csu_init",
    "__libc_csu_fini",
}

FUNCTION_GRAPH_SCRIPT = """
import json
import ida_funcs
import ida_segment
import idautils
import idc

payload = {"functions": [], "edges": []}
seen_edges = set()

for func_ea in idautils.Functions():
    func = ida_funcs.get_func(func_ea)
    seg = ida_segment.getseg(func_ea)
    payload["functions"].append(
        {
            "addr": hex(func_ea),
            "name": idc.get_func_name(func_ea) or idc.get_name(func_ea),
            "size": hex(func.end_ea - func.start_ea),
            "segment": ida_segment.get_segm_name(seg) if seg else "",
            "is_thunk": bool(idc.get_func_flags(func_ea) & ida_funcs.FUNC_THUNK),
        }
    )

    for insn_ea in idautils.FuncItems(func_ea):
        if not idc.print_insn_mnem(insn_ea).lower().startswith("call"):
            continue
        for target_ea in idautils.CodeRefsFrom(insn_ea, 0):
            callee = ida_funcs.get_func(target_ea)
            if not callee:
                continue
            edge = (func_ea, callee.start_ea)
            if edge in seen_edges:
                continue
            seen_edges.add(edge)
            payload["edges"].append({"from": hex(func_ea), "to": hex(callee.start_ea)})

print(json.dumps(payload, sort_keys=True))
""".strip()


class REStageValidationError(BaseModel):
    """Structured validation error for stage-1 RE output."""

    type: str
    message: str
    addr: str | None = None
    name: str | None = None


class REStageValidationResult(BaseModel):
    """Validation result for a candidate stage-1 readability report."""

    ok: bool
    errors: list[REStageValidationError] = Field(default_factory=list)
    summary: str


def _addr_key(addr: str) -> int:
    return int(addr, 16)


def _sanitize_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_") or "function"


def classify_function(function_data: dict[str, Any]) -> tuple[str | None, str | None]:
    """Classify a function for inclusion or exclusion in exported RE artifacts."""
    segment = str(function_data.get("segment", ""))
    name = str(function_data.get("name", ""))

    if segment == "extern":
        return "external", "segment == extern"
    if bool(function_data.get("is_thunk")):
        return "thunk", "FUNC_THUNK"
    if segment in PLT_SEGMENTS:
        return "thunk", f"segment == {segment}"
    if segment != ".text":
        return "other", f"segment == {segment}"
    if name in RUNTIME_HELPER_NAMES:
        return "other", "known runtime/startup scaffolding"
    return None, None


def _build_direct_internal_edges(
    raw_edges: list[dict[str, str]], included_addrs: set[str]
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    outgoing: dict[str, set[str]] = {addr: set() for addr in included_addrs}
    incoming: dict[str, set[str]] = {addr: set() for addr in included_addrs}

    for edge in raw_edges:
        caller = edge["from"]
        callee = edge["to"]
        if caller not in included_addrs or callee not in included_addrs:
            continue
        if caller == callee:
            continue
        outgoing[caller].add(callee)
        incoming[callee].add(caller)

    return outgoing, incoming


def _bfs_reachable_order(entrypoint_addr: str, outgoing: dict[str, set[str]]) -> list[str]:
    visited: set[str] = set()
    queue: deque[str] = deque([entrypoint_addr])
    order: list[str] = []

    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        order.append(current)
        for neighbor in sorted(outgoing.get(current, set()), key=_addr_key):
            if neighbor not in visited:
                queue.append(neighbor)

    return order


def build_callgraph_payload(
    *,
    entrypoint_name: str,
    entrypoint_addr: str,
    included_functions: dict[str, dict[str, Any]],
    export_details: dict[str, dict[str, Any]],
    raw_edges: list[dict[str, str]],
) -> dict[str, Any]:
    """Build the canonical callgraph JSON payload from filtered internal functions."""
    included_addrs = set(included_functions)
    outgoing, incoming = _build_direct_internal_edges(raw_edges, included_addrs)
    reachable_order = _bfs_reachable_order(entrypoint_addr, outgoing)
    reachable_set = set(reachable_order)
    unreachable = sorted(included_addrs - reachable_set, key=_addr_key)
    ordered_addrs = reachable_order + unreachable

    nodes: list[dict[str, Any]] = []
    for addr in ordered_addrs:
        detail = export_details[addr]
        function_data = included_functions[addr]
        filename = f"{_sanitize_filename(detail['name'])}__{addr}.c"
        nodes.append(
            {
                "addr": addr,
                "name": detail["name"],
                "prototype": detail.get("prototype", ""),
                "size": detail.get("size", function_data.get("size", "")),
                "reachable_from_main": addr in reachable_set,
                "decompilation_path": f"{DECOMPILATION_DIRNAME}/{filename}",
                "callers": [
                    {"addr": caller, "name": export_details[caller]["name"]}
                    for caller in sorted(incoming.get(addr, set()), key=_addr_key)
                ],
                "callees": [
                    {"addr": callee, "name": export_details[callee]["name"]}
                    for callee in sorted(outgoing.get(addr, set()), key=_addr_key)
                ],
            }
        )

    return {
        "entrypoint": {
            "name": entrypoint_name,
            "addr": entrypoint_addr,
        },
        "nodes": nodes,
    }


def build_manifest_payload(
    *,
    report: "ReadabilityImprovementReport",
    resolved_entrypoint: dict[str, str],
    total_functions_seen: int,
    included_internal_functions: int,
    reachable_from_main: int,
    excluded_functions: list[dict[str, str]],
) -> dict[str, Any]:
    """Build the canonical RE manifest JSON payload."""
    excluded_counts = {
        "external": 0,
        "thunk": 0,
        "other": 0,
    }
    for item in excluded_functions:
        excluded_counts[item["classification"]] += 1

    return {
        "binary_path": report.binary_path,
        "entrypoint": resolved_entrypoint,
        "stage1_result": {
            "summary": report.summary,
            "changes": report.changes,
            "declared_types": report.declared_types,
            "renamed_functions": report.renamed_functions,
            "renamed_globals": report.renamed_globals,
            "status": report.status,
            "errors": report.errors,
            "warnings": report.warnings,
        },
        "artifacts": {
            "callgraph_user_defined": CALLGRAPH_FILENAME,
            "decompilation_dir": DECOMPILATION_DIRNAME,
            "function_semantics": FUNCTION_SEMANTICS_FILENAME,
        },
        "stats": {
            "total_functions_seen": total_functions_seen,
            "included_internal_functions": included_internal_functions,
            "reachable_from_main": reachable_from_main,
            "unreachable_internal_functions": included_internal_functions
            - reachable_from_main,
            "excluded_external": excluded_counts["external"],
            "excluded_thunk": excluded_counts["thunk"],
            "excluded_other": excluded_counts["other"],
        },
        "excluded_functions": excluded_functions,
    }


async def _load_function_graph(server: "MCPServer") -> dict[str, Any]:
    py_eval_result = await call_ida_tool_json(server, "py_eval", {"code": FUNCTION_GRAPH_SCRIPT})
    stderr = py_eval_result.get("stderr")
    if stderr:
        raise RuntimeError(f"IDA py_eval failed while building function graph: {stderr}")

    stdout = py_eval_result.get("stdout", "").strip()
    if not stdout:
        raise RuntimeError("IDA py_eval returned no function-graph payload.")

    return json.loads(stdout)


async def _load_export_details(
    server: "MCPServer", included_functions: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    addrs = ",".join(sorted(included_functions, key=_addr_key))
    exported = await call_ida_tool_json(server, "export_funcs", {"addrs": addrs, "format": "json"})
    details: dict[str, dict[str, Any]] = {}
    for function_data in exported.get("functions", []):
        details[str(function_data["addr"])] = function_data
    return details


def _collect_function_sets(
    function_graph: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, str]]]:
    all_functions = sorted(function_graph["functions"], key=lambda item: _addr_key(item["addr"]))

    included_functions: dict[str, dict[str, Any]] = {}
    excluded_functions: list[dict[str, str]] = []
    for function_data in all_functions:
        classification, reason = classify_function(function_data)
        if classification is None:
            included_functions[function_data["addr"]] = function_data
            continue
        excluded_functions.append(
            {
                "addr": function_data["addr"],
                "name": function_data["name"],
                "segment": function_data["segment"],
                "classification": classification,
                "reason": reason or "",
            }
        )

    return all_functions, included_functions, excluded_functions


def _resolve_analysis_entrypoint(
    entrypoint: "AnalysisEntrypoint",
    included_functions: dict[str, dict[str, Any]],
    excluded_functions: list[dict[str, str]],
) -> dict[str, str]:
    reported_addr = entrypoint.addr.strip().lower()
    reported_name = entrypoint.name.strip()

    included_match = included_functions.get(reported_addr)
    if included_match:
        actual_name = str(included_match["name"])
        if reported_name and reported_name != actual_name:
            raise RuntimeError(
                "Reported analysis entrypoint is inconsistent with IDA state: "
                f"addr {reported_addr} resolves to '{actual_name}', but stage 1 reported "
                f"name '{reported_name}'."
            )
        return {"name": actual_name, "addr": reported_addr}

    excluded_by_addr = next(
        (item for item in excluded_functions if item["addr"].lower() == reported_addr),
        None,
    )
    if excluded_by_addr:
        raise RuntimeError(
            "Reported analysis entrypoint was excluded from the filtered internal function set: "
            f"{reported_addr} ('{excluded_by_addr['name']}') classified as "
            f"{excluded_by_addr['classification']}. Stage 1 should report the primary "
            "user-defined analysis root, usually 'main', not a raw process entry like '_start'."
        )

    included_by_name = next(
        (
            {"name": str(function_data["name"]), "addr": addr}
            for addr, function_data in included_functions.items()
            if str(function_data["name"]) == reported_name
        ),
        None,
    )
    if included_by_name:
        raise RuntimeError(
            "Reported analysis entrypoint address does not match the filtered internal function "
            f"set: stage 1 reported '{reported_name}' at {reported_addr}, but IDA resolved "
            f"'{reported_name}' to {included_by_name['addr']}."
        )

    raise RuntimeError(
        "Reported analysis entrypoint was not found in the filtered internal function set: "
        f"name='{reported_name}', addr='{reported_addr}'."
    )


def _validate_analysis_entrypoint(
    entrypoint: "AnalysisEntrypoint",
    included_functions: dict[str, dict[str, Any]],
    excluded_functions: list[dict[str, str]],
) -> tuple[dict[str, str] | None, list[REStageValidationError]]:
    try:
        return (
            _resolve_analysis_entrypoint(entrypoint, included_functions, excluded_functions),
            [],
        )
    except RuntimeError as exc:
        reported_addr = entrypoint.addr.strip().lower() or None
        reported_name = entrypoint.name.strip() or None
        return (
            None,
            [
                REStageValidationError(
                    type="invalid_entrypoint",
                    message=str(exc),
                    addr=reported_addr,
                    name=reported_name,
                )
            ],
        )


def _build_function_semantics_payload(
    report: "ReadabilityImprovementReport",
    included_functions: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    semantics_by_addr = {entry.addr.strip().lower(): entry for entry in report.function_semantics}
    included_addrs = set(included_functions)

    missing = sorted(included_addrs - set(semantics_by_addr), key=_addr_key)
    extra = sorted(set(semantics_by_addr) - included_addrs, key=_addr_key)
    if missing or extra:
        problems: list[str] = []
        if missing:
            problems.append(f"missing entries for {', '.join(missing)}")
        if extra:
            problems.append(f"unexpected entries for {', '.join(extra)}")
        raise RuntimeError(
            "Stage-1 function semantics coverage does not match the filtered internal function set: "
            + "; ".join(problems)
        )

    functions: list[dict[str, Any]] = []
    for addr in sorted(included_addrs, key=_addr_key):
        semantic = semantics_by_addr[addr]
        function_data = included_functions[addr]
        name = semantic.name.strip()
        purpose = semantic.purpose.strip()
        if not addr or not name or not purpose:
            raise RuntimeError(
                f"Function semantics entry for {addr} must have non-empty addr, name, and purpose."
            )
        actual_name = str(function_data["name"])
        if name != actual_name:
            raise RuntimeError(
                "Stage-1 function semantics name does not match the filtered internal function set: "
                f"addr {addr} resolved to '{actual_name}', but semantics reported '{name}'."
            )
        functions.append(
            {
                "addr": addr,
                "name": name,
                "purpose": purpose,
                "meaningful_inputs": semantic.meaningful_inputs,
                "shared_state_touched": semantic.shared_state_touched,
                "key_side_effects": semantic.key_side_effects,
            }
        )

    return {"functions": functions}


def _validate_function_semantics(
    report: "ReadabilityImprovementReport",
    included_functions: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[REStageValidationError]]:
    semantics_by_addr = {entry.addr.strip().lower(): entry for entry in report.function_semantics}
    included_addrs = set(included_functions)
    errors: list[REStageValidationError] = []

    for addr in sorted(included_addrs - set(semantics_by_addr), key=_addr_key):
        function_data = included_functions[addr]
        errors.append(
            REStageValidationError(
                type="missing_function_semantics",
                message="Missing function semantics entry for filtered internal function.",
                addr=addr,
                name=str(function_data["name"]),
            )
        )

    for addr in sorted(set(semantics_by_addr) - included_addrs, key=_addr_key):
        semantic = semantics_by_addr[addr]
        errors.append(
            REStageValidationError(
                type="unexpected_function_semantics",
                message="Function semantics entry does not belong to the filtered internal function set.",
                addr=addr,
                name=semantic.name.strip() or None,
            )
        )

    for addr in sorted(included_addrs & set(semantics_by_addr), key=_addr_key):
        semantic = semantics_by_addr[addr]
        actual_name = str(included_functions[addr]["name"])
        name = semantic.name.strip()
        purpose = semantic.purpose.strip()
        if not name:
            errors.append(
                REStageValidationError(
                    type="empty_function_semantics_name",
                    message="Function semantics entry must have a non-empty name.",
                    addr=addr,
                    name=actual_name,
                )
            )
        if not purpose:
            errors.append(
                REStageValidationError(
                    type="empty_function_semantics_purpose",
                    message="Function semantics entry must have a non-empty purpose.",
                    addr=addr,
                    name=actual_name,
                )
            )
        if name and name != actual_name:
            errors.append(
                REStageValidationError(
                    type="mismatched_function_semantics_name",
                    message=(
                        "Function semantics entry name does not match the filtered internal "
                        f"function set. IDA resolved {addr} to '{actual_name}', but semantics "
                        f"reported '{name}'."
                    ),
                    addr=addr,
                    name=name,
                )
            )

    if errors:
        return None, errors

    return _build_function_semantics_payload(report, included_functions), []


async def validate_re_stage_output(
    report: "ReadabilityImprovementReport",
    *,
    ida_mcp_server: "MCPServer | None" = None,
) -> REStageValidationResult:
    """Dry-run validate a candidate stage-1 report against the current IDA state."""
    server = ida_mcp_server or create_ida_mcp_server()
    if server is None:
        return REStageValidationResult(
            ok=False,
            errors=[
                REStageValidationError(
                    type="ida_mcp_not_configured",
                    message="IDA MCP server is not configured; cannot validate stage-1 output.",
                )
            ],
            summary="Validation failed: IDA MCP server is not configured.",
        )

    cleanup_server = ida_mcp_server is None
    try:
        function_graph = await _load_function_graph(server)
        _, included_functions, excluded_functions = _collect_function_sets(function_graph)
        _, entrypoint_errors = _validate_analysis_entrypoint(
            report.entrypoint,
            included_functions,
            excluded_functions,
        )
        _, semantics_errors = _validate_function_semantics(report, included_functions)
        errors = entrypoint_errors + semantics_errors
        if errors:
            return REStageValidationResult(
                ok=False,
                errors=errors,
                summary=f"Validation failed with {len(errors)} error(s).",
            )
        return REStageValidationResult(
            ok=True,
            errors=[],
            summary="Validation passed.",
        )
    finally:
        if cleanup_server:
            await server.cleanup()


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def _write_decompilation_files(
    decompilation_dir: Path, export_details: dict[str, dict[str, Any]]
) -> None:
    for addr, detail in export_details.items():
        filename = f"{_sanitize_filename(detail['name'])}__{addr}.c"
        (decompilation_dir / filename).write_text(detail.get("code", ""), encoding="utf-8")


async def export_re_artifacts(
    report: "ReadabilityImprovementReport",
    *,
    artifact_root: Path | None = None,
    ida_mcp_server: "MCPServer | None" = None,
) -> Path:
    """Export deterministic RE artifacts for a successful readability pass."""
    if report.status != "success":
        raise ValueError("RE artifacts are only exported when stage 1 succeeds.")

    artifact_root = artifact_root or Path.cwd() / PWN_AGENT_DIRNAME / RE_STAGE_DIRNAME
    decompilation_dir = artifact_root / DECOMPILATION_DIRNAME
    artifact_root.mkdir(parents=True, exist_ok=True)
    decompilation_dir.mkdir(parents=True, exist_ok=True)

    server = ida_mcp_server or create_ida_mcp_server()
    if server is None:
        raise RuntimeError("IDA MCP server is not configured; cannot export RE artifacts.")

    cleanup_server = ida_mcp_server is None
    try:
        function_graph = await _load_function_graph(server)
        all_functions, included_functions, excluded_functions = _collect_function_sets(
            function_graph
        )

        resolved_entrypoint, entrypoint_errors = _validate_analysis_entrypoint(
            report.entrypoint,
            included_functions,
            excluded_functions,
        )
        function_semantics_payload, semantics_errors = _validate_function_semantics(
            report,
            included_functions,
        )
        errors = entrypoint_errors + semantics_errors
        if errors:
            raise RuntimeError("; ".join(error.message for error in errors))

        export_details = await _load_export_details(server, included_functions)
        callgraph_payload = build_callgraph_payload(
            entrypoint_name=resolved_entrypoint["name"],  # type: ignore[index]
            entrypoint_addr=resolved_entrypoint["addr"],  # type: ignore[index]
            included_functions=included_functions,
            export_details=export_details,
            raw_edges=function_graph["edges"],
        )
        reachable_from_main = sum(
            1 for node in callgraph_payload["nodes"] if node["reachable_from_main"]
        )
        manifest_payload = build_manifest_payload(
            report=report,
            resolved_entrypoint=resolved_entrypoint,  # type: ignore[arg-type]
            total_functions_seen=len(all_functions),
            included_internal_functions=len(included_functions),
            reachable_from_main=reachable_from_main,
            excluded_functions=excluded_functions,
        )

        _write_decompilation_files(decompilation_dir, export_details)
        _write_json(artifact_root / CALLGRAPH_FILENAME, callgraph_payload)
        _write_json(artifact_root / FUNCTION_SEMANTICS_FILENAME, function_semantics_payload)
        _write_json(artifact_root / MANIFEST_FILENAME, manifest_payload)
        return (artifact_root / MANIFEST_FILENAME).resolve()
    finally:
        if cleanup_server:
            await server.cleanup()
