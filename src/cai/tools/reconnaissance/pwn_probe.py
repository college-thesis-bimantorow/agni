"""Lean probe tools for Stage 3 pwn workflows."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import time
from pathlib import Path

from cai.sdk.agents import function_tool
from cai.tools.common import (
    ACTIVE_SESSIONS,
    _resolve_session_id,
    create_shell_session,
    get_session_output,
    terminate_session,
)


def _json_status(status: str, **payload: object) -> str:
    return json.dumps({"status": status, **payload})


def _clean_session_output(output: str) -> str:
    lines = output.splitlines(keepends=True)
    cleaned_lines = [line for line in lines if not line.startswith("[Session ")]
    return "".join(cleaned_lines)


@function_tool(name_override="probe_start")
async def probe_start(
    binary_path: str,
    argv: list[str] | None = None,
    startup_timeout_ms: int = 1000,
) -> str:
    """Launch the target binary in a persistent interactive probe session."""
    argv = argv or []
    target = Path(binary_path).expanduser()
    if not target.exists():
        return _json_status("error", error=f"Binary not found: {target}")
    if not target.is_file():
        return _json_status("error", error=f"Binary path is not a file: {target}")

    argv_quoted = " ".join(shlex.quote(arg) for arg in argv)
    exec_target = shlex.quote(str(target.resolve()))
    command = f"cd {shlex.quote(str(target.parent.resolve()))} && exec {exec_target}"
    if argv_quoted:
        command = f"{command} {argv_quoted}"
    session_id = create_shell_session(command)
    if session_id.startswith("Failed to start session:"):
        return _json_status("error", error=session_id)

    session = ACTIVE_SESSIONS.get(session_id)
    friendly_id = getattr(session, "friendly_id", None) if session else session_id
    wait_seconds = max(0.0, min(startup_timeout_ms, 10000) / 1000.0)
    if wait_seconds:
        await asyncio.sleep(wait_seconds)

    initial_output = _clean_session_output(get_session_output(session_id, clear=True))
    return _json_status("success", session_id=friendly_id, initial_output=initial_output)


@function_tool(name_override="probe_send")
async def probe_send(
    session_id: str,
    data: str,
    encoding: str = "text",
    append_newline: bool = False,
) -> str:
    """Send data to a running probe session."""
    resolved_session_id = _resolve_session_id(session_id)
    if not resolved_session_id or resolved_session_id not in ACTIVE_SESSIONS:
        return _json_status("error", error=f"Probe session not found: {session_id}")

    session = ACTIVE_SESSIONS[resolved_session_id]
    if session.master is None:
        return _json_status("error", error=f"Probe session has no writable PTY: {session_id}")

    try:
        if encoding == "text":
            payload = data.encode("utf-8")
        elif encoding == "hex":
            normalized = data.replace(" ", "").replace("\n", "")
            payload = bytes.fromhex(normalized)
        else:
            return _json_status("error", error=f"Unsupported encoding: {encoding}")
    except ValueError as exc:
        return _json_status("error", error=f"Invalid {encoding} payload: {exc}")

    if append_newline:
        payload += b"\n"

    bytes_sent = os.write(session.master, payload)
    session.last_activity = time.time()
    return _json_status("success", bytes_sent=bytes_sent)


@function_tool(name_override="probe_recv")
async def probe_recv(
    session_id: str,
    timeout_ms: int = 1000,
    max_bytes: int = 8192,
) -> str:
    """Receive newly emitted output from a running probe session."""
    resolved_session_id = _resolve_session_id(session_id)
    if not resolved_session_id or resolved_session_id not in ACTIVE_SESSIONS:
        return _json_status("error", error=f"Probe session not found: {session_id}")

    deadline = time.time() + max(0.0, timeout_ms / 1000.0)
    output = ""
    while time.time() <= deadline:
        output = get_session_output(resolved_session_id, clear=True)
        if output:
            break
        await asyncio.sleep(0.05)

    normalized = _clean_session_output(output)
    if max_bytes > 0:
        normalized = normalized[:max_bytes]
    return _json_status("success", output=normalized)


@function_tool(name_override="probe_stop")
async def probe_stop(session_id: str) -> str:
    """Terminate a running probe session."""
    result = terminate_session(session_id)
    if "not found" in result.lower():
        return _json_status("error", error=result)
    return _json_status("success")
