"""Lean probe tools for Stage 3 pwn workflows."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import signal
import time
from pathlib import Path
from typing import Literal

from cai.sdk.agents import function_tool
from cai.tools.common import (
    ACTIVE_SESSIONS,
    create_shell_session,
    terminate_session,
)

POLL_INTERVAL_SECONDS = 0.05
IDLE_SETTLE_SECONDS = 0.2

_ACTIVE_PROBE_SESSION_ID: str | None = None


def _json_status(status: str, **payload: object) -> str:
    return json.dumps({"status": status, **payload})


def terminate_active_probe_session() -> None:
    """Best-effort cleanup for the single active Stage 3 probe session."""
    global _ACTIVE_PROBE_SESSION_ID
    if _ACTIVE_PROBE_SESSION_ID is None:
        return

    try:
        if _ACTIVE_PROBE_SESSION_ID in ACTIVE_SESSIONS:
            terminate_session(_ACTIVE_PROBE_SESSION_ID)
    finally:
        _ACTIVE_PROBE_SESSION_ID = None


def _get_active_probe_session():
    global _ACTIVE_PROBE_SESSION_ID
    if _ACTIVE_PROBE_SESSION_ID is None:
        return None

    session = ACTIVE_SESSIONS.get(_ACTIVE_PROBE_SESSION_ID)
    if session is None:
        _ACTIVE_PROBE_SESSION_ID = None
    return session


def _get_probe_exit_code(session) -> int | None:
    process = getattr(session, "process", None)
    if process is None:
        raise RuntimeError("Probe session has no subprocess to poll.")
    return process.poll()


def _derive_crash_signal(exit_code: int | None) -> str | None:
    if exit_code is None or exit_code >= 0:
        return None

    try:
        return signal.Signals(abs(exit_code)).name
    except ValueError:
        return None


async def _collect_probe_output(session_id: str, timeout_ms: int) -> tuple[str, bool]:
    budget_seconds = max(0.0, timeout_ms / 1000.0)
    deadline = time.monotonic() + budget_seconds
    output_parts: list[str] = []
    first_output_seen = False
    last_output_at: float | None = None

    while True:
        session = ACTIVE_SESSIONS.get(session_id)
        if session is None:
            break

        chunk = session.get_exact_output(clear=True)
        now = time.monotonic()
        if chunk:
            output_parts.append(chunk)
            first_output_seen = True
            last_output_at = now

        exit_code = _get_probe_exit_code(session)
        if exit_code is not None:
            break

        if first_output_seen and last_output_at is not None:
            if now - last_output_at >= IDLE_SETTLE_SECONDS:
                break

        remaining = deadline - now
        if remaining <= 0:
            return "".join(output_parts), True

        await asyncio.sleep(min(POLL_INTERVAL_SECONDS, remaining))

    return "".join(output_parts), False


def _encode_probe_input(data: str, encoding: str) -> bytes:
    if encoding == "text":
        return data.encode("utf-8")
    if encoding == "hex":
        normalized = "".join(data.split())
        return bytes.fromhex(normalized)
    raise ValueError(f"Unsupported encoding: {encoding}")


@function_tool(name_override="probe_start")
async def probe_start(
    binary_path: str,
    argv: list[str] | None = None,
    startup_timeout_ms: int = 1000,
) -> str:
    """Launch the target binary in the one active persistent probe session."""
    argv = argv or []
    target = Path(binary_path).expanduser()
    if not target.exists():
        return _json_status("error", error=f"Binary not found: {target}")
    if not target.is_file():
        return _json_status("error", error=f"Binary path is not a file: {target}")

    terminate_active_probe_session()

    argv_quoted = " ".join(shlex.quote(arg) for arg in argv)
    exec_target = shlex.quote(str(target.resolve()))
    command = f"cd {shlex.quote(str(target.parent.resolve()))} && exec {exec_target}"
    if argv_quoted:
        command = f"{command} {argv_quoted}"

    session_id = create_shell_session(command, emit_session_events=False)
    if session_id.startswith("Failed to start session:"):
        return _json_status("error", error=session_id)

    global _ACTIVE_PROBE_SESSION_ID
    _ACTIVE_PROBE_SESSION_ID = session_id

    initial_output, _ = await _collect_probe_output(session_id, startup_timeout_ms)
    return _json_status("success", initial_output=initial_output)


@function_tool(name_override="probe_interact")
async def probe_interact(
    data: str | None = None,
    encoding: Literal["text", "hex"] = "text",
    append_newline: bool = False,
    timeout_ms: int = 1000,
) -> str:
    """Interact with the active probe session and return exact new output plus lifecycle state."""
    session = _get_active_probe_session()
    if session is None:
        return _json_status("error", error="No active probe session. Call probe_start first.")

    should_send = data is not None and data != ""
    if should_send:
        if session.master is None:
            return _json_status("error", error="Active probe session has no writable PTY.")
        if _get_probe_exit_code(session) is not None:
            return _json_status("error", error="Active probe session is no longer running.")

        try:
            payload = _encode_probe_input(data, encoding)
        except ValueError as exc:
            return _json_status("error", error=str(exc))

        if append_newline:
            payload += b"\n"

        try:
            os.write(session.master, payload)
        except OSError as exc:
            return _json_status("error", error=f"Failed to write to active probe session: {exc}")

        session.last_activity = time.time()

    output, timed_out = await _collect_probe_output(session.session_id, timeout_ms)

    refreshed_session = _get_active_probe_session()
    if refreshed_session is None:
        return _json_status("error", error="Active probe session disappeared during interaction.")

    try:
        exit_code = _get_probe_exit_code(refreshed_session)
    except RuntimeError as exc:
        return _json_status("error", error=str(exc))

    return _json_status(
        "success",
        output=output,
        alive=exit_code is None,
        timed_out=timed_out,
        exit_code=exit_code,
        crash_signal=_derive_crash_signal(exit_code),
    )
