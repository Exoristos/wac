"""Action 1: Reversible Windows service startup mode management."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from win_doctor_mcp.collectors.services import read_service_dll
from win_doctor_mcp.platform.file_version import extract_executable_path, get_file_version_info
from win_doctor_mcp.platform.powershell import (
    PowerShellError,
    ps_single_quote,
    run_powershell,
    run_powershell_json_object,
)
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety import guardrails
from win_doctor_mcp.safety.journal import append_change, remove_change
from win_doctor_mcp.schemas import ManualCommands, make_error_response, make_success_response

_VALID_TARGET_MODES = {"Manual", "Disabled", "Automatic"}
_CIM_TO_SET_SERVICE = {
    "auto": "Automatic",
    "automatic": "Automatic",
    "manual": "Manual",
    "disabled": "Disabled",
}


def build_service_manual_commands(
    service_name: str,
    target_mode: str,
    prev_start_mode: str,
    prev_delayed: bool,
) -> ManualCommands:
    """Build exact PowerShell apply and rollback commands for a Windows service."""
    q_name = ps_single_quote(service_name)
    apply_cmd = f"Set-Service -Name {q_name} -StartupType {target_mode}"
    prev_ps = _CIM_TO_SET_SERVICE.get(prev_start_mode.lower(), "Manual")
    rollback_cmd = f"Set-Service -Name {q_name} -StartupType {prev_ps}"
    if prev_ps == "Automatic" and prev_delayed:
        rollback_cmd += f"; sc.exe config {q_name} start= delayed-auto"
    return ManualCommands(apply=apply_cmd, rollback=rollback_cmd)


def apply_service_startup_mode(
    service_name: str,
    startup_type: str,
    *,
    delayed_auto: bool = False,
) -> None:
    """Apply Set-Service startup mode (and optional delayed-auto via sc.exe)."""
    q_name = ps_single_quote(service_name)
    script = f"Set-Service -Name {q_name} -StartupType {startup_type}"
    if startup_type == "Automatic" and delayed_auto:
        script += f"\nsc.exe config {q_name} start= delayed-auto | Out-Null"
    run_powershell(script, timeout=15.0)


def set_service_startup(
    service_name: str,
    target_mode: Literal["Manual", "Disabled", "Automatic"] = "Manual",
    dry_run: bool = True,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Safely switch a non-Microsoft Windows service startup mode with full rollback."""
    tool_name = "set_service_startup"
    elevated = is_elevated()
    clean_name = (service_name or "").strip()

    if not clean_name:
        return make_error_response(
            tool=tool_name,
            error="service_name cannot be empty.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if target_mode not in _VALID_TARGET_MODES:
        return make_error_response(
            tool=tool_name,
            error=f"Invalid target_mode '{target_mode}'.",
            hint="Use 'Manual', 'Disabled', or 'Automatic'.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    pre_guard = guardrails.check_service(clean_name)
    if not pre_guard.allowed:
        return make_error_response(
            tool=tool_name,
            error=pre_guard.reason or "Blocked by safety guardrail.",
            hint="Critical Windows and Microsoft services cannot be modified.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            blocked_by_guardrail=True,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Service startup changes are only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    q_name = ps_single_quote(clean_name)
    query_script = (
        f'Get-CimInstance Win32_Service -Filter "Name={q_name}" | '
        "Select-Object Name, DisplayName, State, StartMode, PathName, DelayedAutoStart | "
        "ConvertTo-Json -Depth 2 -Compress"
    )
    try:
        svc = run_powershell_json_object(query_script, timeout=15.0)
    except PowerShellError as exc:
        return make_error_response(
            tool=tool_name,
            error=exc.message,
            hint=exc.hint,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if svc is None:
        return make_error_response(
            tool=tool_name,
            error=f"Windows service '{clean_name}' was not found.",
            hint="Verify the exact service Name using get_third_party_services.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    actual_name = str(svc.get("Name") or clean_name)
    prev_start_mode = str(svc.get("StartMode") or "Manual")
    prev_delayed = bool(svc.get("DelayedAutoStart") or False)
    path_name = svc.get("PathName")
    exe_path = extract_executable_path(str(path_name) if path_name else None)
    inspect_path = exe_path
    if exe_path and os.path.basename(exe_path).lower() == "svchost.exe":
        svc_dll = read_service_dll(actual_name)
        if svc_dll:
            inspect_path = svc_dll

    company = get_file_version_info(inspect_path).company_name if inspect_path else None
    guard = guardrails.check_service(actual_name, executable_path=inspect_path, company=company)
    if not guard.allowed:
        return make_error_response(
            tool=tool_name,
            error=guard.reason or "Blocked by safety guardrail.",
            hint="Microsoft and core Windows system services cannot be modified.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            blocked_by_guardrail=True,
        )

    manual_cmds = build_service_manual_commands(
        actual_name, target_mode, prev_start_mode, prev_delayed
    )

    if dry_run:
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "applied": False,
                "target": {"service_name": actual_name, "display_name": svc.get("DisplayName")},
                "current_state": {
                    "state": svc.get("State"),
                    "start_mode": prev_start_mode,
                    "delayed_auto_start": prev_delayed,
                },
                "planned_state": {"start_mode": target_mode},
                "requires_elevation": not elevated,
                "manual_commands": manual_cmds.model_dump(),
                "note": (
                    "Call again with dry_run=false after user confirmation to apply "
                    "and log to rollback journal."
                ),
            },
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if not elevated:
        return make_error_response(
            tool=tool_name,
            error=(
                f"Administrator privileges are required to change service startup mode "
                f"for '{actual_name}'."
            ),
            hint=(
                "Run these commands in an elevated PowerShell window, or launch your "
                "MCP client as Administrator."
            ),
            is_elevated=False,
            actions_enabled=actions_enabled,
            requires_elevation=True,
            blocked_by_guardrail=False,
            manual_commands=manual_cmds,
        )

    entry = append_change(
        action_type=tool_name,
        target={"service_name": actual_name},
        previous_state={
            "start_mode": prev_start_mode,
            "delayed_auto_start": prev_delayed,
        },
        new_state={"start_mode": target_mode},
        storage_dir=storage_dir,
    )
    try:
        apply_service_startup_mode(actual_name, target_mode)
    except PowerShellError as exc:
        remove_change(entry["change_id"], storage_dir=storage_dir)
        return make_error_response(
            tool=tool_name,
            error=exc.message,
            hint=exc.hint,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            manual_commands=manual_cmds,
        )

    return make_success_response(
        tool=tool_name,
        data={
            "dry_run": False,
            "applied": True,
            "change_id": entry["change_id"],
            "target": {"service_name": actual_name},
            "previous_state": entry["previous_state"],
            "new_state": entry["new_state"],
            "manual_commands": manual_cmds.model_dump(),
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
