"""Action 3: Reversible Scheduled Task enable/disable management."""

from __future__ import annotations

from pathlib import Path
from typing import Any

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

_ACCESS_DENIED_MARKERS = (
    "access is denied",
    "accessdenied",
    "permissiondenied",
    "unauthorizedaccess",
    "0x80070005",
    "erişim engellendi",
    "yetki",
)


def is_access_denied_error(message: str) -> bool:
    """Return True if a PowerShell/Win32 error indicates missing Administrator permissions."""
    low = (message or "").lower()
    return any(marker in low for marker in _ACCESS_DENIED_MARKERS)


def normalize_task_path(task_path: str) -> str:
    """Normalize a Scheduled Task folder path to start and end with '\\'."""
    norm = (task_path or "\\").strip().replace("/", "\\")
    if not norm.startswith("\\"):
        norm = "\\" + norm
    if not norm.endswith("\\"):
        norm = norm + "\\"
    return norm


def build_task_manual_commands(
    task_path: str,
    task_name: str,
    enabled: bool,
    was_disabled: bool,
) -> ManualCommands:
    """Build exact PowerShell apply and rollback commands for a Scheduled Task."""
    qp = ps_single_quote(task_path)
    qn = ps_single_quote(task_name)
    apply_verb = "Enable-ScheduledTask" if enabled else "Disable-ScheduledTask"
    rollback_verb = "Disable-ScheduledTask" if was_disabled else "Enable-ScheduledTask"
    return ManualCommands(
        apply=f"{apply_verb} -TaskPath {qp} -TaskName {qn}",
        rollback=f"{rollback_verb} -TaskPath {qp} -TaskName {qn}",
    )


def apply_scheduled_task_enabled(task_path: str, task_name: str, enabled: bool) -> None:
    """Enable or disable a Windows Scheduled Task via PowerShell."""
    qp = ps_single_quote(task_path)
    qn = ps_single_quote(task_name)
    verb = "Enable-ScheduledTask" if enabled else "Disable-ScheduledTask"
    run_powershell(f"{verb} -TaskPath {qp} -TaskName {qn} | Out-Null", timeout=15.0)


def set_scheduled_task_enabled(
    task_path: str,
    task_name: str,
    enabled: bool = False,
    dry_run: bool = True,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Enable or disable a non-Microsoft Scheduled Task with rollback tracking."""
    tool_name = "set_scheduled_task_enabled"
    elevated = is_elevated()
    clean_name = (task_name or "").strip()
    norm_path = normalize_task_path(task_path)

    if not clean_name:
        return make_error_response(
            tool=tool_name,
            error="task_name cannot be empty.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    pre_guard = guardrails.check_scheduled_task(norm_path, clean_name)
    if not pre_guard.allowed:
        return make_error_response(
            tool=tool_name,
            error=pre_guard.reason or "Blocked by safety guardrail.",
            hint="Tasks under \\Microsoft\\* cannot be modified.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            blocked_by_guardrail=True,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Scheduled task changes are only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    qp = ps_single_quote(norm_path)
    qn = ps_single_quote(clean_name)
    query_script = (
        f"Get-ScheduledTask -TaskPath {qp} -TaskName {qn} | "
        "ForEach-Object { [PSCustomObject]@{ "
        "TaskName = $_.TaskName; TaskPath = $_.TaskPath; "
        "State = $_.State.ToString(); Author = $_.Author } } | "
        "ConvertTo-Json -Depth 2 -Compress"
    )
    try:
        task_obj = run_powershell_json_object(query_script, timeout=15.0)
    except PowerShellError as exc:
        return make_error_response(
            tool=tool_name,
            error=exc.message,
            hint=exc.hint,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if task_obj is None:
        return make_error_response(
            tool=tool_name,
            error=f"Scheduled task '{norm_path}{clean_name}' was not found.",
            hint=(
                "Use get_scheduled_tasks(include_disabled=True) to verify task_path and task_name."
            ),
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    actual_path = str(task_obj.get("TaskPath") or norm_path)
    actual_name = str(task_obj.get("TaskName") or clean_name)
    prev_state_str = str(task_obj.get("State") or "Ready")
    author = str(task_obj.get("Author")).strip() if task_obj.get("Author") else None

    guard = guardrails.check_scheduled_task(actual_path, actual_name, author=author)
    if not guard.allowed:
        return make_error_response(
            tool=tool_name,
            error=guard.reason or "Blocked by safety guardrail.",
            hint="Microsoft-authored scheduled tasks cannot be modified.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            blocked_by_guardrail=True,
        )

    was_disabled = prev_state_str.lower() == "disabled"
    manual_cmds = build_task_manual_commands(actual_path, actual_name, enabled, was_disabled)
    planned_state_str = "Ready" if enabled else "Disabled"

    if dry_run:
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "applied": False,
                "target": {"task_path": actual_path, "task_name": actual_name},
                "current_state": {"state": prev_state_str, "enabled": not was_disabled},
                "planned_state": {"state": planned_state_str, "enabled": enabled},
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

    entry = append_change(
        action_type=tool_name,
        target={"task_path": actual_path, "task_name": actual_name},
        previous_state={"state": prev_state_str, "enabled": not was_disabled},
        new_state={"state": planned_state_str, "enabled": enabled},
        storage_dir=storage_dir,
    )
    try:
        apply_scheduled_task_enabled(actual_path, actual_name, enabled)
    except PowerShellError as exc:
        remove_change(entry["change_id"], storage_dir=storage_dir)
        needs_admin = (not elevated) or is_access_denied_error(exc.message)
        if needs_admin:
            return make_error_response(
                tool=tool_name,
                error=(
                    f"Administrator privileges are required to modify scheduled task "
                    f"'{actual_path}{actual_name}' ({exc.message})."
                ),
                hint=(
                    "Run these commands in an elevated PowerShell window, or launch your "
                    "MCP client as Administrator."
                ),
                is_elevated=elevated,
                actions_enabled=actions_enabled,
                requires_elevation=True,
                blocked_by_guardrail=False,
                manual_commands=manual_cmds,
            )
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
            "target": {"task_path": actual_path, "task_name": actual_name},
            "previous_state": entry["previous_state"],
            "new_state": entry["new_state"],
            "manual_commands": manual_cmds.model_dump(),
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
