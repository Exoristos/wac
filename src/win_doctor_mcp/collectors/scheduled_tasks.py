"""Tool 6: Non-Microsoft scheduled tasks collector."""

from __future__ import annotations

from typing import Any

from win_doctor_mcp.platform.powershell import PowerShellError, run_powershell_json_list
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.schemas import (
    ScheduledTaskItem,
    ScheduledTasksData,
    ScheduledTasksSummary,
    clamp_limit,
    make_error_response,
    make_success_response,
)

_TRIGGER_CLASS_MAP: dict[str, str] = {
    "MSFT_TaskBootTrigger": "Boot",
    "MSFT_TaskLogonTrigger": "Logon",
    "MSFT_TaskTimeTrigger": "Time",
    "MSFT_TaskDailyTrigger": "Daily",
    "MSFT_TaskWeeklyTrigger": "Weekly",
    "MSFT_TaskMonthlyTrigger": "Monthly",
    "MSFT_TaskMonthlyDOWTrigger": "Monthly",
    "MSFT_TaskIdleTrigger": "Idle",
    "MSFT_TaskSessionStateChangeTrigger": "SessionStateChange",
    "MSFT_TaskEventTrigger": "Event",
    "MSFT_TaskRegistrationTrigger": "Registration",
}

_MAX_ARGS_LEN = 200


def map_trigger_names(raw_triggers: Any) -> list[str]:
    """Map CimClassName trigger descriptors into normalized, deduplicated labels."""
    if not raw_triggers:
        return []
    items = [raw_triggers] if isinstance(raw_triggers, str) else list(raw_triggers)
    mapped: list[str] = []
    seen: set[str] = set()
    for entry in items:
        if not isinstance(entry, str) or not entry.strip():
            continue
        raw_name = entry.strip()
        label = _TRIGGER_CLASS_MAP.get(raw_name, raw_name)
        if label.startswith("MSFT_Task") and label.endswith("Trigger"):
            label = label[len("MSFT_Task") : -len("Trigger")]
        if label not in seen:
            seen.add(label)
            mapped.append(label)
    return mapped


def truncate_arguments(arguments: str | None, max_len: int = _MAX_ARGS_LEN) -> str | None:
    """Truncate long task arguments to keep tool output bounded."""
    if arguments is None:
        return None
    text = arguments.strip()
    if not text:
        return None
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def get_scheduled_tasks(
    limit: int = 30,
    include_disabled: bool = False,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """List non-Microsoft Windows Scheduled Tasks outside \\Microsoft\\*."""
    tool_name = "get_scheduled_tasks"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Scheduled task enumeration is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    script = (
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | "
        "ForEach-Object {\n"
        "  $execAction = $_.Actions | Where-Object { $_.Execute } | Select-Object -First 1\n"
        "  $trigs = @($_.Triggers | ForEach-Object {\n"
        "    $cn = $_.CimClass.CimClassName\n"
        "    if ($cn -eq 'MSFT_TaskTimeTrigger' -and $_.Repetition -and "
        "$_.Repetition.Interval) { 'Periodic' } else { $cn }\n"
        "  })\n"
        "  [PSCustomObject]@{\n"
        "    TaskName = $_.TaskName\n"
        "    TaskPath = $_.TaskPath\n"
        "    State = $_.State.ToString()\n"
        "    Author = $_.Author\n"
        "    Triggers = $trigs\n"
        "    Execute = if ($execAction) { $execAction.Execute } else { $null }\n"
        "    Arguments = if ($execAction) { $execAction.Arguments } else { $null }\n"
        "  }\n"
        "} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        rows = run_powershell_json_list(script, timeout=15.0)
    except PowerShellError as exc:
        return make_error_response(
            tool=tool_name,
            error=exc.message,
            hint=exc.hint,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to query scheduled tasks: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    tasks: list[ScheduledTaskItem] = []
    ready_or_running = 0
    disabled_count = 0

    for row in rows:
        task_name = str(row.get("TaskName") or "").strip()
        if not task_name:
            continue
        task_path = str(row.get("TaskPath") or "\\")
        state = str(row.get("State") or "Unknown")
        is_disabled = state.lower() == "disabled"

        if is_disabled:
            disabled_count += 1
            if not include_disabled:
                continue
        else:
            ready_or_running += 1

        author_raw = row.get("Author")
        author = str(author_raw).strip() if author_raw else None
        execute_raw = row.get("Execute")
        execute = str(execute_raw).strip() if execute_raw else None
        args_raw = row.get("Arguments")
        arguments = truncate_arguments(str(args_raw) if args_raw is not None else None)

        tasks.append(
            ScheduledTaskItem(
                task_name=task_name,
                task_path=task_path,
                state=state,
                author=author,
                triggers=map_trigger_names(row.get("Triggers")),
                execute=execute,
                arguments=arguments,
            )
        )

    tasks.sort(
        key=lambda t: (t.state.lower() == "disabled", t.task_path.lower(), t.task_name.lower())
    )
    total_matched = len(tasks)
    returned = tasks[:clamped_limit]

    data = ScheduledTasksData(
        summary=ScheduledTasksSummary(
            ready_or_running_count=ready_or_running,
            disabled_count=disabled_count,
        ),
        tasks=returned,
    )
    return make_success_response(
        tool=tool_name,
        data=data,
        is_elevated=elevated,
        actions_enabled=actions_enabled,
        truncated=total_matched > len(returned),
        total_matched=total_matched,
        returned_count=len(returned),
    )
