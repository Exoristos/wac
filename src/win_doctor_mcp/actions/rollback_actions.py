"""Actions 4 & 5: Change history inspection and deterministic rollback."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from win_doctor_mcp.actions.power_actions import apply_power_plan_guid
from win_doctor_mcp.actions.service_actions import (
    apply_service_startup_mode,
    build_service_manual_commands,
)
from win_doctor_mcp.actions.startup_actions import (
    _ps_set_reg_binary_cmd,
    resolve_startup_spec,
    write_startup_approved_bytes,
)
from win_doctor_mcp.actions.task_actions import (
    apply_scheduled_task_enabled,
    build_task_manual_commands,
    is_access_denied_error,
)
from win_doctor_mcp.platform.powershell import PowerShellError
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety.journal import (
    find_change,
    get_history_path,
    list_changes,
    mark_rolled_back,
)
from win_doctor_mcp.schemas import (
    ChangeHistoryData,
    ChangeHistoryEntry,
    ManualCommands,
    clamp_limit,
    make_error_response,
    make_success_response,
)

_CIM_TO_PS_START = {
    "auto": "Automatic",
    "automatic": "Automatic",
    "manual": "Manual",
    "disabled": "Disabled",
}


def list_change_history(
    limit: int = 30,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """List reversible changes logged in history.jsonl from newest to oldest."""
    tool_name = "list_change_history"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)

    try:
        entries, total = list_changes(limit=clamped_limit, storage_dir=storage_dir)
        data = ChangeHistoryData(
            history_file=str(get_history_path(storage_dir)),
            entries=[ChangeHistoryEntry(**e) for e in entries],
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            truncated=total > len(entries),
            total_matched=total,
            returned_count=len(entries),
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to read change history: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )


def rollback_change(
    change_id: str = "last",
    dry_run: bool = False,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Restore the exact previous_state for a recorded change ('last' or specific ID)."""
    tool_name = "rollback_change"
    elevated = is_elevated()
    clean_id = (change_id or "last").strip() or "last"

    try:
        entry = find_change(clean_id, storage_dir=storage_dir)
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to search change journal: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if entry is None:
        return make_error_response(
            tool=tool_name,
            error=f"No matching pending change found for '{clean_id}'.",
            hint="Use list_change_history to inspect available change IDs and rollback status.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if entry.get("rolled_back"):
        return make_error_response(
            tool=tool_name,
            error=f"Change '{entry['change_id']}' was already rolled back.",
            hint="Use list_change_history to find another active change.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    action_type = entry["action_type"]
    target = entry["target"]
    prev_state = entry["previous_state"]
    new_state = entry["new_state"]

    needs_elevation = False
    manual_cmds: ManualCommands | None = None

    if action_type == "set_service_startup":
        needs_elevation = True
        svc_name = str(target["service_name"])
        prev_mode = str(prev_state["start_mode"])
        prev_delayed = bool(prev_state.get("delayed_auto_start", False))
        cmds = build_service_manual_commands(
            svc_name, str(new_state["start_mode"]), prev_mode, prev_delayed
        )
        manual_cmds = ManualCommands(apply=cmds.rollback, rollback=cmds.apply)
    elif action_type == "set_startup_item_enabled":
        spec = resolve_startup_spec(str(target["source"]))
        if spec is None:
            return make_error_response(
                tool=tool_name,
                error=f"Unknown startup source '{target.get('source')}' in journal entry.",
                is_elevated=elevated,
                actions_enabled=actions_enabled,
            )
        needs_elevation = spec.requires_elevation
        raw_hex = prev_state.get("raw_bytes_hex")
        prev_bytes = bytes.fromhex(raw_hex) if (prev_state.get("existed") and raw_hex) else None
        new_hex = new_state.get("raw_bytes_hex")
        curr_bytes = bytes.fromhex(new_hex) if new_hex else None
        manual_cmds = ManualCommands(
            apply=_ps_set_reg_binary_cmd(spec, str(target["name"]), prev_bytes),
            rollback=_ps_set_reg_binary_cmd(spec, str(target["name"]), curr_bytes),
        )
    elif action_type == "set_scheduled_task_enabled":
        needs_elevation = False
        t_path = str(target["task_path"])
        t_name = str(target["task_name"])
        prev_enabled = bool(prev_state.get("enabled", True))
        manual_cmds = ManualCommands(
            apply=build_task_manual_commands(t_path, t_name, prev_enabled, not prev_enabled).apply,
            rollback=build_task_manual_commands(
                t_path, t_name, bool(new_state.get("enabled", False)), not prev_enabled
            ).apply,
        )
    elif action_type == "set_power_plan":
        needs_elevation = False
        prev_guid = str(prev_state["guid"])
        new_guid = str(new_state["guid"])
        manual_cmds = ManualCommands(
            apply=f"powercfg /setactive {prev_guid}",
            rollback=f"powercfg /setactive {new_guid}",
        )
    elif action_type == "run_disk_cleanup":
        return make_error_response(
            tool=tool_name,
            error=(
                f"Change '{entry['change_id']}' (run_disk_cleanup) deleted temporary/cache "
                "files and cannot be rolled back."
            ),
            hint="Use list_change_history to locate a reversible change ID to roll back.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )
    else:
        return make_error_response(
            tool=tool_name,
            error=f"Unsupported action_type '{action_type}' in change journal.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if dry_run:
        advisory_elevation = (
            (not elevated)
            if action_type == "set_scheduled_task_enabled"
            else (needs_elevation and not elevated)
        )
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "rolled_back": False,
                "change_id": entry["change_id"],
                "action_type": action_type,
                "target": target,
                "restore_state": prev_state,
                "requires_elevation": advisory_elevation,
                "manual_commands": manual_cmds.model_dump() if manual_cmds else None,
            },
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Rollback execution is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if needs_elevation and not elevated:
        return make_error_response(
            tool=tool_name,
            error=(
                f"Administrator privileges are required to roll back '{entry['change_id']}' "
                f"({action_type})."
            ),
            hint=(
                "Run the apply command in an elevated PowerShell window, or launch your "
                "MCP client as Administrator."
            ),
            is_elevated=False,
            actions_enabled=actions_enabled,
            requires_elevation=True,
            blocked_by_guardrail=False,
            manual_commands=manual_cmds,
        )

    try:
        if action_type == "set_service_startup":
            prev_ps = _CIM_TO_PS_START.get(str(prev_state["start_mode"]).lower(), "Manual")
            apply_service_startup_mode(
                str(target["service_name"]),
                prev_ps,
                delayed_auto=bool(prev_state.get("delayed_auto_start", False)),
            )
        elif action_type == "set_startup_item_enabled":
            spec = resolve_startup_spec(str(target["source"]))
            assert spec is not None
            raw_hex = prev_state.get("raw_bytes_hex")
            prev_bytes = bytes.fromhex(raw_hex) if (prev_state.get("existed") and raw_hex) else None
            write_startup_approved_bytes(spec, str(target["name"]), prev_bytes)
        elif action_type == "set_scheduled_task_enabled":
            apply_scheduled_task_enabled(
                str(target["task_path"]),
                str(target["task_name"]),
                bool(prev_state.get("enabled", True)),
            )
        elif action_type == "set_power_plan":
            apply_power_plan_guid(str(prev_state["guid"]))
    except (PowerShellError, RuntimeError, OSError) as exc:
        msg = exc.message if isinstance(exc, PowerShellError) else str(exc)
        task_needs_admin = action_type == "set_scheduled_task_enabled" and (
            (not elevated) or is_access_denied_error(msg)
        )
        return make_error_response(
            tool=tool_name,
            error=f"Failed to roll back change '{entry['change_id']}': {msg}",
            hint=(
                "Run the apply command in an elevated PowerShell window, or launch your "
                "MCP client as Administrator."
                if task_needs_admin
                else None
            ),
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            requires_elevation=task_needs_admin,
            manual_commands=manual_cmds,
        )

    updated = mark_rolled_back(entry["change_id"], storage_dir=storage_dir)
    return make_success_response(
        tool=tool_name,
        data={
            "dry_run": False,
            "rolled_back": True,
            "change_id": entry["change_id"],
            "action_type": action_type,
            "target": target,
            "restored_state": prev_state,
            "rollback_timestamp": updated["rollback_timestamp"] if updated else None,
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
