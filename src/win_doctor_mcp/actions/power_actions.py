"""Action 7 (v0.2): Reversible Windows power plan switcher via powercfg."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Literal

from win_doctor_mcp.collectors.health import POWER_PLAN_GUIDS, _read_active_power_plan
from win_doctor_mcp.platform.powershell import CREATE_NO_WINDOW
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety.journal import append_change, remove_change
from win_doctor_mcp.schemas import ManualCommands, make_error_response, make_success_response

PLAN_NAME_TO_GUID: dict[str, str] = {name: guid for guid, name in POWER_PLAN_GUIDS.items()}


def apply_power_plan_guid(guid: str) -> None:
    """Switch active Windows power scheme using powercfg /setactive <guid>."""
    proc = subprocess.run(
        ["powercfg", "/setactive", guid],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        raise RuntimeError(f"powercfg /setactive failed: {detail}")


def set_power_plan(
    plan: Literal["Balanced", "High performance", "Power saver", "Ultimate Performance"] = (
        "Balanced"
    ),
    dry_run: bool = True,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Switch the active Windows power plan with full rollback support."""
    tool_name = "set_power_plan"
    elevated = is_elevated()

    target_guid = PLAN_NAME_TO_GUID.get(plan)
    if target_guid is None:
        return make_error_response(
            tool=tool_name,
            error=f"Unsupported power plan '{plan}'.",
            hint=f"Use one of: {', '.join(PLAN_NAME_TO_GUID.keys())}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Power plan switching is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    current_plan, warn = _read_active_power_plan()
    if current_plan.guid is None:
        return make_error_response(
            tool=tool_name,
            error=warn or "Could not determine active Windows power plan.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    manual_cmds = ManualCommands(
        apply=f"powercfg /setactive {target_guid}",
        rollback=f"powercfg /setactive {current_plan.guid}",
    )

    if dry_run:
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "applied": False,
                "target": {"plan": plan, "guid": target_guid},
                "current_state": {"plan": current_plan.name, "guid": current_plan.guid},
                "planned_state": {"plan": plan, "guid": target_guid},
                "requires_elevation": False,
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
        target={"plan": plan, "guid": target_guid},
        previous_state={"plan": current_plan.name, "guid": current_plan.guid},
        new_state={"plan": plan, "guid": target_guid},
        storage_dir=storage_dir,
    )
    try:
        apply_power_plan_guid(target_guid)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        remove_change(entry["change_id"], storage_dir=storage_dir)
        return make_error_response(
            tool=tool_name,
            error=str(exc),
            hint=(
                "Some power schemes (e.g. Ultimate Performance) may not exist on all PCs. "
                "Try 'Balanced' or 'High performance'."
            ),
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
            "target": {"plan": plan, "guid": target_guid},
            "previous_state": entry["previous_state"],
            "new_state": entry["new_state"],
            "manual_commands": manual_cmds.model_dump(),
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
