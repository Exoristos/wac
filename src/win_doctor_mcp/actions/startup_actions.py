"""Action 2: Reversible Windows StartupApproved enable/disable management."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from win_doctor_mcp.collectors.startup import (
    STARTUP_SOURCE_MAP,
    StartupSourceSpec,
    decode_startup_approved,
    get_startup_folder_path,
)
from win_doctor_mcp.platform.file_version import (
    extract_executable_path,
    get_file_version_info,
    resolve_lnk_target,
)
from win_doctor_mcp.platform.powershell import ps_single_quote
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety import guardrails
from win_doctor_mcp.safety.journal import append_change, remove_change
from win_doctor_mcp.schemas import ManualCommands, make_error_response, make_success_response

_HKCU_RUN32_SPEC = StartupSourceSpec(
    source="HKCU\\Run32",
    hive_name="HKCU",
    run_subkey=r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    approved_subkey=r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    wow64_flag=0,
    requires_elevation=False,
)


def resolve_startup_spec(source: str) -> StartupSourceSpec | None:
    """Resolve a startup source string to its Registry/folder specification."""
    if source in STARTUP_SOURCE_MAP:
        return STARTUP_SOURCE_MAP[source]
    if source == "HKCU\\Run32":
        return _HKCU_RUN32_SPEC
    return None


def _hive_const(hive_name: str) -> int:
    import winreg

    return winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def _find_item_command(spec: StartupSourceSpec, name: str) -> str | None:
    import winreg

    if spec.run_subkey is not None:
        hive = _hive_const(spec.hive_name)
        access = winreg.KEY_READ | spec.wow64_flag
        try:
            with winreg.OpenKey(hive, spec.run_subkey, 0, access) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return str(val)
        except OSError:
            return None

    folder = get_startup_folder_path(spec)
    if folder is None:
        return None
    candidate = folder / name
    return str(candidate) if candidate.is_file() else None


def read_startup_approved_bytes(spec: StartupSourceSpec, name: str) -> bytes | None:
    """Read raw StartupApproved binary bytes for a startup entry, or None if absent."""
    import winreg

    hive = _hive_const(spec.hive_name)
    access = winreg.KEY_READ | (spec.wow64_flag if spec.run_subkey is not None else 0)
    try:
        with winreg.OpenKey(hive, spec.approved_subkey, 0, access) as key:
            val, _ = winreg.QueryValueEx(key, name)
            if isinstance(val, (bytes, bytearray)):
                return bytes(val)
    except OSError:
        return None
    return None


def write_startup_approved_bytes(
    spec: StartupSourceSpec,
    name: str,
    raw_bytes: bytes | None,
) -> None:
    """Write StartupApproved binary value (or delete if raw_bytes is None)."""
    import winreg

    hive = _hive_const(spec.hive_name)
    wow = spec.wow64_flag if spec.run_subkey is not None else 0
    if raw_bytes is None:
        try:
            with winreg.OpenKey(hive, spec.approved_subkey, 0, winreg.KEY_SET_VALUE | wow) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            return
        return

    with winreg.CreateKeyEx(hive, spec.approved_subkey, 0, winreg.KEY_SET_VALUE | wow) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, raw_bytes)


def compute_toggled_approved_bytes(existing: bytes | None, enabled: bool) -> bytes:
    """Set byte 0 to 0x02 (enable) or 0x03 (disable) while preserving bytes [1:12]."""
    first = 0x02 if enabled else 0x03
    tail = existing[1:12].ljust(11, b"\x00") if existing else (b"\x00" * 11)
    return bytes([first]) + tail


def _ps_set_reg_binary_cmd(
    spec: StartupSourceSpec,
    name: str,
    raw_bytes: bytes | None,
) -> str:
    ps_hive = "HKCU:" if spec.hive_name == "HKCU" else "HKLM:"
    reg_path = ps_single_quote(f"{ps_hive}\\{spec.approved_subkey}")
    q_name = ps_single_quote(name)
    if raw_bytes is None:
        return f"Remove-ItemProperty -Path {reg_path} -Name {q_name} -ErrorAction SilentlyContinue"
    byte_list = ",".join(str(b) for b in raw_bytes)
    return (
        f"New-Item -Path {reg_path} -Force | Out-Null; "
        f"Set-ItemProperty -Path {reg_path} -Name {q_name} -Value ([byte[]]@({byte_list}))"
    )


def set_startup_item_enabled(
    name: str,
    source: str,
    enabled: bool = False,
    dry_run: bool = True,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Enable or disable a Windows startup item using StartupApproved binary flags."""
    tool_name = "set_startup_item_enabled"
    elevated = is_elevated()
    clean_name = (name or "").strip()

    if not clean_name:
        return make_error_response(
            tool=tool_name,
            error="Startup item name cannot be empty.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    spec = resolve_startup_spec(source)
    if spec is None:
        supported = ", ".join(STARTUP_SOURCE_MAP.keys())
        return make_error_response(
            tool=tool_name,
            error=f"Unsupported startup source '{source}'.",
            hint=f"Use one of: {supported}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Startup item changes are only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    command = _find_item_command(spec, clean_name)
    if command is None:
        return make_error_response(
            tool=tool_name,
            error=f"Startup item '{clean_name}' was not found in '{source}'.",
            hint="Use get_startup_items(include_disabled=True) to verify exact name and source.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    exe_path = extract_executable_path(command)
    if exe_path and exe_path.lower().endswith(".lnk"):
        lnk_target = resolve_lnk_target(exe_path)
        if lnk_target:
            exe_path = lnk_target
            command = lnk_target
    company = get_file_version_info(exe_path).company_name if exe_path else None
    guard = guardrails.check_startup_item(clean_name, source, command=command, company=company)
    if not guard.allowed:
        return make_error_response(
            tool=tool_name,
            error=guard.reason or "Blocked by safety guardrail.",
            hint="Protected Windows security startup entries cannot be disabled.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            blocked_by_guardrail=True,
        )

    existing_bytes = read_startup_approved_bytes(spec, clean_name)
    current_enabled = decode_startup_approved(existing_bytes)
    new_bytes = compute_toggled_approved_bytes(existing_bytes, enabled)
    needs_elevation = spec.requires_elevation

    manual_cmds = ManualCommands(
        apply=_ps_set_reg_binary_cmd(spec, clean_name, new_bytes),
        rollback=_ps_set_reg_binary_cmd(spec, clean_name, existing_bytes),
    )

    if dry_run:
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "applied": False,
                "target": {"name": clean_name, "source": source},
                "current_state": {"enabled": current_enabled},
                "planned_state": {"enabled": enabled},
                "requires_elevation": needs_elevation and not elevated,
                "manual_commands": manual_cmds.model_dump(),
                "note": (
                    "Call again with dry_run=false after user confirmation to apply "
                    "and log to rollback journal."
                ),
            },
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if needs_elevation and not elevated:
        return make_error_response(
            tool=tool_name,
            error=(
                f"Administrator privileges are required to modify '{source}' startup item "
                f"'{clean_name}'."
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

    prev_state = {
        "enabled": current_enabled,
        "existed": existing_bytes is not None,
        "raw_bytes_hex": existing_bytes.hex() if existing_bytes is not None else None,
    }
    new_state = {
        "enabled": enabled,
        "raw_bytes_hex": new_bytes.hex(),
    }

    entry = append_change(
        action_type=tool_name,
        target={"name": clean_name, "source": source},
        previous_state=prev_state,
        new_state=new_state,
        storage_dir=storage_dir,
    )
    try:
        write_startup_approved_bytes(spec, clean_name, new_bytes)
    except OSError as exc:
        remove_change(entry["change_id"], storage_dir=storage_dir)
        return make_error_response(
            tool=tool_name,
            error=f"Failed to update StartupApproved registry key: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            requires_elevation=needs_elevation and not elevated,
            manual_commands=manual_cmds,
        )

    return make_success_response(
        tool=tool_name,
        data={
            "dry_run": False,
            "applied": True,
            "change_id": entry["change_id"],
            "target": {"name": clean_name, "source": source},
            "previous_state": {"enabled": current_enabled},
            "new_state": {"enabled": enabled},
            "manual_commands": manual_cmds.model_dump(),
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
