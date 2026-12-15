"""Tool 7: Startup items collector using pure winreg, Startup folders, and StartupApproved."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from win_doctor_mcp.platform.file_version import (
    extract_executable_path,
    get_file_version_info,
    resolve_lnk_target,
)
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.schemas import (
    StartupItem,
    StartupItemsData,
    StartupSummary,
    clamp_limit,
    make_error_response,
    make_success_response,
)


@dataclass(frozen=True, slots=True)
class StartupSourceSpec:
    """Registry or folder specification for Windows startup entries."""

    source: str
    hive_name: str
    run_subkey: str | None
    approved_subkey: str
    wow64_flag: int
    folder_env_var: str | None = None
    requires_elevation: bool = False


STARTUP_SOURCE_SPECS: tuple[StartupSourceSpec, ...] = (
    StartupSourceSpec(
        source="HKCU\\Run",
        hive_name="HKCU",
        run_subkey=r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey=r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        wow64_flag=0x0100,  # KEY_WOW64_64KEY
        requires_elevation=False,
    ),
    StartupSourceSpec(
        source="HKLM\\Run",
        hive_name="HKLM",
        run_subkey=r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey=r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        wow64_flag=0x0100,  # KEY_WOW64_64KEY
        requires_elevation=True,
    ),
    StartupSourceSpec(
        source="HKLM\\Run32",
        hive_name="HKLM",
        run_subkey=r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey=r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        wow64_flag=0x0200,  # KEY_WOW64_32KEY
        requires_elevation=True,
    ),
    StartupSourceSpec(
        source="StartupFolder (User)",
        hive_name="HKCU",
        run_subkey=None,
        approved_subkey=(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
        ),
        wow64_flag=0,
        folder_env_var="APPDATA",
        requires_elevation=False,
    ),
    StartupSourceSpec(
        source="StartupFolder (Common)",
        hive_name="HKLM",
        run_subkey=None,
        approved_subkey=(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
        ),
        wow64_flag=0,
        folder_env_var="PROGRAMDATA",
        requires_elevation=True,
    ),
)

STARTUP_SOURCE_MAP: dict[str, StartupSourceSpec] = {
    spec.source: spec for spec in STARTUP_SOURCE_SPECS
}


def decode_startup_approved(raw_value: bytes | bytearray | None) -> bool:
    """Decode Windows StartupApproved 12-byte binary flag (even first byte = enabled)."""
    if not raw_value:
        return True
    first_byte = int(raw_value[0])
    return (first_byte % 2) == 0


def _resolve_hive(hive_name: str) -> int:
    import winreg

    return winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def _read_approved_map(spec: StartupSourceSpec) -> dict[str, bytes]:
    import winreg

    approved: dict[str, bytes] = {}
    hive = _resolve_hive(spec.hive_name)
    access = winreg.KEY_READ | (spec.wow64_flag if spec.run_subkey is not None else 0)
    try:
        with winreg.OpenKey(hive, spec.approved_subkey, 0, access) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    if isinstance(val, (bytes, bytearray)) and val:
                        approved[name.lower()] = bytes(val)
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    return approved


def get_startup_folder_path(spec: StartupSourceSpec) -> Path | None:
    """Resolve the filesystem path for a StartupFolder spec."""
    if not spec.folder_env_var:
        return None
    base = os.environ.get(spec.folder_env_var)
    if not base:
        return None
    return Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _collect_registry_entries(spec: StartupSourceSpec) -> list[tuple[str, str]]:
    import winreg

    if not spec.run_subkey:
        return []
    entries: list[tuple[str, str]] = []
    hive = _resolve_hive(spec.hive_name)
    access = winreg.KEY_READ | spec.wow64_flag
    try:
        with winreg.OpenKey(hive, spec.run_subkey, 0, access) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    if name and isinstance(val, str) and val.strip():
                        entries.append((name, val))
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    return entries


def _collect_folder_entries(spec: StartupSourceSpec) -> list[tuple[str, str]]:
    folder = get_startup_folder_path(spec)
    if folder is None or not folder.is_dir():
        return []
    entries: list[tuple[str, str]] = []
    try:
        for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.lower() == "desktop.ini":
                continue
            if entry.is_file():
                entries.append((entry.name, str(entry)))
    except OSError:
        pass
    return entries


def get_startup_items(
    limit: int = 30,
    include_disabled: bool = False,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """Enumerate Windows startup entries from Registry Run keys and Startup folders."""
    tool_name = "get_startup_items"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Startup item enumeration is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    try:
        all_items: list[StartupItem] = []
        enabled_count = 0
        disabled_count = 0

        for spec in STARTUP_SOURCE_SPECS:
            approved_map = _read_approved_map(spec)
            raw_entries = (
                _collect_registry_entries(spec)
                if spec.run_subkey is not None
                else _collect_folder_entries(spec)
            )
            for name, command in raw_entries:
                enabled = decode_startup_approved(approved_map.get(name.lower()))
                if enabled:
                    enabled_count += 1
                else:
                    disabled_count += 1

                if not include_disabled and not enabled:
                    continue

                display_command = command
                exe_path = extract_executable_path(command)
                if exe_path and exe_path.lower().endswith(".lnk"):
                    lnk_target = resolve_lnk_target(exe_path)
                    if lnk_target:
                        exe_path = lnk_target
                        display_command = lnk_target
                company = get_file_version_info(exe_path).company_name if exe_path else None
                all_items.append(
                    StartupItem(
                        name=name,
                        source=spec.source,
                        command=display_command,
                        enabled=enabled,
                        company=company,
                    )
                )

        all_items.sort(key=lambda item: (not item.enabled, item.source.lower(), item.name.lower()))
        total_matched = len(all_items)
        returned = all_items[:clamped_limit]

        data = StartupItemsData(
            summary=StartupSummary(
                enabled_count=enabled_count,
                disabled_count=disabled_count,
            ),
            items=returned,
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
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to enumerate startup items: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )
