"""Tool 4: Third-party Windows services collector."""

from __future__ import annotations

import os
from typing import Any

import psutil

from win_doctor_mcp.platform.file_version import (
    extract_executable_path,
    get_authenticode_info_batch,
    get_file_version_info,
    is_microsoft_authenticode,
    is_microsoft_company,
    normalize_windows_path,
)
from win_doctor_mcp.platform.powershell import PowerShellError, run_powershell_json_list
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety.guardrails import CRITICAL_WINDOWS_SERVICES
from win_doctor_mcp.schemas import (
    ServiceItem,
    ServicesSummary,
    ThirdPartyServicesData,
    clamp_limit,
    make_error_response,
    make_success_response,
)


def read_service_dll(service_name: str) -> str | None:
    """Read ServiceDll from HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>\\Parameters."""
    if not is_windows() or not service_name:
        return None
    try:
        import winreg

        subkey = rf"SYSTEM\CurrentControlSet\Services\{service_name}\Parameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "ServiceDll")
            if isinstance(val, str) and val.strip():
                return normalize_windows_path(val)
    except OSError:
        return None
    return None


def _is_system32_non_driverstore(path: str | None) -> bool:
    if not path:
        return False
    lower = path.lower()
    in_sys = "\\windows\\system32\\" in lower or "\\windows\\syswow64\\" in lower
    return in_sys and "\\driverstore\\" not in lower


def _get_process_private_mb(pid: int | None, cache: dict[int, float | None]) -> float | None:
    if pid is None or pid <= 0:
        return None
    if pid in cache:
        return cache[pid]
    try:
        mem = psutil.Process(pid).memory_info()
        priv = getattr(mem, "private", None) or getattr(mem, "rss", 0)
        val = round(float(priv) / (1024 * 1024), 1)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        val = None
    cache[pid] = val
    return val


def get_third_party_services(
    limit: int = 30,
    include_stopped_auto: bool = True,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """List non-Microsoft Windows services that are running or set to Auto start."""
    tool_name = "get_third_party_services"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Service enumeration is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    script = (
        "Get-CimInstance Win32_Service | "
        "Select-Object Name, DisplayName, State, StartMode, PathName, ProcessId | "
        "ConvertTo-Json -Depth 3 -Compress"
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
            error=f"Failed to query Windows services: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    candidates: list[tuple[dict[str, Any], bool, str | None, str | None, str | None]] = []
    missing_company_paths: list[str] = []

    for row in rows:
        name = str(row.get("Name") or "").strip()
        if not name or name.lower() in CRITICAL_WINDOWS_SERVICES:
            continue
        state = str(row.get("State") or "").strip()
        start_mode = str(row.get("StartMode") or "").strip()
        is_running = state.lower() == "running"
        is_auto_stopped = (not is_running) and include_stopped_auto and start_mode.lower() == "auto"

        if not is_running and not is_auto_stopped:
            continue

        path_name = row.get("PathName")
        exe_path = extract_executable_path(str(path_name) if path_name else None)
        inspect_path = exe_path

        if exe_path and os.path.basename(exe_path).lower() == "svchost.exe":
            svc_dll = read_service_dll(name)
            if svc_dll:
                inspect_path = svc_dll

        company = get_file_version_info(inspect_path).company_name if inspect_path else None
        if is_microsoft_company(company):
            continue

        if company is None and inspect_path:
            missing_company_paths.append(inspect_path)
        candidates.append((row, is_running, exe_path, inspect_path, company))

    auth_map = get_authenticode_info_batch(missing_company_paths) if missing_company_paths else {}

    pid_mem_cache: dict[int, float | None] = {}
    matched: list[ServiceItem] = []
    running_count = 0
    auto_stopped_count = 0
    seen_running_pids: set[int] = set()
    total_running_private_mb = 0.0

    for row, is_running, exe_path, inspect_path, company in candidates:
        name = str(row.get("Name") or "").strip()
        state = str(row.get("State") or "").strip()
        start_mode = str(row.get("StartMode") or "").strip()

        if company is None and inspect_path:
            sig = auth_map.get(inspect_path.lower())
            if is_microsoft_authenticode(sig):
                continue
            if sig is not None and sig.is_valid and sig.organization:
                company = sig.organization

        if company is None and (
            (exe_path and os.path.basename(exe_path).lower() == "svchost.exe")
            or _is_system32_non_driverstore(inspect_path)
        ):
            continue

        raw_pid = row.get("ProcessId")
        pid = int(raw_pid) if isinstance(raw_pid, (int, float)) and int(raw_pid) > 0 else None
        mem_mb = _get_process_private_mb(pid, pid_mem_cache) if is_running else None

        if is_running:
            running_count += 1
            if pid is not None and pid not in seen_running_pids and mem_mb is not None:
                seen_running_pids.add(pid)
                total_running_private_mb += mem_mb
        else:
            auto_stopped_count += 1

        matched.append(
            ServiceItem(
                name=name,
                display_name=str(row.get("DisplayName") or name),
                state=state,
                start_mode=start_mode,
                company=company,
                executable_path=inspect_path or exe_path,
                pid=pid,
                memory_private_mb=mem_mb,
            )
        )

    matched.sort(
        key=lambda s: (
            s.state.lower() != "running",
            -(s.memory_private_mb or 0.0),
            s.name.lower(),
        )
    )
    total_matched = len(matched)
    returned = matched[:clamped_limit]

    data = ThirdPartyServicesData(
        summary=ServicesSummary(
            running_count=running_count,
            auto_stopped_count=auto_stopped_count,
            total_running_private_mb=round(total_running_private_mb, 1),
        ),
        services=returned,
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
