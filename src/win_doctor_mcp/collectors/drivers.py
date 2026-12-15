"""Tool 5: Running third-party kernel/system drivers collector."""

from __future__ import annotations

from typing import Any

from win_doctor_mcp.platform.file_version import (
    get_authenticode_info_batch,
    get_file_version_info,
    is_microsoft_authenticode,
    is_microsoft_company,
    normalize_windows_path,
)
from win_doctor_mcp.platform.powershell import PowerShellError, run_powershell_json_list
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.schemas import (
    DriverItem,
    DriversSummary,
    ThirdPartyDriversData,
    clamp_limit,
    make_error_response,
    make_success_response,
)


def get_third_party_drivers(
    limit: int = 30,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """List running non-Microsoft kernel and file-system drivers (.sys)."""
    tool_name = "get_third_party_drivers"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Driver enumeration is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    script = (
        "Get-CimInstance Win32_SystemDriver -Filter \"State='Running'\" | "
        "Select-Object Name, DisplayName, ServiceType, StartMode, PathName | "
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
            error=f"Failed to query system drivers: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    candidates: list[tuple[dict[str, Any], str | None, Any, str | None]] = []
    missing_company_paths: list[str] = []

    for row in rows:
        name = str(row.get("Name") or "").strip()
        if not name:
            continue
        raw_path = str(row.get("PathName") or "").strip()
        driver_path = normalize_windows_path(raw_path) if raw_path else None
        ver = get_file_version_info(driver_path) if driver_path else None

        company = ver.company_name if ver else None
        if is_microsoft_company(company):
            continue

        if company is None and driver_path:
            missing_company_paths.append(driver_path)
        candidates.append((row, driver_path, ver, company))

    auth_map = get_authenticode_info_batch(missing_company_paths) if missing_company_paths else {}

    drivers: list[DriverItem] = []
    for row, driver_path, ver, company in candidates:
        name = str(row.get("Name") or "").strip()
        if company is None and driver_path:
            sig = auth_map.get(driver_path.lower())
            if is_microsoft_authenticode(sig):
                continue
            if sig is not None and sig.is_valid and sig.organization:
                company = sig.organization

        drivers.append(
            DriverItem(
                name=name,
                display_name=str(row.get("DisplayName") or name),
                service_type=str(row.get("ServiceType") or "Kernel Driver"),
                start_mode=str(row.get("StartMode") or "Unknown"),
                company=company,
                file_description=ver.file_description if ver else None,
                file_version=ver.file_version if ver else None,
                driver_path=driver_path,
            )
        )

    drivers.sort(key=lambda d: ((d.company or "zzz").lower(), d.name.lower()))
    total_matched = len(drivers)
    returned = drivers[:clamped_limit]

    data = ThirdPartyDriversData(
        summary=DriversSummary(running_third_party_drivers=total_matched),
        drivers=returned,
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
