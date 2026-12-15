"""Tool 2: Kernel pools, commit charge, and physical memory collector."""

from __future__ import annotations

from typing import Any

from win_doctor_mcp.platform.privileges import is_elevated
from win_doctor_mcp.platform.win32_memory import read_performance_info
from win_doctor_mcp.schemas import (
    CommitChargeInfo,
    KernelPoolsInfo,
    MemoryBreakdownData,
    PhysicalMemoryInfo,
    SystemCountsInfo,
    make_error_response,
    make_success_response,
)


def get_memory_breakdown(*, actions_enabled: bool = False) -> dict[str, Any]:
    """Collect physical RAM, commit charge, and Windows kernel pool usage."""
    tool_name = "get_memory_breakdown"
    elevated = is_elevated()
    try:
        snap = read_performance_info()
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to read Win32 performance info: {exc}",
            hint="Verify this tool is running on Windows 10/11.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    phys_used_pct = (
        round((snap.physical_used_mb / snap.physical_total_mb) * 100.0, 1)
        if snap.physical_total_mb > 0
        else 0.0
    )
    commit_used_pct = (
        round((snap.commit_total_mb / snap.commit_limit_mb) * 100.0, 1)
        if snap.commit_limit_mb > 0
        else 0.0
    )

    signals: list[str] = []
    if snap.kernel_nonpaged_mb >= 512.0:
        signals.append(
            f"non_paged_pool_high: Non-Paged Pool is {snap.kernel_nonpaged_mb:.1f} MB "
            "(>=512 MB); inspect third-party kernel drivers with get_third_party_drivers."
        )
    if snap.kernel_paged_mb >= 1024.0:
        signals.append(
            f"paged_pool_high: Paged Pool is {snap.kernel_paged_mb:.1f} MB "
            "(>=1024 MB); check kernel drivers or handle-heavy background software."
        )
    if commit_used_pct >= 85.0:
        signals.append(
            f"commit_pressure_high: Commit charge is {commit_used_pct:.1f}% "
            f"({snap.commit_total_mb:.1f} / {snap.commit_limit_mb:.1f} MB); "
            "virtual memory is nearing exhaustion."
        )
    if phys_used_pct >= 85.0:
        signals.append(
            f"physical_ram_high: Physical RAM usage is {phys_used_pct:.1f}% "
            f"({snap.physical_available_mb:.1f} MB available)."
        )
    if snap.handle_count >= 150000:
        signals.append(
            f"handle_count_high: System handle count is {snap.handle_count} (>=150000); "
            "possible handle leak in a running process or driver."
        )

    data = MemoryBreakdownData(
        physical=PhysicalMemoryInfo(
            total_mb=snap.physical_total_mb,
            total_gb=round(snap.physical_total_mb / 1024.0, 1),
            available_mb=snap.physical_available_mb,
            used_mb=snap.physical_used_mb,
            used_percent=phys_used_pct,
            system_cache_mb=snap.system_cache_mb,
        ),
        commit_charge=CommitChargeInfo(
            committed_mb=snap.commit_total_mb,
            limit_mb=snap.commit_limit_mb,
            peak_mb=snap.commit_peak_mb,
            used_percent=commit_used_pct,
        ),
        kernel_pools=KernelPoolsInfo(
            total_mb=snap.kernel_total_mb,
            paged_mb=snap.kernel_paged_mb,
            non_paged_mb=snap.kernel_nonpaged_mb,
        ),
        system_counts=SystemCountsInfo(
            processes=snap.process_count,
            threads=snap.thread_count,
            handles=snap.handle_count,
        ),
        signals=signals,
    )

    return make_success_response(
        tool=tool_name,
        data=data,
        is_elevated=elevated,
        actions_enabled=actions_enabled,
    )
