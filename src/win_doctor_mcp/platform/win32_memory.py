"""Win32 GetPerformanceInfo wrapper using 64-bit-safe ctypes SIZE_T fields."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass

from win_doctor_mcp.platform.privileges import is_windows


class PERFORMANCE_INFORMATION(ctypes.Structure):
    """Win32 PERFORMANCE_INFORMATION structure (psapi.h)."""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", ctypes.c_uint32),
        ("ProcessCount", ctypes.c_uint32),
        ("ThreadCount", ctypes.c_uint32),
    ]


@dataclass(frozen=True, slots=True)
class Win32PerformanceSnapshot:
    """Normalized memory and kernel pool metrics in megabytes."""

    page_size_bytes: int
    physical_total_mb: float
    physical_available_mb: float
    physical_used_mb: float
    system_cache_mb: float
    commit_total_mb: float
    commit_limit_mb: float
    commit_peak_mb: float
    kernel_total_mb: float
    kernel_paged_mb: float
    kernel_nonpaged_mb: float
    handle_count: int
    process_count: int
    thread_count: int


def _pages_to_mb(pages: int, page_size: int) -> float:
    return round((pages * page_size) / (1024 * 1024), 1)


def read_performance_info() -> Win32PerformanceSnapshot:
    """Query kernel memory pools, commit charge, and physical memory via Win32."""
    if not is_windows():
        raise RuntimeError("Win32 GetPerformanceInfo is only supported on Windows.")

    info = PERFORMANCE_INFORMATION()
    info.cb = ctypes.sizeof(PERFORMANCE_INFORMATION)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = getattr(kernel32, "K32GetPerformanceInfo", None)
    if fn is None:
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        fn = psapi.GetPerformanceInfo

    fn.argtypes = [ctypes.POINTER(PERFORMANCE_INFORMATION), ctypes.c_uint32]
    fn.restype = ctypes.c_int

    if not fn(ctypes.byref(info), info.cb):
        raise ctypes.WinError(ctypes.get_last_error())

    ps = int(info.PageSize)
    phys_total = _pages_to_mb(info.PhysicalTotal, ps)
    phys_avail = _pages_to_mb(info.PhysicalAvailable, ps)

    return Win32PerformanceSnapshot(
        page_size_bytes=ps,
        physical_total_mb=phys_total,
        physical_available_mb=phys_avail,
        physical_used_mb=round(max(0.0, phys_total - phys_avail), 1),
        system_cache_mb=_pages_to_mb(info.SystemCache, ps),
        commit_total_mb=_pages_to_mb(info.CommitTotal, ps),
        commit_limit_mb=_pages_to_mb(info.CommitLimit, ps),
        commit_peak_mb=_pages_to_mb(info.CommitPeak, ps),
        kernel_total_mb=_pages_to_mb(info.KernelTotal, ps),
        kernel_paged_mb=_pages_to_mb(info.KernelPaged, ps),
        kernel_nonpaged_mb=_pages_to_mb(info.KernelNonpaged, ps),
        handle_count=int(info.HandleCount),
        process_count=int(info.ProcessCount),
        thread_count=int(info.ThreadCount),
    )
