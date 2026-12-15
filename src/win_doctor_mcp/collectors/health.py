"""Tool 1: System health overview (power plan, disks, pagefile, uptime, disk I/O)."""

from __future__ import annotations

import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import psutil

from win_doctor_mcp.platform.powershell import (
    CREATE_NO_WINDOW,
    PowerShellError,
    run_powershell_json_list,
)
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.schemas import (
    DiskIoProcessItem,
    DiskUsageItem,
    HealthOverviewData,
    PagefileInfo,
    PowerPlanInfo,
    clamp_sample_ms,
    make_error_response,
    make_success_response,
)

_GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)

POWER_PLAN_GUIDS: dict[str, str] = {
    "381b4222-f694-41f0-9685-ff5bb260df2e": "Balanced",
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c": "High performance",
    "a1841308-3541-4fab-bc81-f71556f20b4a": "Power saver",
    "e9a42b02-d5df-448d-aa00-03f14749eb61": "Ultimate Performance",
}

_POWER_SAVER_GUID = "a1841308-3541-4fab-bc81-f71556f20b4a"


def parse_power_plan_output(output: str) -> PowerPlanInfo:
    """Extract active Windows power plan GUID and map to a locale-independent name."""
    match = _GUID_RE.search(output or "")
    if not match:
        return PowerPlanInfo(guid=None, name="Unknown")
    guid = match.group(1).lower()
    name = POWER_PLAN_GUIDS.get(guid, f"Custom ({guid})")
    return PowerPlanInfo(guid=guid, name=name)


def _read_active_power_plan() -> tuple[PowerPlanInfo, str | None]:
    if not is_windows():
        return PowerPlanInfo(guid=None, name="Unknown"), "powercfg is only supported on Windows."
    try:
        proc = subprocess.run(
            ["powercfg", "/getactivescheme"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            return PowerPlanInfo(guid=None, name="Unknown"), f"powercfg failed: {err}"
        plan = parse_power_plan_output(proc.stdout)
        if plan.guid is None:
            return plan, "Could not parse active power plan GUID from powercfg output."
        return plan, None
    except Exception as exc:
        return PowerPlanInfo(guid=None, name="Unknown"), f"powercfg error: {exc}"


def _read_fast_startup_enabled() -> bool | None:
    if not is_windows():
        return None
    try:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "HiberbootEnabled")
            return bool(int(val))
    except OSError:
        return None


def _read_pagefile_info() -> tuple[PagefileInfo | None, str | None]:
    if not is_windows():
        return None, None
    script = (
        "Get-CimInstance Win32_PageFileUsage | "
        "Select-Object AllocatedBaseSize, CurrentUsage, PeakUsage | "
        "ConvertTo-Json -Depth 2 -Compress"
    )
    try:
        rows = run_powershell_json_list(script, timeout=8.0)
    except PowerShellError as exc:
        return None, f"Pagefile query failed: {exc.message}"

    if not rows:
        return None, None

    allocated = sum(float(r.get("AllocatedBaseSize") or 0.0) for r in rows)
    current = sum(float(r.get("CurrentUsage") or 0.0) for r in rows)
    peak = sum(float(r.get("PeakUsage") or 0.0) for r in rows)
    return (
        PagefileInfo(
            allocated_mb=round(allocated, 1),
            current_usage_mb=round(current, 1),
            peak_usage_mb=round(peak, 1),
        ),
        None,
    )


def _collect_disks() -> list[DiskUsageItem]:
    disks: list[DiskUsageItem] = []
    seen_mounts: set[str] = set()
    for part in psutil.disk_partitions(all=False):
        opts = (part.opts or "").lower()
        if "cdrom" in opts or not part.fstype:
            continue
        mount = part.mountpoint
        if mount in seen_mounts:
            continue
        seen_mounts.add(mount)
        try:
            usage = psutil.disk_usage(mount)
        except OSError:
            continue
        gb = 1024**3
        disks.append(
            DiskUsageItem(
                mountpoint=mount,
                total_gb=round(usage.total / gb, 1),
                used_gb=round(usage.used / gb, 1),
                free_gb=round(usage.free / gb, 1),
                used_percent=round(float(usage.percent), 1),
            )
        )
    return disks


def _snapshot_process_io() -> dict[int, tuple[str, int, int]]:
    snap: dict[int, tuple[str, int, int]] = {}
    for proc in psutil.process_iter(["pid", "name", "io_counters"]):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            if pid <= 0:
                continue
            io = info.get("io_counters")
            if io is None:
                continue
            name = str(info.get("name") or f"pid_{pid}")
            snap[pid] = (name, int(io.read_bytes), int(io.write_bytes))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return snap


def get_system_health_overview(
    io_sample_ms: int = 500,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """Collect active power plan, uptime, Fast Startup, disk usage, pagefile, and top disk I/O."""
    tool_name = "get_system_health_overview"
    elevated = is_elevated()
    sample_ms = clamp_sample_ms(io_sample_ms)
    warnings: list[str] = []

    try:
        io_before = _snapshot_process_io() if sample_ms > 0 else {}
        t_start = time.perf_counter()

        with ThreadPoolExecutor(max_workers=2) as pool:
            plan_future = pool.submit(_read_active_power_plan)
            pagefile_future = pool.submit(_read_pagefile_info)

            disks = _collect_disks()
            fast_startup = _read_fast_startup_enabled()
            uptime_hours = round(max(0.0, (time.time() - psutil.boot_time()) / 3600.0), 1)

            if sample_ms > 0:
                elapsed_so_far = time.perf_counter() - t_start
                remaining = (sample_ms / 1000.0) - elapsed_so_far
                if remaining > 0:
                    time.sleep(remaining)

            io_after = _snapshot_process_io() if sample_ms > 0 else {}
            t_end = time.perf_counter()

            power_plan, plan_warn = plan_future.result()
            pagefile, pf_warn = pagefile_future.result()

        if plan_warn:
            warnings.append(plan_warn)
        if pf_warn:
            warnings.append(pf_warn)

        top_io: list[DiskIoProcessItem] = []
        if sample_ms > 0:
            elapsed_sec = max(0.001, t_end - t_start)
            mb = 1024 * 1024
            deltas: list[DiskIoProcessItem] = []
            for pid, (name, read_after, write_after) in io_after.items():
                prev = io_before.get(pid)
                if prev is None:
                    continue
                _, read_before, write_before = prev
                read_delta = max(0, read_after - read_before)
                write_delta = max(0, write_after - write_before)
                if read_delta == 0 and write_delta == 0:
                    continue
                read_mb_s = round(read_delta / mb / elapsed_sec, 1)
                write_mb_s = round(write_delta / mb / elapsed_sec, 1)
                total_mb_s = round((read_delta + write_delta) / mb / elapsed_sec, 1)
                if total_mb_s <= 0.0:
                    continue
                deltas.append(
                    DiskIoProcessItem(
                        pid=pid,
                        name=name,
                        read_mb_s=read_mb_s,
                        write_mb_s=write_mb_s,
                        total_mb_s=total_mb_s,
                    )
                )
            deltas.sort(key=lambda item: item.total_mb_s, reverse=True)
            top_io = deltas[:5]

        signals: list[str] = []
        if power_plan.guid == _POWER_SAVER_GUID:
            signals.append(
                "power_plan_is_power_saver: Active power plan is Power saver; "
                "CPU clocks may be throttled."
            )

        sys_drive = os.environ.get("SYSTEMDRIVE", "C:").rstrip("\\").upper()
        for disk in disks:
            mount_drive = disk.mountpoint.rstrip("\\").upper()
            if mount_drive == sys_drive or (not sys_drive and mount_drive.startswith("C:")):
                free_pct = max(0.0, 100.0 - disk.used_percent)
                if free_pct < 15.0 or disk.free_gb < 15.0:
                    signals.append(
                        f"system_drive_low_space: {disk.mountpoint} is {disk.used_percent:.1f}% "
                        f"full ({disk.free_gb:.1f} GB free); low SSD headroom degrades virtual "
                        "memory and write speeds."
                    )

        if uptime_hours >= 168.0 and fast_startup is True:
            uptime_days = round(uptime_hours / 24.0, 1)
            signals.append(
                f"high_uptime_with_fast_startup: System uptime is {uptime_days:.1f} days with "
                "Fast Startup enabled; a full Reboot (not Shutdown) clears stale kernel/driver "
                "state."
            )

        if top_io and top_io[0].total_mb_s >= 25.0:
            leader = top_io[0]
            signals.append(
                f"heavy_disk_io_process: {leader.name} (PID {leader.pid}) is performing "
                f"{leader.total_mb_s:.1f} MB/s Disk I/O."
            )

        data = HealthOverviewData(
            uptime_hours=uptime_hours,
            fast_startup_enabled=fast_startup,
            power_plan=power_plan,
            disks=disks,
            pagefile=pagefile,
            top_disk_io_processes=top_io,
            signals=signals,
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            warnings=warnings,
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to collect system health overview: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            warnings=warnings,
        )
