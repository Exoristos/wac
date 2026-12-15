"""Tool 3: Grouped running processes collector with Chromium/Electron deduplication."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Literal

import psutil

from win_doctor_mcp.platform.privileges import is_elevated
from win_doctor_mcp.schemas import (
    GroupedProcessesData,
    ProcessGroupItem,
    ProcessSummary,
    clamp_limit,
    clamp_sample_ms,
    make_error_response,
    make_success_response,
)

_VALID_SORTS = {"memory", "cpu", "count"}
_KERNEL_VIRTUAL_PROCS = frozenset(
    {
        "system",
        "registry",
        "memory compression",
        "secure system",
        "idle",
        "system idle process",
    }
)
_MEMORY_METRIC_NOTE = (
    "private_mb = Private Bytes (avoids double-counting shared DLLs); "
    "working_set_sum_mb = sum of process RSS."
)


@dataclass
class _GroupAccumulator:
    name: str
    exe_path: str | None
    process_count: int = 0
    private_bytes: int = 0
    working_set_bytes: int = 0
    cpu_percent: float = 0.0
    cpu_time_sec: float = 0.0
    pids: list[int] = field(default_factory=list)


def _sample_cpu_times() -> dict[int, float]:
    times: dict[int, float] = {}
    for proc in psutil.process_iter(["pid", "cpu_times"]):
        try:
            pid = int(proc.info.get("pid") or 0)
            if pid <= 0:
                continue
            ct = proc.info.get("cpu_times")
            if ct is not None:
                times[pid] = float(ct.user) + float(ct.system)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return times


def get_grouped_processes(
    top_n: int = 15,
    sort_by: Literal["memory", "cpu", "count"] = "memory",
    cpu_sample_ms: int = 250,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """Group running processes by executable path/name with Private Bytes and CPU%."""
    tool_name = "get_grouped_processes"
    elevated = is_elevated()

    if sort_by not in _VALID_SORTS:
        return make_error_response(
            tool=tool_name,
            error=f"Invalid sort_by value '{sort_by}'.",
            hint="Use one of: 'memory', 'cpu', 'count'.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    limit = clamp_limit(top_n)
    sample_ms = clamp_sample_ms(cpu_sample_ms)
    warnings: list[str] = []

    try:
        cpu_before = _sample_cpu_times() if sample_ms > 0 else {}
        t_start = time.perf_counter()
        if sample_ms > 0:
            time.sleep(sample_ms / 1000.0)
        t_end = time.perf_counter()
        elapsed_sec = max(0.001, t_end - t_start)
        logical_cpus = os.cpu_count() or 1

        groups: dict[str, _GroupAccumulator] = {}
        total_processes = 0
        total_private_bytes = 0
        access_denied_count = 0

        for proc in psutil.process_iter(["pid", "name", "exe", "memory_info", "cpu_times"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                if pid <= 0:
                    continue

                total_processes += 1
                name = str(info.get("name") or f"pid_{pid}")
                exe_path = info.get("exe")
                mem_info = info.get("memory_info")
                cpu_times = info.get("cpu_times")

                is_protected = False
                if mem_info is None:
                    is_protected = True
                    priv = 0
                    rss = 0
                else:
                    priv = int(getattr(mem_info, "private", None) or getattr(mem_info, "rss", 0))
                    rss = int(getattr(mem_info, "rss", 0))

                if exe_path is None and pid > 4 and name.lower() not in _KERNEL_VIRTUAL_PROCS:
                    is_protected = True

                if is_protected:
                    access_denied_count += 1

                total_private_bytes += priv

                cpu_sec = 0.0
                proc_cpu_pct = 0.0
                if cpu_times is not None:
                    cpu_sec = float(cpu_times.user) + float(cpu_times.system)
                    if sample_ms > 0 and pid in cpu_before:
                        delta = max(0.0, cpu_sec - cpu_before[pid])
                        proc_cpu_pct = (delta / elapsed_sec / logical_cpus) * 100.0

                key = exe_path.lower() if exe_path else name.lower()
                acc = groups.get(key)
                if acc is None:
                    acc = _GroupAccumulator(name=name, exe_path=exe_path)
                    groups[key] = acc
                elif acc.exe_path is None and exe_path is not None:
                    acc.exe_path = exe_path

                acc.process_count += 1
                acc.private_bytes += priv
                acc.working_set_bytes += rss
                acc.cpu_percent += proc_cpu_pct
                acc.cpu_time_sec += cpu_sec
                acc.pids.append(pid)
            except psutil.AccessDenied:
                access_denied_count += 1
                continue
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue

        if access_denied_count > 0:
            warnings.append(
                f"Memory/path could not be read for {access_denied_count} protected processes "
                "due to AccessDenied; run elevated for full visibility."
            )

        mb = 1024 * 1024
        items = [
            ProcessGroupItem(
                name=acc.name,
                exe_path=acc.exe_path,
                process_count=acc.process_count,
                private_mb=round(acc.private_bytes / mb, 1),
                working_set_sum_mb=round(acc.working_set_bytes / mb, 1),
                cpu_percent=round(acc.cpu_percent, 1),
                cpu_time_sec=round(acc.cpu_time_sec, 1),
                sample_pids=sorted(acc.pids)[:5],
            )
            for acc in groups.values()
        ]

        if sort_by == "memory":
            items.sort(key=lambda g: (g.private_mb, g.working_set_sum_mb), reverse=True)
        elif sort_by == "cpu":
            items.sort(key=lambda g: (g.cpu_percent, g.cpu_time_sec), reverse=True)
        else:
            items.sort(key=lambda g: (g.process_count, g.private_mb), reverse=True)

        total_matched = len(items)
        returned = items[:limit]

        data = GroupedProcessesData(
            sort_by=sort_by,
            cpu_sample_ms=sample_ms,
            memory_metric_note=_MEMORY_METRIC_NOTE,
            summary=ProcessSummary(
                total_process_count=total_processes,
                total_group_count=total_matched,
                total_private_mb=round(total_private_bytes / mb, 1),
                access_denied_count=access_denied_count,
            ),
            groups=returned,
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            truncated=total_matched > len(returned),
            total_matched=total_matched,
            returned_count=len(returned),
            warnings=warnings,
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to collect grouped processes: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            warnings=warnings,
        )
