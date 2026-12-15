"""Tools 9 & 10: Baseline snapshot capture and before/after delta comparison."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import psutil

from win_doctor_mcp.collectors.memory import get_memory_breakdown
from win_doctor_mcp.collectors.services import get_third_party_services
from win_doctor_mcp.collectors.startup import get_startup_items
from win_doctor_mcp.platform.privileges import is_elevated
from win_doctor_mcp.safety.journal import load_baseline, save_baseline
from win_doctor_mcp.schemas import (
    BaselineSnapshotMetrics,
    CompareBaselineData,
    SaveBaselineData,
    make_error_response,
    make_success_response,
    utc_now_iso,
)


def _get_system_drive_free_gb() -> float | None:
    sys_drive = os.environ.get("SYSTEMDRIVE", "C:")
    mount = sys_drive.rstrip("\\") + "\\"
    try:
        usage = psutil.disk_usage(mount)
        return round(usage.free / (1024**3), 1)
    except OSError:
        return None


def _collect_current_snapshot(
    *,
    actions_enabled: bool,
) -> tuple[BaselineSnapshotMetrics, list[str]]:
    warnings: list[str] = []

    mem_resp = get_memory_breakdown(actions_enabled=actions_enabled)
    if not mem_resp.get("ok"):
        raise RuntimeError(mem_resp.get("error") or "Failed to collect memory breakdown.")
    mem_data = mem_resp["data"]

    svc_resp = get_third_party_services(
        limit=100,
        include_stopped_auto=False,
        actions_enabled=actions_enabled,
    )
    if svc_resp.get("ok"):
        running_services = int(svc_resp["data"]["summary"]["running_count"])
    else:
        running_services = 0
        warnings.append(f"Services count unavailable: {svc_resp.get('error')}")

    startup_resp = get_startup_items(
        limit=100,
        include_disabled=False,
        actions_enabled=actions_enabled,
    )
    if startup_resp.get("ok"):
        enabled_startup = int(startup_resp["data"]["summary"]["enabled_count"])
    else:
        enabled_startup = 0
        warnings.append(f"Startup items count unavailable: {startup_resp.get('error')}")

    snap = BaselineSnapshotMetrics(
        physical_used_mb=float(mem_data["physical"]["used_mb"]),
        physical_available_mb=float(mem_data["physical"]["available_mb"]),
        commit_used_mb=float(mem_data["commit_charge"]["committed_mb"]),
        non_paged_pool_mb=float(mem_data["kernel_pools"]["non_paged_mb"]),
        process_count=int(mem_data["system_counts"]["processes"]),
        running_third_party_services=running_services,
        enabled_startup_items=enabled_startup,
        system_drive_free_gb=_get_system_drive_free_gb(),
    )
    return snap, warnings


def save_baseline_snapshot(
    label: str = "before",
    *,
    actions_enabled: bool = False,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Capture a lightweight system baseline snapshot in %LOCALAPPDATA%\\win-doctor-mcp."""
    tool_name = "save_baseline_snapshot"
    elevated = is_elevated()
    clean_label = (label or "before").strip() or "before"

    try:
        snapshot, warnings = _collect_current_snapshot(actions_enabled=actions_enabled)
        collected_at = utc_now_iso()
        record = {
            "label": clean_label,
            "collected_at": collected_at,
            "snapshot": snapshot.model_dump(),
        }
        saved_path = save_baseline(record, storage_dir=storage_dir)
        data = SaveBaselineData(
            label=clean_label,
            saved_to=str(saved_path),
            snapshot=snapshot,
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            warnings=warnings,
            collected_at=collected_at,
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to save baseline snapshot: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )


def compare_with_baseline(
    *,
    actions_enabled: bool = False,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Compare live system metrics against the saved baseline snapshot."""
    tool_name = "compare_with_baseline"
    elevated = is_elevated()

    try:
        baseline = load_baseline(storage_dir=storage_dir)
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to load baseline snapshot: {exc}",
            hint="Call save_baseline_snapshot to create a fresh baseline.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if baseline is None or "snapshot" not in baseline:
        return make_error_response(
            tool=tool_name,
            error="No baseline snapshot found.",
            hint="Call save_baseline_snapshot(label='before') before applying optimizations.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    try:
        current, warnings = _collect_current_snapshot(actions_enabled=actions_enabled)
        base_snap = baseline["snapshot"]
        curr_dict = current.model_dump()

        deltas: dict[str, float | int | None] = {}
        int_fields = {"process_count", "running_third_party_services", "enabled_startup_items"}
        for key, curr_val in curr_dict.items():
            base_val = base_snap.get(key)
            if curr_val is None or base_val is None:
                deltas[key] = None
            elif key in int_fields:
                deltas[key] = int(curr_val) - int(base_val)
            else:
                deltas[key] = round(float(curr_val) - float(base_val), 1)

        data = CompareBaselineData(
            baseline_label=str(baseline.get("label") or "before"),
            baseline_collected_at=str(baseline.get("collected_at") or ""),
            deltas=deltas,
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
            error=f"Failed to compare against baseline: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )
