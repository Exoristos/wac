"""Tests for Pydantic v2 schemas, clamping helpers, and response envelopes."""

from __future__ import annotations

import re

from win_doctor_mcp.schemas import (
    BaselineSnapshotMetrics,
    CompareBaselineData,
    HealthOverviewData,
    ManualCommands,
    MemoryBreakdownData,
    PowerPlanInfo,
    SaveBaselineData,
    clamp_limit,
    clamp_sample_ms,
    make_error_response,
    make_success_response,
    utc_now_iso,
)


def test_clamp_helpers() -> None:
    assert clamp_limit(0) == 1
    assert clamp_limit(-50) == 1
    assert clamp_limit(15) == 15
    assert clamp_limit(999) == 100
    assert clamp_limit(5, minimum=1, maximum=10) == 5

    assert clamp_sample_ms(-100) == 0
    assert clamp_sample_ms(250) == 250
    assert clamp_sample_ms(5000) == 1000


def test_utc_now_iso_format() -> None:
    ts = utc_now_iso()
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", ts)


def test_make_success_response_excludes_error_fields() -> None:
    data = HealthOverviewData(
        uptime_hours=12.5,
        fast_startup_enabled=True,
        power_plan=PowerPlanInfo(guid="381b4222-f694-41f0-9685-ff5bb260df2e", name="Balanced"),
        disks=[],
        pagefile=None,
        top_disk_io_processes=[],
        signals=[],
    )
    resp = make_success_response(
        tool="get_system_health_overview",
        data=data,
        is_elevated=False,
        actions_enabled=False,
    )
    assert resp["ok"] is True
    assert resp["tool"] == "get_system_health_overview"
    assert resp["truncated"] is False
    assert resp["total_matched"] == 1
    assert resp["returned_count"] == 1
    assert resp["warnings"] == []
    assert "error" not in resp
    assert "requires_elevation" not in resp
    assert "blocked_by_guardrail" not in resp
    assert "manual_commands" not in resp
    assert resp["data"]["power_plan"]["name"] == "Balanced"


def test_make_error_response_with_elevation_and_commands() -> None:
    resp = make_error_response(
        tool="set_service_startup",
        error="Administrator privileges are required.",
        hint="Run as Admin.",
        is_elevated=False,
        actions_enabled=True,
        requires_elevation=True,
        blocked_by_guardrail=False,
        manual_commands=ManualCommands(
            apply="Set-Service -Name 'Foo' -StartupType Manual",
            rollback="Set-Service -Name 'Foo' -StartupType Auto",
        ),
    )
    assert resp["ok"] is False
    assert resp["requires_elevation"] is True
    assert resp["blocked_by_guardrail"] is False
    assert "data" not in resp
    assert resp["manual_commands"]["apply"] == "Set-Service -Name 'Foo' -StartupType Manual"
    assert resp["manual_commands"]["rollback"] == "Set-Service -Name 'Foo' -StartupType Auto"


def test_memory_and_baseline_models_roundtrip() -> None:
    mem = MemoryBreakdownData(
        physical={
            "total_mb": 16384.0,
            "total_gb": 16.0,
            "available_mb": 4096.0,
            "used_mb": 12288.0,
            "used_percent": 75.0,
            "system_cache_mb": 2048.0,
        },
        commit_charge={
            "committed_mb": 15000.0,
            "limit_mb": 24000.0,
            "peak_mb": 18000.0,
            "used_percent": 62.5,
        },
        kernel_pools={"total_mb": 900.0, "paged_mb": 500.0, "non_paged_mb": 400.0},
        system_counts={"processes": 200, "threads": 3000, "handles": 100000},
        signals=[],
    )
    assert mem.physical.total_gb == 16.0

    snap = BaselineSnapshotMetrics(
        physical_used_mb=12000.0,
        physical_available_mb=4000.0,
        commit_used_mb=15000.0,
        non_paged_pool_mb=400.0,
        process_count=200,
        running_third_party_services=10,
        enabled_startup_items=5,
        system_drive_free_gb=120.5,
    )
    save_data = SaveBaselineData(label="before", saved_to="C:\\temp\\baseline.json", snapshot=snap)
    assert save_data.snapshot.process_count == 200

    cmp_data = CompareBaselineData(
        baseline_label="before",
        baseline_collected_at="2026-12-15T11:30:00Z",
        deltas={"physical_used_mb": -500.0},
    )
    assert cmp_data.deltas["physical_used_mb"] == -500.0
