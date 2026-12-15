"""Unit tests for get_system_health_overview and powercfg GUID parsing."""

from __future__ import annotations

from types import SimpleNamespace

from win_doctor_mcp.collectors import health


def test_parse_power_plan_output_locale_independent() -> None:
    turkish_out = "Etkin Güç Düzeni GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Dengeli)"
    plan = health.parse_power_plan_output(turkish_out)
    assert plan.guid == "381b4222-f694-41f0-9685-ff5bb260df2e"
    assert plan.name == "Balanced"

    saver = health.parse_power_plan_output(
        "Power Scheme GUID: A1841308-3541-4FAB-BC81-F71556F20B4A  (Power saver)"
    )
    assert saver.name == "Power saver"

    custom = health.parse_power_plan_output(
        "Güç Düzeni: 11111111-2222-3333-4444-555555555555 (Özel Plan)"
    )
    assert custom.name == "Custom (11111111-2222-3333-4444-555555555555)"


def test_health_overview_signals(monkeypatch) -> None:
    monkeypatch.setattr(
        health,
        "_read_active_power_plan",
        lambda: (
            health.PowerPlanInfo(guid="a1841308-3541-4fab-bc81-f71556f20b4a", name="Power saver"),
            None,
        ),
    )
    monkeypatch.setattr(health, "_read_fast_startup_enabled", lambda: True)
    monkeypatch.setattr(
        health,
        "_read_pagefile_info",
        lambda: (
            health.PagefileInfo(allocated_mb=8192.0, current_usage_mb=1024.0, peak_usage_mb=2048.0),
            None,
        ),
    )
    monkeypatch.setattr(
        health,
        "_collect_disks",
        lambda: [
            health.DiskUsageItem(
                mountpoint="C:\\",
                total_gb=500.0,
                used_gb=490.0,
                free_gb=10.0,
                used_percent=98.0,
            )
        ],
    )
    monkeypatch.setattr(health.psutil, "boot_time", lambda: 1000.0)
    monkeypatch.setattr(health.time, "time", lambda: 1000.0 + 200 * 3600.0)

    snapshots = iter(
        [
            {42: ("HeavyApp.exe", 0, 0)},
            {42: ("HeavyApp.exe", 50 * 1024 * 1024, 10 * 1024 * 1024)},
        ]
    )
    monkeypatch.setattr(health, "_snapshot_process_io", lambda: next(snapshots))
    perf_vals = iter([10.0, 11.0])
    monkeypatch.setattr(health.time, "perf_counter", lambda: next(perf_vals))
    monkeypatch.setenv("SystemDrive", "C:")

    resp = health.get_system_health_overview(io_sample_ms=0)
    assert resp["ok"] is True
    # io_sample_ms=0 means top_disk_io_processes is empty; test non-zero io_sample_ms separately
    signals = resp["data"]["signals"]
    assert any(s.startswith("power_plan_is_power_saver:") for s in signals)
    assert any(s.startswith("system_drive_low_space:") for s in signals)
    assert any(s.startswith("high_uptime_with_fast_startup:") for s in signals)


def test_health_overview_disk_io_delta(monkeypatch) -> None:
    monkeypatch.setattr(
        health,
        "_read_active_power_plan",
        lambda: (
            health.PowerPlanInfo(guid="381b4222-f694-41f0-9685-ff5bb260df2e", name="Balanced"),
            None,
        ),
    )
    monkeypatch.setattr(health, "_read_fast_startup_enabled", lambda: False)
    monkeypatch.setattr(health, "_read_pagefile_info", lambda: (None, None))
    monkeypatch.setattr(health, "_collect_disks", lambda: [])
    monkeypatch.setattr(health.psutil, "boot_time", lambda: 1000.0)
    monkeypatch.setattr(health.time, "time", lambda: 2000.0)
    monkeypatch.setattr(health.time, "sleep", lambda _s: None)

    mb = 1024 * 1024
    snapshots = iter(
        [
            {101: ("Writer.exe", 10 * mb, 5 * mb)},
            {101: ("Writer.exe", 40 * mb, 15 * mb)},
        ]
    )
    monkeypatch.setattr(health, "_snapshot_process_io", lambda: next(snapshots))
    perf_vals = iter([100.0, 100.5, 101.0])
    monkeypatch.setattr(health.time, "perf_counter", lambda: next(perf_vals))

    resp = health.get_system_health_overview(io_sample_ms=500)
    assert resp["ok"] is True
    top = resp["data"]["top_disk_io_processes"]
    assert len(top) == 1
    assert top[0]["name"] == "Writer.exe"
    assert top[0]["total_mb_s"] == 40.0
    assert any(s.startswith("heavy_disk_io_process:") for s in resp["data"]["signals"])
    assert isinstance(SimpleNamespace(**resp["data"]), SimpleNamespace)
