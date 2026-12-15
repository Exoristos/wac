"""Unit tests for save_baseline_snapshot and compare_with_baseline."""

from __future__ import annotations

from pathlib import Path

from win_doctor_mcp.collectors import baseline
from win_doctor_mcp.schemas import BaselineSnapshotMetrics


def test_baseline_save_and_compare_deltas(tmp_path: Path, monkeypatch) -> None:
    # Missing baseline first
    missing = baseline.compare_with_baseline(storage_dir=tmp_path)
    assert missing["ok"] is False
    assert "No baseline snapshot" in missing["error"]

    snapshots = iter(
        [
            (
                BaselineSnapshotMetrics(
                    physical_used_mb=13000.0,
                    physical_available_mb=3000.0,
                    commit_used_mb=18000.0,
                    non_paged_pool_mb=850.0,
                    process_count=240,
                    running_third_party_services=25,
                    enabled_startup_items=10,
                    system_drive_free_gb=50.0,
                ),
                [],
            ),
            (
                BaselineSnapshotMetrics(
                    physical_used_mb=11500.0,
                    physical_available_mb=4500.0,
                    commit_used_mb=16000.0,
                    non_paged_pool_mb=800.0,
                    process_count=210,
                    running_third_party_services=20,
                    enabled_startup_items=6,
                    system_drive_free_gb=50.5,
                ),
                [],
            ),
        ]
    )
    monkeypatch.setattr(
        baseline,
        "_collect_current_snapshot",
        lambda *, actions_enabled: next(snapshots),
    )

    saved = baseline.save_baseline_snapshot(label="before", storage_dir=tmp_path)
    assert saved["ok"] is True
    assert saved["data"]["label"] == "before"
    assert (tmp_path / "baseline.json").is_file()

    compared = baseline.compare_with_baseline(storage_dir=tmp_path)
    assert compared["ok"] is True
    deltas = compared["data"]["deltas"]
    assert deltas["physical_used_mb"] == -1500.0
    assert deltas["physical_available_mb"] == 1500.0
    assert deltas["commit_used_mb"] == -2000.0
    assert deltas["non_paged_pool_mb"] == -50.0
    assert deltas["process_count"] == -30
    assert deltas["running_third_party_services"] == -5
    assert deltas["enabled_startup_items"] == -4
    assert deltas["system_drive_free_gb"] == 0.5
