"""Unit tests for get_disk_cleanup_candidates and run_disk_cleanup."""

from __future__ import annotations

import os
import time
from pathlib import Path

from win_doctor_mcp.actions import cleanup_actions, power_actions, rollback_actions
from win_doctor_mcp.collectors import disk_cleanup
from win_doctor_mcp.collectors.disk_cleanup import CleanupTargetPaths
from win_doctor_mcp.collectors.health import PowerPlanInfo


def _make_test_paths(tmp_path: Path) -> CleanupTargetPaths:
    root = tmp_path / "sysdrive"
    root.mkdir(parents=True, exist_ok=True)
    return CleanupTargetPaths(
        user_temp=tmp_path / "user_temp",
        crash_dumps=tmp_path / "crash_dumps",
        wer_reports=(tmp_path / "wer_archive", tmp_path / "wer_queue"),
        shader_cache=tmp_path / "d3d_cache",
        pip_cache=tmp_path / "pip_cache",
        uv_cache=tmp_path / "uv_cache",
        npm_cache=tmp_path / "npm_cache",
        windows_temp=tmp_path / "win_temp",
        windows_update_download=tmp_path / "wu_download",
        delivery_opt_cache=tmp_path / "do_cache",
        system_drive_root=root,
    )


def test_get_disk_cleanup_candidates_measures_dirs_and_system_files(
    tmp_path: Path, monkeypatch
) -> None:
    paths = _make_test_paths(tmp_path)
    paths.user_temp.mkdir()
    (paths.user_temp / "old.tmp").write_bytes(b"x" * (1024 * 1024))
    paths.crash_dumps.mkdir()
    (paths.crash_dumps / "app.dmp").write_bytes(b"y" * (2 * 1024 * 1024))
    (paths.system_drive_root / "hiberfil.sys").write_bytes(b"z" * 1024)

    monkeypatch.setattr(disk_cleanup, "query_recycle_bin", lambda _r="C:\\": (12.5, 3))
    monkeypatch.setattr(disk_cleanup, "get_system_drive_free_gb", lambda _r=None: 25.4)

    resp = disk_cleanup.get_disk_cleanup_candidates(paths=paths)
    assert resp["ok"] is True
    assert resp["total_matched"] == 9
    assert resp["data"]["summary"]["system_drive_free_gb"] == 25.4
    assert resp["data"]["summary"]["non_elevated_reclaimable_mb"] >= 15.5

    by_target = {c["target"]: c for c in resp["data"]["candidates"]}
    assert by_target["user_temp"]["size_mb"] == 1.0
    assert by_target["crash_dumps_and_wer"]["size_mb"] == 2.0
    assert by_target["recycle_bin"]["size_mb"] == 12.5
    assert by_target["dism_component_cleanup"]["size_mb"] is None
    assert len(resp["data"]["system_files"]) == 1
    assert resp["data"]["system_files"][0]["name"] == "hiberfil.sys"


def test_run_disk_cleanup_rejects_invalid_and_elevated_when_unprivileged(
    tmp_path: Path, monkeypatch
) -> None:
    paths = _make_test_paths(tmp_path)
    monkeypatch.setattr(cleanup_actions, "is_windows", lambda: True)
    monkeypatch.setattr(cleanup_actions, "is_elevated", lambda: False)

    empty_res = cleanup_actions.run_disk_cleanup([], dry_run=True, paths=paths)
    assert empty_res["ok"] is False

    bad_res = cleanup_actions.run_disk_cleanup(["C:\\Users\\foo"], dry_run=False, paths=paths)
    assert bad_res["ok"] is False
    assert "Unsupported cleanup target" in bad_res["error"]

    admin_res = cleanup_actions.run_disk_cleanup(
        ["user_temp", "windows_update_cache"],
        dry_run=False,
        paths=paths,
        storage_dir=tmp_path / "journal",
    )
    assert admin_res["ok"] is False
    assert admin_res["requires_elevation"] is True
    assert "wuauserv" in admin_res["manual_commands"]["apply"]


def test_run_disk_cleanup_respects_min_age_and_audit_rollback_behavior(
    tmp_path: Path, monkeypatch
) -> None:
    paths = _make_test_paths(tmp_path)
    paths.user_temp.mkdir()
    old_file = paths.user_temp / "stale.tmp"
    old_file.write_bytes(b"a" * (1024 * 1024))
    old_ts = time.time() - (3 * 86400)
    os.utime(old_file, (old_ts, old_ts))

    fresh_file = paths.user_temp / "active.tmp"
    fresh_file.write_bytes(b"b" * 1024)

    monkeypatch.setattr(cleanup_actions, "is_windows", lambda: True)
    monkeypatch.setattr(cleanup_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(cleanup_actions, "get_system_drive_free_gb", lambda _r=None: 10.0)
    monkeypatch.setattr(disk_cleanup, "query_recycle_bin", lambda _r="C:\\": (0.0, 0))
    monkeypatch.setattr(disk_cleanup, "get_system_drive_free_gb", lambda _r=None: 10.0)

    journal_dir = tmp_path / "journal"
    # Create an earlier reversible power-plan change first
    monkeypatch.setattr(power_actions, "is_windows", lambda: True)
    monkeypatch.setattr(power_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(
        power_actions,
        "_read_active_power_plan",
        lambda: (
            PowerPlanInfo(guid="8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", name="High performance"),
            None,
        ),
    )
    monkeypatch.setattr(power_actions, "apply_power_plan_guid", lambda _g: None)
    power_actions.set_power_plan("Balanced", dry_run=False, storage_dir=journal_dir)

    preview = cleanup_actions.run_disk_cleanup(
        ["user_temp"], dry_run=True, min_age_days=1, storage_dir=journal_dir, paths=paths
    )
    assert preview["ok"] is True
    assert preview["data"]["reversible"] is False
    assert preview["data"]["total_estimated_mb"] == 1.0

    applied = cleanup_actions.run_disk_cleanup(
        ["user_temp"], dry_run=False, min_age_days=1, storage_dir=journal_dir, paths=paths
    )
    assert applied["ok"] is True
    assert applied["data"]["applied"] is True
    assert applied["data"]["total_freed_mb"] == 1.0
    assert not old_file.exists()
    assert fresh_file.exists()

    # Rolling back the cleanup ID explicitly reports non-reversible
    rb_direct = rollback_actions.rollback_change(
        applied["data"]["change_id"], dry_run=False, storage_dir=journal_dir
    )
    assert rb_direct["ok"] is False
    assert "cannot be rolled back" in rb_direct["error"]

    # rollback_change("last") skips the non-reversible cleanup and rolls back the power plan!
    monkeypatch.setattr(rollback_actions, "is_windows", lambda: True)
    restored_guids: list[str] = []
    monkeypatch.setattr(
        rollback_actions, "apply_power_plan_guid", lambda g: restored_guids.append(g)
    )
    rb_last = rollback_actions.rollback_change("last", dry_run=False, storage_dir=journal_dir)
    assert rb_last["ok"] is True
    assert rb_last["data"]["action_type"] == "set_power_plan"
    assert restored_guids == ["8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"]
