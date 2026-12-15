"""Unit tests for history journal, dry_run previews, elevation fallback, and rollback."""

from __future__ import annotations

from pathlib import Path

from win_doctor_mcp.actions import rollback_actions, service_actions, startup_actions, task_actions
from win_doctor_mcp.platform.file_version import FileVersionInfo
from win_doctor_mcp.platform.powershell import PowerShellError


def test_set_service_startup_guardrail_and_elevation_and_dry_run(
    tmp_path: Path, monkeypatch
) -> None:
    # Guardrail blocks WinDefend immediately
    blocked = service_actions.set_service_startup(
        "WinDefend", "Disabled", dry_run=False, storage_dir=tmp_path
    )
    assert blocked["ok"] is False
    assert blocked["blocked_by_guardrail"] is True

    # Non-Microsoft service in dry_run=True and dry_run=False without elevation
    monkeypatch.setattr(service_actions, "is_windows", lambda: True)
    monkeypatch.setattr(service_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(
        service_actions,
        "run_powershell_json_object",
        lambda _s, timeout=15.0: {
            "Name": "ArmouryCrateService",
            "DisplayName": "ARMOURY CRATE Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r'"C:\Program Files\ASUS\ArmouryCrate.exe"',
            "DelayedAutoStart": True,
        },
    )
    monkeypatch.setattr(
        service_actions,
        "get_file_version_info",
        lambda _p: FileVersionInfo(company_name="ASUSTeK Computer Inc."),
    )

    preview = service_actions.set_service_startup(
        "ArmouryCrateService", "Manual", dry_run=True, storage_dir=tmp_path
    )
    assert preview["ok"] is True
    assert preview["data"]["dry_run"] is True
    assert preview["data"]["applied"] is False
    assert preview["data"]["requires_elevation"] is True
    assert "delayed-auto" in preview["data"]["manual_commands"]["rollback"]

    unpriv = service_actions.set_service_startup(
        "ArmouryCrateService", "Manual", dry_run=False, storage_dir=tmp_path
    )
    assert unpriv["ok"] is False
    assert unpriv["requires_elevation"] is True
    assert unpriv["blocked_by_guardrail"] is False
    assert (
        "Set-Service -Name 'ArmouryCrateService' -StartupType Manual"
        in unpriv["manual_commands"]["apply"]
    )


def test_startup_action_preserves_bytes_and_rolls_back(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(startup_actions, "is_windows", lambda: True)
    monkeypatch.setattr(startup_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(rollback_actions, "is_windows", lambda: True)
    monkeypatch.setattr(rollback_actions, "is_elevated", lambda: False)

    reg_store: dict[str, bytes | None] = {
        "Steam": b"\x02\x00\x00\x00\xaa\xbb\xcc\xdd\xee\xff\x11\x22"
    }
    monkeypatch.setattr(
        startup_actions,
        "_find_item_command",
        lambda _spec, name: (
            r'"C:\Program Files (x86)\Steam\steam.exe"' if name == "Steam" else None
        ),
    )
    monkeypatch.setattr(
        startup_actions,
        "get_file_version_info",
        lambda _p: FileVersionInfo(company_name="Valve Corporation"),
    )
    monkeypatch.setattr(
        startup_actions,
        "read_startup_approved_bytes",
        lambda _spec, name: reg_store.get(name),
    )

    def _fake_write(_spec, name: str, raw_bytes: bytes | None) -> None:
        reg_store[name] = raw_bytes

    monkeypatch.setattr(startup_actions, "write_startup_approved_bytes", _fake_write)
    monkeypatch.setattr(rollback_actions, "write_startup_approved_bytes", _fake_write)

    applied = startup_actions.set_startup_item_enabled(
        "Steam", r"HKCU\Run", enabled=False, dry_run=False, storage_dir=tmp_path
    )
    assert applied["ok"] is True
    assert applied["data"]["applied"] is True
    # First byte changed to 0x03, trailing 8+3 bytes preserved
    assert reg_store["Steam"] == b"\x03\x00\x00\x00\xaa\xbb\xcc\xdd\xee\xff\x11\x22"

    hist = rollback_actions.list_change_history(limit=10, storage_dir=tmp_path)
    assert hist["ok"] is True
    assert hist["total_matched"] == 1
    assert hist["data"]["entries"][0]["rolled_back"] is False

    rb = rollback_actions.rollback_change("last", dry_run=False, storage_dir=tmp_path)
    assert rb["ok"] is True
    assert rb["data"]["rolled_back"] is True
    assert reg_store["Steam"] == b"\x02\x00\x00\x00\xaa\xbb\xcc\xdd\xee\xff\x11\x22"

    # History line preserved and marked rolled_back=True
    hist_after = rollback_actions.list_change_history(limit=10, storage_dir=tmp_path)
    assert hist_after["total_matched"] == 1
    assert hist_after["data"]["entries"][0]["rolled_back"] is True
    assert hist_after["data"]["entries"][0]["rollback_timestamp"] is not None

    # Calling rollback_change("last") again finds no pending changes
    no_more = rollback_actions.rollback_change("last", dry_run=False, storage_dir=tmp_path)
    assert no_more["ok"] is False


def test_task_action_and_service_elevated_rollback(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(task_actions, "is_windows", lambda: True)
    monkeypatch.setattr(task_actions, "is_elevated", lambda: True)
    monkeypatch.setattr(rollback_actions, "is_windows", lambda: True)
    monkeypatch.setattr(rollback_actions, "is_elevated", lambda: True)

    blocked = task_actions.set_scheduled_task_enabled(
        r"\Microsoft\Windows\Update", "Task", enabled=False, dry_run=False, storage_dir=tmp_path
    )
    assert blocked["ok"] is False
    assert blocked["blocked_by_guardrail"] is True

    monkeypatch.setattr(
        task_actions,
        "run_powershell_json_object",
        lambda _s, timeout=15.0: {
            "TaskName": "VendorTask",
            "TaskPath": "\\Vendor\\",
            "State": "Ready",
            "Author": "Vendor Corp",
        },
    )
    calls: list[tuple[str, str, bool]] = []
    monkeypatch.setattr(
        task_actions,
        "apply_scheduled_task_enabled",
        lambda p, n, e: calls.append((p, n, e)),
    )
    monkeypatch.setattr(
        rollback_actions,
        "apply_scheduled_task_enabled",
        lambda p, n, e: calls.append((p, n, e)),
    )

    res = task_actions.set_scheduled_task_enabled(
        r"\Vendor", "VendorTask", enabled=False, dry_run=False, storage_dir=tmp_path
    )
    assert res["ok"] is True
    assert calls == [("\\Vendor\\", "VendorTask", False)]

    rb = rollback_actions.rollback_change(
        res["data"]["change_id"], dry_run=False, storage_dir=tmp_path
    )
    assert rb["ok"] is True
    assert calls == [("\\Vendor\\", "VendorTask", False), ("\\Vendor\\", "VendorTask", True)]


def test_service_allows_automatic_and_task_tries_without_elevation(
    tmp_path: Path, monkeypatch
) -> None:
    # 1. set_service_startup accepts "Automatic"
    monkeypatch.setattr(service_actions, "is_windows", lambda: True)
    monkeypatch.setattr(service_actions, "is_elevated", lambda: True)
    monkeypatch.setattr(
        service_actions,
        "run_powershell_json_object",
        lambda _s, timeout=15.0: {
            "Name": "VendorSvc",
            "DisplayName": "Vendor Service",
            "State": "Stopped",
            "StartMode": "Manual",
            "PathName": r'"C:\Program Files\Vendor\svc.exe"',
            "DelayedAutoStart": False,
        },
    )
    monkeypatch.setattr(
        service_actions,
        "get_file_version_info",
        lambda _p: FileVersionInfo(company_name="Vendor Corp"),
    )
    applied_modes: list[tuple[str, str]] = []
    monkeypatch.setattr(
        service_actions,
        "apply_service_startup_mode",
        lambda name, mode, **_kw: applied_modes.append((name, mode)),
    )

    svc_res = service_actions.set_service_startup(
        "VendorSvc", "Automatic", dry_run=False, storage_dir=tmp_path
    )
    assert svc_res["ok"] is True
    assert applied_modes == [("VendorSvc", "Automatic")]

    # 2. User-owned scheduled task succeeds even when is_elevated() is False
    monkeypatch.setattr(task_actions, "is_windows", lambda: True)
    monkeypatch.setattr(task_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(rollback_actions, "is_windows", lambda: True)
    monkeypatch.setattr(rollback_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(
        task_actions,
        "run_powershell_json_object",
        lambda _s, timeout=15.0: {
            "TaskName": "UserTask",
            "TaskPath": "\\",
            "State": "Ready",
            "Author": "Exoristos",
        },
    )
    monkeypatch.setattr(task_actions, "apply_scheduled_task_enabled", lambda _p, _n, _e: None)
    monkeypatch.setattr(rollback_actions, "apply_scheduled_task_enabled", lambda _p, _n, _e: None)

    ok_task = task_actions.set_scheduled_task_enabled(
        "\\", "UserTask", enabled=False, dry_run=False, storage_dir=tmp_path
    )
    assert ok_task["ok"] is True
    assert ok_task["data"]["applied"] is True

    # 3. System-owned scheduled task fails with AccessDenied -> clean elevation fallback + cleanup
    def _deny_task(_p: str, _n: str, _e: bool) -> None:
        raise PowerShellError("Access is denied. (0x80070005)")

    monkeypatch.setattr(task_actions, "apply_scheduled_task_enabled", _deny_task)
    before_hist = rollback_actions.list_change_history(limit=50, storage_dir=tmp_path)
    before_count = before_hist["total_matched"]

    denied_task = task_actions.set_scheduled_task_enabled(
        "\\", "SystemVendorTask", enabled=False, dry_run=False, storage_dir=tmp_path
    )
    assert denied_task["ok"] is False
    assert denied_task["requires_elevation"] is True
    assert "Disable-ScheduledTask" in denied_task["manual_commands"]["apply"]
    after_hist = rollback_actions.list_change_history(limit=50, storage_dir=tmp_path)
    assert after_hist["total_matched"] == before_count
