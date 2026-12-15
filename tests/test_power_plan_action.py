"""Unit tests for reversible set_power_plan action."""

from __future__ import annotations

from pathlib import Path

from win_doctor_mcp.actions import power_actions, rollback_actions
from win_doctor_mcp.collectors.health import PowerPlanInfo


def test_set_power_plan_dry_run_apply_and_rollback(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(power_actions, "is_windows", lambda: True)
    monkeypatch.setattr(power_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(rollback_actions, "is_windows", lambda: True)
    monkeypatch.setattr(rollback_actions, "is_elevated", lambda: False)
    monkeypatch.setattr(
        power_actions,
        "_read_active_power_plan",
        lambda: (
            PowerPlanInfo(guid="a1841308-3541-4fab-bc81-f71556f20b4a", name="Power saver"),
            None,
        ),
    )

    applied_guids: list[str] = []
    monkeypatch.setattr(power_actions, "apply_power_plan_guid", lambda g: applied_guids.append(g))
    monkeypatch.setattr(
        rollback_actions, "apply_power_plan_guid", lambda g: applied_guids.append(g)
    )

    preview = power_actions.set_power_plan("Balanced", dry_run=True, storage_dir=tmp_path)
    assert preview["ok"] is True
    assert preview["data"]["applied"] is False
    assert preview["data"]["planned_state"]["guid"] == "381b4222-f694-41f0-9685-ff5bb260df2e"
    assert applied_guids == []

    applied = power_actions.set_power_plan("Balanced", dry_run=False, storage_dir=tmp_path)
    assert applied["ok"] is True
    assert applied["data"]["applied"] is True
    assert applied_guids == ["381b4222-f694-41f0-9685-ff5bb260df2e"]

    rb = rollback_actions.rollback_change("last", dry_run=False, storage_dir=tmp_path)
    assert rb["ok"] is True
    assert rb["data"]["rolled_back"] is True
    assert applied_guids == [
        "381b4222-f694-41f0-9685-ff5bb260df2e",
        "a1841308-3541-4fab-bc81-f71556f20b4a",
    ]


def test_set_power_plan_rejects_invalid_name() -> None:
    resp = power_actions.set_power_plan("Turbo")  # type: ignore[arg-type]
    assert resp["ok"] is False
    assert "Unsupported power plan" in resp["error"]
