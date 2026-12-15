"""Unit tests for get_scheduled_tasks."""

from __future__ import annotations

from win_doctor_mcp.collectors import scheduled_tasks
from win_doctor_mcp.platform.powershell import parse_ps_json_list


def test_scheduled_tasks_single_object_and_triggers(monkeypatch) -> None:
    raw_single = (
        '{"TaskName":"TürkçeGörev","TaskPath":"\\\\Vendor\\\\",'
        '"State":"Ready","Author":"Vendor Corp",'
        '"Triggers":["MSFT_TaskLogonTrigger","Periodic","MSFT_TaskDailyTrigger"],'
        '"Execute":"C:\\\\Program Files\\\\Şirket\\\\tool.exe",'
        '"Arguments":"' + ("x" * 250) + '"}'
    )
    rows = parse_ps_json_list(raw_single)
    monkeypatch.setattr(scheduled_tasks, "is_windows", lambda: True)
    monkeypatch.setattr(scheduled_tasks, "run_powershell_json_list", lambda _s, timeout=15.0: rows)

    resp = scheduled_tasks.get_scheduled_tasks(limit=30, include_disabled=False)
    assert resp["ok"] is True
    assert resp["total_matched"] == 1
    task = resp["data"]["tasks"][0]
    assert task["task_name"] == "TürkçeGörev"
    assert task["triggers"] == ["Logon", "Periodic", "Daily"]
    assert len(task["arguments"]) == 200
    assert task["arguments"].endswith("...")


def test_scheduled_tasks_include_disabled_filtering(monkeypatch) -> None:
    rows = [
        {
            "TaskName": "ActiveTask",
            "TaskPath": "\\",
            "State": "Ready",
            "Triggers": ["MSFT_TaskBootTrigger"],
        },
        {
            "TaskName": "OffTask",
            "TaskPath": "\\",
            "State": "Disabled",
            "Triggers": ["MSFT_TaskLogonTrigger"],
        },
    ]
    monkeypatch.setattr(scheduled_tasks, "is_windows", lambda: True)
    monkeypatch.setattr(scheduled_tasks, "run_powershell_json_list", lambda _s, timeout=15.0: rows)

    resp_active = scheduled_tasks.get_scheduled_tasks(include_disabled=False)
    assert resp_active["total_matched"] == 1
    assert resp_active["data"]["summary"]["ready_or_running_count"] == 1
    assert resp_active["data"]["summary"]["disabled_count"] == 1

    resp_all = scheduled_tasks.get_scheduled_tasks(include_disabled=True)
    assert resp_all["total_matched"] == 2
