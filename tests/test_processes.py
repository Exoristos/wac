"""Unit tests for get_grouped_processes."""

from __future__ import annotations

from types import SimpleNamespace

import psutil

from win_doctor_mcp.collectors import processes


class _FakeProc:
    def __init__(self, info: dict) -> None:
        self.info = info


def test_grouped_processes_dedup_and_access_denied(monkeypatch) -> None:
    mb = 1024 * 1024
    pass1 = [
        _FakeProc({"pid": 0, "cpu_times": SimpleNamespace(user=100.0, system=0.0)}),
        _FakeProc({"pid": 10, "cpu_times": SimpleNamespace(user=1.0, system=1.0)}),
        _FakeProc({"pid": 20, "cpu_times": SimpleNamespace(user=2.0, system=1.0)}),
        _FakeProc({"pid": 30, "cpu_times": None}),
    ]
    pass2 = [
        _FakeProc(
            {
                "pid": 0,
                "name": "System Idle Process",
                "exe": None,
                "memory_info": SimpleNamespace(private=0, rss=0),
                "cpu_times": SimpleNamespace(user=200.0, system=0.0),
            }
        ),
        _FakeProc(
            {
                "pid": 10,
                "name": "chrome.exe",
                "exe": r"C:\Program Files\Google\Chrome\chrome.exe",
                "memory_info": SimpleNamespace(private=100 * mb, rss=300 * mb),
                "cpu_times": SimpleNamespace(user=1.5, system=1.5),
            }
        ),
        _FakeProc(
            {
                "pid": 20,
                "name": "chrome.exe",
                "exe": r"C:\Program Files\Google\Chrome\chrome.exe",
                "memory_info": SimpleNamespace(private=150 * mb, rss=350 * mb),
                "cpu_times": SimpleNamespace(user=2.0, system=1.0),
            }
        ),
        _FakeProc(
            {
                "pid": 30,
                "name": "csrss.exe",
                "exe": None,
                "memory_info": None,
                "cpu_times": None,
            }
        ),
    ]
    calls = iter([pass1, pass2])
    monkeypatch.setattr(processes.psutil, "process_iter", lambda _attrs=None: next(calls))
    monkeypatch.setattr(processes.time, "sleep", lambda _s: None)
    perf_vals = iter([10.0, 10.5])
    monkeypatch.setattr(processes.time, "perf_counter", lambda: next(perf_vals))
    monkeypatch.setattr(processes.os, "cpu_count", lambda: 4)

    resp = processes.get_grouped_processes(top_n=1, sort_by="memory", cpu_sample_ms=250)
    assert resp["ok"] is True
    assert resp["truncated"] is True
    assert resp["total_matched"] == 2
    assert resp["returned_count"] == 1
    assert resp["data"]["summary"]["access_denied_count"] == 1
    assert len(resp["warnings"]) == 1

    grp = resp["data"]["groups"][0]
    assert grp["name"] == "chrome.exe"
    assert grp["process_count"] == 2
    assert grp["private_mb"] == 250.0
    assert grp["working_set_sum_mb"] == 650.0
    assert grp["cpu_percent"] == 50.0
    assert grp["sample_pids"] == [10, 20]


def test_grouped_processes_invalid_sort() -> None:
    resp = processes.get_grouped_processes(sort_by="invalid")  # type: ignore[arg-type]
    assert resp["ok"] is False
    assert "Invalid sort_by" in resp["error"]
    assert isinstance(psutil.AccessDenied, type)


def test_grouped_processes_counts_unreadable_exe_except_kernel_virtual(monkeypatch) -> None:
    mb = 1024 * 1024
    pass2 = [
        _FakeProc(
            {
                "pid": 4,
                "name": "System",
                "exe": None,
                "memory_info": SimpleNamespace(private=2 * mb, rss=2 * mb),
                "cpu_times": None,
            }
        ),
        _FakeProc(
            {
                "pid": 99,
                "name": "Registry",
                "exe": None,
                "memory_info": SimpleNamespace(private=40 * mb, rss=40 * mb),
                "cpu_times": None,
            }
        ),
        _FakeProc(
            {
                "pid": 888,
                "name": "vgtray.exe",
                "exe": None,
                "memory_info": SimpleNamespace(private=30 * mb, rss=30 * mb),
                "cpu_times": None,
            }
        ),
    ]
    monkeypatch.setattr(processes.psutil, "process_iter", lambda _attrs=None: pass2)

    resp = processes.get_grouped_processes(top_n=10, sort_by="memory", cpu_sample_ms=0)
    assert resp["ok"] is True
    assert resp["data"]["summary"]["access_denied_count"] == 1
    assert len(resp["warnings"]) == 1
