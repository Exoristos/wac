"""Unit tests for get_memory_breakdown."""

from __future__ import annotations

from win_doctor_mcp.collectors import memory
from win_doctor_mcp.platform.win32_memory import Win32PerformanceSnapshot


def test_memory_breakdown_all_signals(monkeypatch) -> None:
    snap = Win32PerformanceSnapshot(
        page_size_bytes=4096,
        physical_total_mb=16384.0,
        physical_available_mb=1000.0,
        physical_used_mb=15384.0,
        system_cache_mb=2048.0,
        commit_total_mb=22000.0,
        commit_limit_mb=24000.0,
        commit_peak_mb=23000.0,
        kernel_total_mb=1800.0,
        kernel_paged_mb=1100.0,
        kernel_nonpaged_mb=700.0,
        handle_count=160000,
        process_count=250,
        thread_count=4000,
    )
    monkeypatch.setattr(memory, "read_performance_info", lambda: snap)

    resp = memory.get_memory_breakdown()
    assert resp["ok"] is True
    signals = resp["data"]["signals"]
    assert any(s.startswith("non_paged_pool_high:") for s in signals)
    assert any(s.startswith("paged_pool_high:") for s in signals)
    assert any(s.startswith("commit_pressure_high:") for s in signals)
    assert any(s.startswith("physical_ram_high:") for s in signals)
    assert any(s.startswith("handle_count_high:") for s in signals)


def test_memory_breakdown_handles_error(monkeypatch) -> None:
    def _boom() -> Win32PerformanceSnapshot:
        raise RuntimeError("API error")

    monkeypatch.setattr(memory, "read_performance_info", _boom)
    resp = memory.get_memory_breakdown()
    assert resp["ok"] is False
    assert "API error" in resp["error"]
