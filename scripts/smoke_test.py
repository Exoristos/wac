"""Read-only live smoke test for the 8 win-doctor-mcp diagnostic tools."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from typing import Any

from win_doctor_mcp.collectors.disk_cleanup import get_disk_cleanup_candidates
from win_doctor_mcp.collectors.drivers import get_third_party_drivers
from win_doctor_mcp.collectors.health import get_system_health_overview
from win_doctor_mcp.collectors.memory import get_memory_breakdown
from win_doctor_mcp.collectors.network import get_background_network_summary
from win_doctor_mcp.collectors.processes import get_grouped_processes
from win_doctor_mcp.collectors.scheduled_tasks import get_scheduled_tasks
from win_doctor_mcp.collectors.services import get_third_party_services
from win_doctor_mcp.collectors.startup import get_startup_items

DIAGNOSTIC_TOOLS: dict[str, Callable[[], dict[str, Any]]] = {
    "get_system_health_overview": get_system_health_overview,
    "get_memory_breakdown": get_memory_breakdown,
    "get_grouped_processes": get_grouped_processes,
    "get_third_party_services": get_third_party_services,
    "get_third_party_drivers": get_third_party_drivers,
    "get_scheduled_tasks": get_scheduled_tasks,
    "get_startup_items": get_startup_items,
    "get_background_network_summary": get_background_network_summary,
    "get_disk_cleanup_candidates": get_disk_cleanup_candidates,
}

REQUIRED_SUCCESS_KEYS = {
    "ok",
    "tool",
    "collected_at",
    "is_elevated",
    "actions_enabled",
    "truncated",
    "total_matched",
    "returned_count",
    "warnings",
    "data",
}


def validate_envelope(expected_tool: str, payload: Any) -> str | None:
    """Return an error string if the response envelope is malformed, else None."""
    if not isinstance(payload, dict):
        return f"Expected dict, got {type(payload).__name__}"
    if payload.get("ok") is not True:
        return f"ok={payload.get('ok')} error={payload.get('error')}"
    missing = REQUIRED_SUCCESS_KEYS - set(payload.keys())
    if missing:
        return f"Missing envelope keys: {sorted(missing)}"
    if payload.get("tool") != expected_tool:
        return f"Tool mismatch: expected '{expected_tool}', got '{payload.get('tool')}'"
    return None


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="Run read-only live smoke checks for win-doctor-mcp diagnostic tools."
    )
    parser.add_argument(
        "--tool",
        choices=list(DIAGNOSTIC_TOOLS.keys()),
        default=None,
        help="Run a single diagnostic tool instead of all 8.",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        default=False,
        help="Print only the summary table without raw JSON payloads.",
    )
    args = parser.parse_args(argv)

    targets = [args.tool] if args.tool else list(DIAGNOSTIC_TOOLS.keys())
    rows: list[tuple[str, bool, float, str, bool, int]] = []
    any_failed = False

    for name in targets:
        fn = DIAGNOSTIC_TOOLS[name]
        t0 = time.perf_counter()
        try:
            result = fn()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            err = validate_envelope(name, result)
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            result = {"ok": False, "tool": name, "error": str(exc)}
            err = str(exc)

        if err is not None:
            any_failed = True
            rows.append((name, False, elapsed_ms, "0/0", False, 1))
            if not args.summary_only:
                print(f"=== {name} (FAILED: {err}) ===")
                print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            matched = f"{result['total_matched']}/{result['returned_count']}"
            rows.append(
                (
                    name,
                    True,
                    elapsed_ms,
                    matched,
                    bool(result["truncated"]),
                    len(result["warnings"]),
                )
            )
            if not args.summary_only:
                print(f"=== {name} ({elapsed_ms:.1f} ms) ===")
                print(json.dumps(result, indent=2, ensure_ascii=False))

    print("\nSummary:")
    header = (
        f"{'Tool':<32} | {'OK':<5} | {'Time (ms)':>9} | "
        f"{'Matched/Returned':<16} | {'Truncated':<9} | {'Warnings':>8}"
    )
    print(header)
    print("-" * len(header))
    for name, ok, ms, matched, trunc, warn_cnt in rows:
        print(
            f"{name:<32} | {str(ok):<5} | {ms:>9.1f} | "
            f"{matched:<16} | {str(trunc):<9} | {warn_cnt:>8}"
        )

    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
