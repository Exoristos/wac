"""MCP server definition with read-only default mode and opt-in reversible actions."""

from __future__ import annotations

import logging
import sys
from typing import Any, Literal

try:
    from mcp.server.mcpserver import MCPServer as _BaseMCPServer
except ImportError:  # pragma: no cover - compatibility with mcp < 2.0
    from mcp.server.fastmcp import FastMCP as _BaseMCPServer  # type: ignore[no-redef]

from win_doctor_mcp.actions.cleanup_actions import (
    run_disk_cleanup as _run_disk_cleanup,
)
from win_doctor_mcp.actions.power_actions import (
    set_power_plan as _set_power_plan,
)
from win_doctor_mcp.actions.rollback_actions import (
    list_change_history as _list_change_history,
)
from win_doctor_mcp.actions.rollback_actions import (
    rollback_change as _rollback_change,
)
from win_doctor_mcp.actions.service_actions import (
    set_service_startup as _set_service_startup,
)
from win_doctor_mcp.actions.startup_actions import (
    set_startup_item_enabled as _set_startup_item_enabled,
)
from win_doctor_mcp.actions.task_actions import (
    set_scheduled_task_enabled as _set_scheduled_task_enabled,
)
from win_doctor_mcp.collectors.baseline import (
    compare_with_baseline as _compare_with_baseline,
)
from win_doctor_mcp.collectors.baseline import (
    save_baseline_snapshot as _save_baseline_snapshot,
)
from win_doctor_mcp.collectors.disk_cleanup import (
    get_disk_cleanup_candidates as _get_disk_cleanup_candidates,
)
from win_doctor_mcp.collectors.drivers import (
    get_third_party_drivers as _get_third_party_drivers,
)
from win_doctor_mcp.collectors.health import (
    get_system_health_overview as _get_system_health_overview,
)
from win_doctor_mcp.collectors.memory import (
    get_memory_breakdown as _get_memory_breakdown,
)
from win_doctor_mcp.collectors.network import (
    get_background_network_summary as _get_background_network_summary,
)
from win_doctor_mcp.collectors.processes import (
    get_grouped_processes as _get_grouped_processes,
)
from win_doctor_mcp.collectors.scheduled_tasks import (
    get_scheduled_tasks as _get_scheduled_tasks,
)
from win_doctor_mcp.collectors.services import (
    get_third_party_services as _get_third_party_services,
)
from win_doctor_mcp.collectors.startup import (
    get_startup_items as _get_startup_items,
)
from win_doctor_mcp.prompts import (
    FULL_PERFORMANCE_AUDIT_PROMPT,
    RAM_LEAK_INVESTIGATION_PROMPT,
)


def configure_stderr_logging() -> None:
    """Configure root logging to write exclusively to stderr so stdout stays pure JSON-RPC."""
    root = logging.getLogger()
    if not any(
        isinstance(h, logging.StreamHandler) and getattr(h, "stream", None) is sys.stderr
        for h in root.handlers
    ):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        root.addHandler(handler)
    root.setLevel(logging.WARNING)


def create_server(enable_actions: bool = False) -> _BaseMCPServer:
    """Create and configure the win-doctor-mcp server instance.

    In default read-only mode (enable_actions=False), registers 8 diagnostic tools,
    2 baseline snapshot tools, and 2 expert prompts.
    With enable_actions=True, also registers 5 reversible optimization/rollback tools.
    """
    configure_stderr_logging()

    instructions = (
        "Windows system diagnostic MCP server. Default mode is read-only; "
        "baseline snapshots write only to %LOCALAPPDATA%\\win-doctor-mcp\\baseline.json."
    )
    if enable_actions:
        instructions += (
            " Reversible action mode is enabled: always preview with dry_run=True and "
            "obtain user confirmation before setting dry_run=False."
        )

    mcp = _BaseMCPServer("win-doctor-mcp", instructions=instructions)

    # ------------------------------------------------------------------
    # 8 Read-Only Diagnostic Tools (Always Registered)
    # ------------------------------------------------------------------

    @mcp.tool()
    def get_system_health_overview(io_sample_ms: int = 500) -> dict[str, Any]:
        """Inspect active Windows power plan (locale-independent GUID), uptime, Fast Startup,
        local disk free space, pagefile usage, and top Disk I/O processes.

        Args:
            io_sample_ms: Disk I/O sampling window in milliseconds (clamped to 0..1000).
        """
        return _get_system_health_overview(
            io_sample_ms=io_sample_ms,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_memory_breakdown() -> dict[str, Any]:
        """Inspect physical RAM, commit charge, System Cache, and kernel Paged/Non-Paged pools
        using Win32 GetPerformanceInfo. Detects pool leaks and handle exhaustion signals.
        """
        return _get_memory_breakdown(actions_enabled=enable_actions)

    @mcp.tool()
    def get_grouped_processes(
        top_n: int = 15,
        sort_by: Literal["memory", "cpu", "count"] = "memory",
        cpu_sample_ms: int = 250,
    ) -> dict[str, Any]:
        """Group running processes by executable path/name (e.g., Chromium/Electron workers)
        ranked by Private Bytes (private_mb) to avoid double-counting shared DLLs.

        Args:
            top_n: Maximum number of groups to return (clamped to 1..100).
            sort_by: Ranking metric: 'memory', 'cpu', or 'count'.
            cpu_sample_ms: CPU delta sampling window in milliseconds (clamped to 0..1000).
        """
        return _get_grouped_processes(
            top_n=top_n,
            sort_by=sort_by,
            cpu_sample_ms=cpu_sample_ms,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_third_party_services(
        limit: int = 30,
        include_stopped_auto: bool = True,
    ) -> dict[str, Any]:
        """List non-Microsoft Windows services that are running or configured for Auto start,
        including PE CompanyName, svchost ServiceDll inspection, and Private Bytes memory usage.

        Args:
            limit: Maximum number of services to return (clamped to 1..100).
            include_stopped_auto: Include stopped services whose StartMode is Auto.
        """
        return _get_third_party_services(
            limit=limit,
            include_stopped_auto=include_stopped_auto,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_third_party_drivers(limit: int = 30) -> dict[str, Any]:
        """List running non-Microsoft kernel and file-system drivers (.sys) with PE metadata
        to diagnose Non-Paged Pool and Paged Pool memory bloat.

        Args:
            limit: Maximum number of drivers to return (clamped to 1..100).
        """
        return _get_third_party_drivers(limit=limit, actions_enabled=enable_actions)

    @mcp.tool()
    def get_scheduled_tasks(
        limit: int = 30,
        include_disabled: bool = False,
    ) -> dict[str, Any]:
        """List non-Microsoft Windows Scheduled Tasks outside \\Microsoft\\* with triggers
        and executable actions.

        Args:
            limit: Maximum number of tasks to return (clamped to 1..100).
            include_disabled: Include tasks currently in Disabled state.
        """
        return _get_scheduled_tasks(
            limit=limit,
            include_disabled=include_disabled,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_startup_items(
        limit: int = 30,
        include_disabled: bool = False,
    ) -> dict[str, Any]:
        """List Windows startup items across HKCU/HKLM Run keys and Startup folders,
        decoding Task Manager's 12-byte StartupApproved flags.

        Args:
            limit: Maximum number of items to return (clamped to 1..100).
            include_disabled: Include items disabled via StartupApproved.
        """
        return _get_startup_items(
            limit=limit,
            include_disabled=include_disabled,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_background_network_summary(
        limit: int = 25,
        include_private_ips: bool = True,
    ) -> dict[str, Any]:
        """Summarize active remote network connections grouped by process executable without
        performing any reverse DNS lookups.

        Args:
            limit: Maximum number of process groups to return (clamped to 1..100).
            include_private_ips: Include RFC1918/private LAN remote endpoints.
        """
        return _get_background_network_summary(
            limit=limit,
            include_private_ips=include_private_ips,
            actions_enabled=enable_actions,
        )

    @mcp.tool()
    def get_disk_cleanup_candidates() -> dict[str, Any]:
        """Scan strictly whitelisted official Windows & developer cleanup targets
        (user temp, Recycle Bin, crash dumps, shader cache, pip/uv/npm caches,
        Windows Temp, Windows Update cache, Delivery Optimization, DISM WinSxS)
        and major system storage files (hiberfil.sys, pagefile.sys, Windows.old).
        """
        return _get_disk_cleanup_candidates(actions_enabled=enable_actions)

    # ------------------------------------------------------------------
    # 2 Baseline Snapshot Tools (Always Registered)
    # ------------------------------------------------------------------

    @mcp.tool()
    def save_baseline_snapshot(label: str = "before") -> dict[str, Any]:
        """Save a lightweight system health baseline snapshot to
        %LOCALAPPDATA%\\win-doctor-mcp\\baseline.json for before/after comparison.

        Args:
            label: Descriptive label for the snapshot (default: 'before').
        """
        return _save_baseline_snapshot(label=label, actions_enabled=enable_actions)

    @mcp.tool()
    def compare_with_baseline() -> dict[str, Any]:
        """Compare live RAM, commit charge, kernel pool, process, service, and startup counts
        against the saved baseline snapshot (negative memory deltas indicate reclaimed RAM).
        """
        return _compare_with_baseline(actions_enabled=enable_actions)

    # ------------------------------------------------------------------
    # 2 Expert MCP Prompts (Always Registered)
    # ------------------------------------------------------------------

    @mcp.prompt()
    def full_performance_audit() -> str:
        """Structured workflow for a complete Windows performance and bloatware audit."""
        return FULL_PERFORMANCE_AUDIT_PROMPT

    @mcp.prompt()
    def ram_leak_investigation() -> str:
        """Focused triage workflow for high RAM, Commit Charge, and Kernel Pool leaks."""
        return RAM_LEAK_INVESTIGATION_PROMPT

    # ------------------------------------------------------------------
    # 5 Opt-In Reversible Action & Rollback Tools (--enable-actions)
    # ------------------------------------------------------------------

    if enable_actions:

        @mcp.tool()
        def set_service_startup(
            service_name: str,
            target_mode: Literal["Manual", "Disabled", "Automatic"] = "Manual",
            dry_run: bool = True,
        ) -> dict[str, Any]:
            """Safely switch a non-Microsoft Windows service to Manual, Disabled, or Automatic
            startup mode. Protected by hardcoded guardrails; logs previous state for rollback.

            Args:
                service_name: Exact Windows service name (from get_third_party_services).
                target_mode: Target startup type ('Manual', 'Disabled', or 'Automatic').
                dry_run: When True (default), preview only without modifying the system.
            """
            return _set_service_startup(
                service_name=service_name,
                target_mode=target_mode,
                dry_run=dry_run,
                actions_enabled=True,
            )

        @mcp.tool()
        def set_startup_item_enabled(
            name: str,
            source: str,
            enabled: bool = False,
            dry_run: bool = True,
        ) -> dict[str, Any]:
            """Enable or disable a Windows startup entry via StartupApproved binary flags
            without deleting the underlying Registry Run value or Startup shortcut.

            Args:
                name: Exact startup entry name (from get_startup_items).
                source: Entry source (e.g., 'HKCU\\Run', 'HKLM\\Run', 'StartupFolder (User)').
                enabled: True to enable, False to disable.
                dry_run: When True (default), preview only without modifying the Registry.
            """
            return _set_startup_item_enabled(
                name=name,
                source=source,
                enabled=enabled,
                dry_run=dry_run,
                actions_enabled=True,
            )

        @mcp.tool()
        def set_scheduled_task_enabled(
            task_path: str,
            task_name: str,
            enabled: bool = False,
            dry_run: bool = True,
        ) -> dict[str, Any]:
            """Enable or disable a non-Microsoft Scheduled Task without deleting it.

            Args:
                task_path: Task folder path (e.g., '\\' or '\\Vendor\\').
                task_name: Exact scheduled task name.
                enabled: True to enable, False to disable.
                dry_run: When True (default), preview only without modifying Task Scheduler.
            """
            return _set_scheduled_task_enabled(
                task_path=task_path,
                task_name=task_name,
                enabled=enabled,
                dry_run=dry_run,
                actions_enabled=True,
            )

        @mcp.tool()
        def list_change_history(limit: int = 30) -> dict[str, Any]:
            """List reversible optimization changes recorded in history.jsonl (newest first).

            Args:
                limit: Maximum number of entries to return (clamped to 1..100).
            """
            return _list_change_history(limit=limit, actions_enabled=True)

        @mcp.tool()
        def rollback_change(
            change_id: str = "last",
            dry_run: bool = False,
        ) -> dict[str, Any]:
            """Roll back a previously applied optimization change to its exact recorded state.

            Args:
                change_id: 'last' (most recent unrolled-back change) or a specific change_id.
                dry_run: When True, preview the rollback plan without applying it.
            """
            return _rollback_change(
                change_id=change_id,
                dry_run=dry_run,
                actions_enabled=True,
            )

        @mcp.tool()
        def run_disk_cleanup(
            targets: list[str],
            dry_run: bool = True,
            min_age_days: int = 1,
        ) -> dict[str, Any]:
            """Safely reclaim disk space across strictly whitelisted official Windows and
            developer cleanup categories (never accepts arbitrary paths). Cleanup removes
            temporary/cache files and cannot be rolled back.

            Args:
                targets: List of target IDs from get_disk_cleanup_candidates
                    (e.g., ['user_temp', 'recycle_bin', 'crash_dumps_and_wer',
                    'shader_cache', 'dev_caches', 'windows_temp',
                    'windows_update_cache', 'delivery_optimization',
                    'dism_component_cleanup']).
                dry_run: When True (default), estimate reclaimable MB without deleting.
                min_age_days: Minimum file age in days for temp folders (0..365).
            """
            return _run_disk_cleanup(
                targets=targets,
                dry_run=dry_run,
                min_age_days=min_age_days,
                actions_enabled=True,
            )

        @mcp.tool()
        def set_power_plan(
            plan: Literal[
                "Balanced",
                "High performance",
                "Power saver",
                "Ultimate Performance",
            ] = "Balanced",
            dry_run: bool = True,
        ) -> dict[str, Any]:
            """Switch the active Windows power plan via powercfg with full rollback support.

            Args:
                plan: Target plan ('Balanced', 'High performance', 'Power saver',
                    or 'Ultimate Performance').
                dry_run: When True (default), preview current and planned GUID only.
            """
            return _set_power_plan(
                plan=plan,
                dry_run=dry_run,
                actions_enabled=True,
            )

    return mcp
