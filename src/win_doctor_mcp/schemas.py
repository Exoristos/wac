"""Pydantic v2 schemas and common response envelopes for win-doctor-mcp."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with a trailing 'Z'."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def clamp_int(value: int, minimum: int, maximum: int) -> int:
    """Clamp an integer strictly within [minimum, maximum]."""
    return max(minimum, min(maximum, int(value)))


def clamp_limit(value: int, minimum: int = 1, maximum: int = 100) -> int:
    """Clamp list/top_n limits to [1, 100]."""
    return clamp_int(value, minimum, maximum)


def clamp_sample_ms(value: int, minimum: int = 0, maximum: int = 1000) -> int:
    """Clamp sampling windows (ms) to [0, 1000]."""
    return clamp_int(value, minimum, maximum)


class ManualCommands(BaseModel):
    """PowerShell commands for manual execution and rollback when elevation is missing."""

    model_config = ConfigDict(extra="forbid")

    apply: str
    rollback: str


class ToolResponse(BaseModel):
    """Standard response envelope returned by every MCP tool."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    tool: str
    collected_at: str = Field(default_factory=utc_now_iso)
    is_elevated: bool = False
    actions_enabled: bool = False
    truncated: bool = False
    total_matched: int = 0
    returned_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    data: dict[str, Any] | None = None
    requires_elevation: bool | None = None
    blocked_by_guardrail: bool | None = None
    error: str | None = None
    hint: str | None = None
    manual_commands: ManualCommands | None = None


def make_success_response(
    *,
    tool: str,
    data: BaseModel | dict[str, Any],
    is_elevated: bool,
    actions_enabled: bool,
    truncated: bool = False,
    total_matched: int = 1,
    returned_count: int = 1,
    warnings: list[str] | None = None,
    collected_at: str | None = None,
) -> dict[str, Any]:
    """Build a validated success envelope dictionary."""
    payload = data.model_dump() if isinstance(data, BaseModel) else data
    resp = ToolResponse(
        ok=True,
        tool=tool,
        collected_at=collected_at or utc_now_iso(),
        is_elevated=is_elevated,
        actions_enabled=actions_enabled,
        truncated=truncated,
        total_matched=total_matched,
        returned_count=returned_count,
        warnings=list(warnings or []),
        data=payload,
    )
    return resp.model_dump(exclude_none=True)


def make_error_response(
    *,
    tool: str,
    error: str,
    is_elevated: bool,
    actions_enabled: bool,
    hint: str | None = None,
    requires_elevation: bool = False,
    blocked_by_guardrail: bool = False,
    manual_commands: ManualCommands | dict[str, str] | None = None,
    warnings: list[str] | None = None,
    collected_at: str | None = None,
) -> dict[str, Any]:
    """Build a validated error/guardrail/elevation envelope dictionary."""
    cmds: ManualCommands | None = None
    if isinstance(manual_commands, dict):
        cmds = ManualCommands(**manual_commands)
    elif isinstance(manual_commands, ManualCommands):
        cmds = manual_commands

    resp = ToolResponse(
        ok=False,
        tool=tool,
        collected_at=collected_at or utc_now_iso(),
        is_elevated=is_elevated,
        actions_enabled=actions_enabled,
        truncated=False,
        total_matched=0,
        returned_count=0,
        warnings=list(warnings or []),
        requires_elevation=requires_elevation,
        blocked_by_guardrail=blocked_by_guardrail,
        error=error,
        hint=hint,
        manual_commands=cmds,
    )
    return resp.model_dump(exclude_none=True)


# ---------------------------------------------------------------------------
# Tool 1: get_system_health_overview
# ---------------------------------------------------------------------------


class PowerPlanInfo(BaseModel):
    guid: str | None = None
    name: str


class DiskUsageItem(BaseModel):
    mountpoint: str
    total_gb: float
    used_gb: float
    free_gb: float
    used_percent: float


class PagefileInfo(BaseModel):
    allocated_mb: float
    current_usage_mb: float
    peak_usage_mb: float


class DiskIoProcessItem(BaseModel):
    pid: int
    name: str
    read_mb_s: float
    write_mb_s: float
    total_mb_s: float


class HealthOverviewData(BaseModel):
    uptime_hours: float
    fast_startup_enabled: bool | None = None
    power_plan: PowerPlanInfo
    disks: list[DiskUsageItem]
    pagefile: PagefileInfo | None = None
    top_disk_io_processes: list[DiskIoProcessItem]
    signals: list[str]


# ---------------------------------------------------------------------------
# Tool 2: get_memory_breakdown
# ---------------------------------------------------------------------------


class PhysicalMemoryInfo(BaseModel):
    total_mb: float
    total_gb: float
    available_mb: float
    used_mb: float
    used_percent: float
    system_cache_mb: float


class CommitChargeInfo(BaseModel):
    committed_mb: float
    limit_mb: float
    peak_mb: float
    used_percent: float


class KernelPoolsInfo(BaseModel):
    total_mb: float
    paged_mb: float
    non_paged_mb: float


class SystemCountsInfo(BaseModel):
    processes: int
    threads: int
    handles: int


class MemoryBreakdownData(BaseModel):
    physical: PhysicalMemoryInfo
    commit_charge: CommitChargeInfo
    kernel_pools: KernelPoolsInfo
    system_counts: SystemCountsInfo
    signals: list[str]


# ---------------------------------------------------------------------------
# Tool 3: get_grouped_processes
# ---------------------------------------------------------------------------


class ProcessGroupItem(BaseModel):
    name: str
    exe_path: str | None = None
    process_count: int
    private_mb: float
    working_set_sum_mb: float
    cpu_percent: float
    cpu_time_sec: float
    sample_pids: list[int]


class ProcessSummary(BaseModel):
    total_process_count: int
    total_group_count: int
    total_private_mb: float
    access_denied_count: int


class GroupedProcessesData(BaseModel):
    sort_by: Literal["memory", "cpu", "count"]
    cpu_sample_ms: int
    memory_metric_note: str
    summary: ProcessSummary
    groups: list[ProcessGroupItem]


# ---------------------------------------------------------------------------
# Tool 4: get_third_party_services
# ---------------------------------------------------------------------------


class ServiceItem(BaseModel):
    name: str
    display_name: str
    state: str
    start_mode: str
    company: str | None = None
    executable_path: str | None = None
    pid: int | None = None
    memory_private_mb: float | None = None


class ServicesSummary(BaseModel):
    running_count: int
    auto_stopped_count: int
    total_running_private_mb: float


class ThirdPartyServicesData(BaseModel):
    summary: ServicesSummary
    services: list[ServiceItem]


# ---------------------------------------------------------------------------
# Tool 5: get_third_party_drivers
# ---------------------------------------------------------------------------


class DriverItem(BaseModel):
    name: str
    display_name: str
    service_type: str
    start_mode: str
    company: str | None = None
    file_description: str | None = None
    file_version: str | None = None
    driver_path: str | None = None


class DriversSummary(BaseModel):
    running_third_party_drivers: int


class ThirdPartyDriversData(BaseModel):
    summary: DriversSummary
    drivers: list[DriverItem]


# ---------------------------------------------------------------------------
# Tool 6: get_scheduled_tasks
# ---------------------------------------------------------------------------


class ScheduledTaskItem(BaseModel):
    task_name: str
    task_path: str
    state: str
    author: str | None = None
    triggers: list[str]
    execute: str | None = None
    arguments: str | None = None


class ScheduledTasksSummary(BaseModel):
    ready_or_running_count: int
    disabled_count: int


class ScheduledTasksData(BaseModel):
    summary: ScheduledTasksSummary
    tasks: list[ScheduledTaskItem]


# ---------------------------------------------------------------------------
# Tool 7: get_startup_items
# ---------------------------------------------------------------------------


class StartupItem(BaseModel):
    name: str
    source: str
    command: str
    enabled: bool
    company: str | None = None


class StartupSummary(BaseModel):
    enabled_count: int
    disabled_count: int


class StartupItemsData(BaseModel):
    summary: StartupSummary
    items: list[StartupItem]


# ---------------------------------------------------------------------------
# Tool 8: get_background_network_summary
# ---------------------------------------------------------------------------


class RemoteEndpointItem(BaseModel):
    ip: str
    port: int
    count: int
    is_private_ip: bool


class NetworkProcessItem(BaseModel):
    name: str
    exe_path: str | None = None
    process_count: int
    private_mb: float
    connection_count: int
    established_count: int
    status_breakdown: dict[str, int]
    top_remote_endpoints: list[RemoteEndpointItem]


class NetworkSummary(BaseModel):
    total_remote_connections: int
    established_connections: int
    unique_process_groups: int


class BackgroundNetworkData(BaseModel):
    summary: NetworkSummary
    processes: list[NetworkProcessItem]


# ---------------------------------------------------------------------------
# Tools 9 & 10: Baseline Snapshot & Compare
# ---------------------------------------------------------------------------


class BaselineSnapshotMetrics(BaseModel):
    physical_used_mb: float
    physical_available_mb: float
    commit_used_mb: float
    non_paged_pool_mb: float
    process_count: int
    running_third_party_services: int
    enabled_startup_items: int
    system_drive_free_gb: float | None = None


class SaveBaselineData(BaseModel):
    label: str
    saved_to: str
    snapshot: BaselineSnapshotMetrics


class CompareBaselineData(BaseModel):
    baseline_label: str
    baseline_collected_at: str
    deltas: dict[str, float | int | None]


# ---------------------------------------------------------------------------
# Actions & Rollback
# ---------------------------------------------------------------------------


class ChangeHistoryEntry(BaseModel):
    change_id: str
    timestamp: str
    action_type: str
    target: dict[str, Any]
    previous_state: dict[str, Any]
    new_state: dict[str, Any]
    rolled_back: bool = False
    rollback_timestamp: str | None = None


class ChangeHistoryData(BaseModel):
    history_file: str
    entries: list[ChangeHistoryEntry]


# ---------------------------------------------------------------------------
# Tool 9 (v0.2): get_disk_cleanup_candidates
# ---------------------------------------------------------------------------


class CleanupCandidateItem(BaseModel):
    target: str
    display_name: str
    official_tool: str
    path: str | None = None
    size_mb: float | None = None
    file_count: int | None = None
    requires_elevation: bool
    reversible: bool = False
    note: str | None = None


class SystemStorageFileItem(BaseModel):
    name: str
    path: str
    size_gb: float
    note: str


class DiskCleanupSummary(BaseModel):
    total_measurable_reclaimable_mb: float
    non_elevated_reclaimable_mb: float
    system_drive_free_gb: float | None = None


class DiskCleanupCandidatesData(BaseModel):
    summary: DiskCleanupSummary
    candidates: list[CleanupCandidateItem]
    system_files: list[SystemStorageFileItem]
