"""Expert MCP prompts for structured Windows performance audits and RAM leak triage."""

from __future__ import annotations

FULL_PERFORMANCE_AUDIT_PROMPT = """\
You are running a comprehensive, safe Windows performance and bloatware audit using
win-doctor-mcp.

Follow this exact protocol:

1. **Diagnostic Collection (Read-Only First)**
   - Call `get_system_health_overview`, `get_memory_breakdown`, `get_grouped_processes`,
     `get_startup_items`, `get_third_party_services`, and `get_scheduled_tasks`.
   - If `get_system_health_overview` reports `system_drive_low_space` (or whenever disk
     headroom is tight), also call `get_disk_cleanup_candidates` to quantify reclaimable
     space across official Windows and developer cache categories.
   - If `get_memory_breakdown` reports `non_paged_pool_high` or `paged_pool_high`
     (or `handle_count_high`), also call `get_third_party_drivers` to identify kernel drivers
     contributing to pool bloat.
   - Optionally call `get_background_network_summary` if background telemetry, updaters,
     or unexplained CPU/network activity is suspected.

2. **Structured Triage Table (Impact x Risk)**
   - Present findings grouped in a clear table with columns:
     `Item / Component` | `Category` | `Impact (RAM MB / Disk MB / CPU % / Boot)` |
     `Risk (Safe / Ask User / Do Not Touch)` | `Recommended Action`
   - Never recommend disabling Microsoft core services, security tools, or
     hardware-critical drivers (`Do Not Touch`).
   - Before disabling any hardware companion software (RGB lighting, fan control, audio
     enhancers, VPN clients, or game anti-cheat services), explicitly ask the user and warn
     about the hardware/feature dependency (`Ask User`).

3. **Safe Optimization & Baseline Discipline**
   - Before applying any change, capture a baseline via
     `save_baseline_snapshot(label="before")`.
   - If `actions_enabled` is `true`:
     - Preview every proposed change first with `dry_run=True` (including `run_disk_cleanup`
       and `set_power_plan`). Clearly warn the user that `run_disk_cleanup` permanently
       removes temporary/cache files and cannot be rolled back.
     - If `get_system_health_overview` reports `power_plan_is_power_saver`, offer switching
       to `"Balanced"` via `set_power_plan(plan="Balanced", dry_run=True)`.
     - Wait for explicit user confirmation on the specific items, then apply with
       `dry_run=False`.
     - If an action returns `requires_elevation: true`, provide the exact
       `manual_commands.apply` and `manual_commands.rollback` PowerShell commands from the
       response.
   - If `actions_enabled` is `false` (read-only mode):
     - Provide exact, reversible PowerShell commands (apply + rollback) for user-approved
       items and never attempt destructive deletion.

4. **Verification**
   - After optimizations (and/or reboot if uptime was high with Fast Startup enabled), call
     `compare_with_baseline` to quantify reclaimed RAM, reduced process count, and
     service/startup deltas.
"""

RAM_LEAK_INVESTIGATION_PROMPT = """\
You are performing a focused Windows RAM pressure, Commit Charge, and Kernel Pool leak
investigation using win-doctor-mcp.

Follow this triage sequence:

1. **Kernel & Commit Triage**
   - Call `get_memory_breakdown` first.
   - Inspect `physical.used_percent`, `commit_charge.used_percent`,
     `kernel_pools.non_paged_mb`, `kernel_pools.paged_mb`, `physical.system_cache_mb`, and
     `system_counts.handles`.

2. **Branch by Bottleneck Signature**
   - **High Non-Paged Pool (>=512 MB) or Paged Pool (>=1024 MB):**
     - Call `get_third_party_drivers` immediately. Highlight network/NIC, audio,
       RGB/motherboard, storage, and anti-cheat `.sys` drivers and recommend driver updates
       or disabling unnecessary companion services.
   - **High Physical RAM or Commit Charge Pressure:**
     - Call `get_grouped_processes(top_n=25, sort_by="memory")` using `private_mb`
       (Private Bytes, avoiding double-counting Chromium/Electron shared DLLs).
     - Call `get_third_party_services(limit=30)` to spot memory-heavy background services.
   - **Virtualization / WSL2 Check:**
     - If `vmmem` or `vmmemWSL` appears among top process groups, explain how WSL2/Hyper-V
       dynamic memory behaves and recommend capping it via `%USERPROFILE%\\.wslconfig`
       (`memory=...`, `autoMemoryReclaim=gradual`).

3. **Actionable Recommendations**
   - Summarize the top root causes ranked by reclaimable MB (`private_mb` or pool size),
     distinguish user-space leaks from kernel driver leaks, and offer safe next steps
     (including `save_baseline_snapshot` before any changes).
"""
