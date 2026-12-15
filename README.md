# WAC — Windows All Clean (`win-doctor-mcp`)

**WAC (Windows All Clean)** (`win-doctor-mcp`) is a read-first, `uvx`-compatible Model Context Protocol (MCP) server for diagnosing high RAM usage, fragmented multi-process apps (Chromium/Electron), Disk I/O bottlenecks, power plan throttling, third-party services, kernel drivers (`.sys`), scheduled tasks, startup items, and background network connections on Windows 10 and 11.

By default, WAC (`win-doctor-mcp`) is **strictly read-only** against Windows system configuration. Optional optimization tools are gated behind `--enable-actions` (or `WIN_DOCTOR_ALLOW_ACTIONS=1`), require `dry_run=True` previews first, enforce hardcoded safety guardrails, and record every change in a local rollback journal.

---

## Key Capabilities & Safety Architecture

- **Locale-Independent Windows Diagnostics:** Works reliably on non-English Windows installations (e.g., Turkish, German, Japanese) using Win32 `GetPerformanceInfo` (`ctypes`), `powercfg` GUID matching, PE `FileVersionInfo` (`version.dll`), and UTF-8 `EncodedCommand` PowerShell execution with `CREATE_NO_WINDOW`.
- **Two-Mode Security Model:**
  - **Default Read-Only Mode (`win-doctor-mcp`):** Registers **8 diagnostic tools**, **2 baseline snapshot tools** (writing only to `%LOCALAPPDATA%\win-doctor-mcp\baseline.json`), and **2 expert MCP prompts**.
  - **Opt-In Action Mode (`win-doctor-mcp --enable-actions`):** Registers **5 additional reversible tools** for soft service startup mode changes, `StartupApproved` Registry toggling, Scheduled Task enabling/disabling, history inspection, and full rollback.
- **Zero Destructive Operations:** Process killing (`kill`/`terminate`), uninstalling applications, or deleting services, scheduled tasks, or `Run` Registry entries do **not** exist in any mode.
- **Hardcoded Guardrails:** Critical Windows services (`RpcSs`, `WinDefend`, `WlanSvc`, `Dhcp`, etc.), Microsoft-published binaries, `svchost.exe` services, `\Microsoft\*` tasks, and `SecurityHealth`/`WindowsDefender` startup items are unconditionally blocked from modification.
- **Non-Elevated Fallback:** If Administrator privileges are required and missing, actions fail cleanly with `requires_elevation: true` and provide exact copy-paste PowerShell apply and rollback commands.
- **Clean `stdio` Transport:** Zero `print()` calls in server code; all server logs go strictly to `stderr`.

---

## Installation & Quick Start

### One-Command Setup (Recommended)

Automatically detect Antigravity, Claude Desktop (classic or Microsoft Store MSIX), Cursor, and Claude Code, and register `win-doctor-mcp` without editing JSON by hand:

```powershell
# Safe read-only mode (default)
wac install
# (or: win-doctor-mcp install)

# Or enable reversible optimizations & rollback
wac install --enable-actions

# Check status or remove later
wac status
wac uninstall
```

### Using `uv` / `uvx`

```powershell
# Run directly from GitHub
uvx --from git+https://github.com/Exoristos/wac wac install --enable-actions
uvx --from git+https://github.com/Exoristos/wac win-doctor-mcp

# Or from a local checkout
git clone https://github.com/Exoristos/wac.git
cd wac
uv sync
uv run win-doctor-mcp
```

### Using `pip` and `venv`

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\win-doctor-mcp.exe
```

---

## MCP Client Configuration

### 1. Default Safe (Read-Only) Mode — Recommended

```json
{
  "mcpServers": {
    "win-doctor": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "C:/path/to/w_mcp",
        "win-doctor-mcp"
      ]
    }
  }
}
```

*(With `uvx`: `"command": "uvx", "args": ["win-doctor-mcp"]`)*

### 2. Opt-In Reversible Action & Rollback Mode

```json
{
  "mcpServers": {
    "win-doctor": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "C:/path/to/w_mcp",
        "win-doctor-mcp",
        "--enable-actions"
      ]
    }
  }
}
```

---

## Available Tools & Prompts

### 9 Read-Only Diagnostic Tools (Always Available)

| Tool | Purpose |
|---|---|
| `get_system_health_overview` | Active power plan GUID, uptime, Fast Startup (`HiberbootEnabled`), disk free space, pagefile, and two-pass Disk I/O top processes |
| `get_memory_breakdown` | Physical RAM, Commit Charge, System Cache, kernel Paged/Non-Paged pools, and handle/thread counts via Win32 `GetPerformanceInfo` |
| `get_grouped_processes` | Processes grouped by executable path/name using **Private Bytes** (`private_mb`) to avoid double-counting Chromium/Electron DLLs, plus normalized CPU% |
| `get_third_party_services` | Non-Microsoft services (running or `Auto` start) with PE `CompanyName` + Authenticode signer fallback, `svchost.exe` `ServiceDll` inspection, and `private_mb` |
| `get_third_party_drivers` | Running non-Microsoft kernel/file-system drivers (`.sys`) with PE `CompanyName` + Authenticode signer fallback to diagnose Non-Paged/Paged pool leaks |
| `get_scheduled_tasks` | Scheduled tasks outside `\Microsoft\*` with normalized trigger types and truncated arguments |
| `get_startup_items` | `HKCU`/`HKLM` `Run`/`Run32` keys and Startup folders (including `.lnk` shortcut target resolution) with Task Manager `StartupApproved` 12-byte decoding |
| `get_background_network_summary` | Process-grouped remote connections with IPv4-mapped IPv6 normalization and zero reverse DNS lookups |
| `get_disk_cleanup_candidates` | Measures reclaimable space across 9 whitelisted Windows/dev cleanup targets and major system storage files (`hiberfil.sys`, `pagefile.sys`, `Windows.old`) |

### 2 Baseline Comparison Tools (Always Available)

- `save_baseline_snapshot(label="before")`: Saves lightweight system metrics to `%LOCALAPPDATA%\win-doctor-mcp\baseline.json`.
- `compare_with_baseline()`: Computes live deltas against the saved baseline (negative `physical_used_mb` = reclaimed RAM).

### 2 Expert MCP Prompts (Always Available)

- `full_performance_audit`: End-to-end diagnostic workflow with Impact x Risk triage table, hardware-utility confirmation prompts, baseline capture, and `dry_run` discipline.
- `ram_leak_investigation`: Focused root-cause workflow for high physical RAM, Commit Charge, kernel pool bloat, and WSL2 `vmmem` tuning.

### 7 Opt-In Action & Rollback Tools (`--enable-actions`)

- `set_service_startup(service_name, target_mode="Manual", dry_run=True)` — supports `"Manual"`, `"Disabled"`, or `"Automatic"` for non-Microsoft services.
- `set_startup_item_enabled(name, source, enabled=False, dry_run=True)` — toggles `StartupApproved` flags and resolves `.lnk` targets for guardrail checks.
- `set_scheduled_task_enabled(task_path, task_name, enabled=False, dry_run=True)` — executes directly for user-owned tasks and falls back to `manual_commands` if elevation is required.
- `set_power_plan(plan="Balanced", dry_run=True)` — switches Windows power scheme via `powercfg` with full rollback support.
- `run_disk_cleanup(targets, dry_run=True, min_age_days=1)` — cleans strictly whitelisted official targets (`user_temp`, `recycle_bin`, `crash_dumps_and_wer`, `shader_cache`, `dev_caches`, `windows_temp`, `windows_update_cache`, `delivery_optimization`, `dism_component_cleanup`); never accepts arbitrary paths and logs audit entries to `history.jsonl` (note: deleted temp/cache files cannot be rolled back).
- `list_change_history(limit=30)`
- `rollback_change(change_id="last", dry_run=False)`

All mutations append their `previous_state` (including exact `StartupApproved` 12-byte binary values or `DelayedAutoStart` flags) to `%LOCALAPPDATA%\win-doctor-mcp\history.jsonl` before applying changes.

---

## Smoke Test & Development

Run the read-only live diagnostic smoke test:

```powershell
python scripts/smoke_test.py --summary-only
python scripts/smoke_test.py --tool get_memory_breakdown
```

Run linting and unit tests:

```powershell
ruff check src tests scripts
pytest -v
```

## License

MIT
