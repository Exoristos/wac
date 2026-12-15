"""Action 6 (v0.2): Official Windows disk & cache cleanup resolver."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from win_doctor_mcp.collectors.disk_cleanup import (
    CleanupTargetPaths,
    collect_cleanup_candidates,
    get_system_drive_free_gb,
    is_reparse_or_symlink,
    measure_directory,
    resolve_cleanup_paths,
)
from win_doctor_mcp.platform.powershell import (
    CREATE_NO_WINDOW,
    PowerShellError,
    ps_single_quote,
    run_powershell,
)
from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.safety.journal import append_change
from win_doctor_mcp.schemas import (
    ManualCommands,
    clamp_int,
    make_error_response,
    make_success_response,
)

VALID_CLEANUP_TARGETS: tuple[str, ...] = (
    "user_temp",
    "recycle_bin",
    "crash_dumps_and_wer",
    "shader_cache",
    "dev_caches",
    "windows_temp",
    "windows_update_cache",
    "delivery_optimization",
    "dism_component_cleanup",
)

ELEVATED_CLEANUP_TARGETS: frozenset[str] = frozenset(
    {
        "windows_temp",
        "windows_update_cache",
        "delivery_optimization",
        "dism_component_cleanup",
    }
)


def _clear_directory_safe(
    root: Path,
    *,
    min_age_days: int = 0,
) -> tuple[float, int, int]:
    """Delete files inside a whitelisted directory without following symlinks/junctions.

    Never deletes the root directory itself. Returns (freed_mb, deleted_files, skipped_locked).
    """
    if not root.is_dir():
        return 0.0, 0, 0

    cutoff_ts = time.time() - (min_age_days * 86400) if min_age_days > 0 else None
    freed_bytes = 0
    deleted_files = 0
    skipped_locked = 0
    dirs_to_prune: list[str] = []

    stack = [str(root)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if is_reparse_or_symlink(entry):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            dirs_to_prune.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if cutoff_ts is not None and st.st_mtime > cutoff_ts:
                                continue
                            size = int(st.st_size)
                            os.unlink(entry.path)
                            freed_bytes += size
                            deleted_files += 1
                    except OSError:
                        skipped_locked += 1
        except OSError:
            skipped_locked += 1

    for sub in sorted(dirs_to_prune, key=len, reverse=True):
        with contextlib.suppress(OSError):
            os.rmdir(sub)

    return round(freed_bytes / (1024 * 1024), 1), deleted_files, skipped_locked


def _build_target_ps_command(target: str, paths: CleanupTargetPaths, min_age_days: int) -> str:
    if target == "user_temp":
        qp = ps_single_quote(str(paths.user_temp))
        if min_age_days > 0:
            return (
                f"$cut=(Get-Date).AddDays(-{min_age_days}); "
                f"Get-ChildItem -LiteralPath {qp} -Force -ErrorAction SilentlyContinue | "
                "Where-Object { -not $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) "
                "-and $_.LastWriteTime -lt $cut } | "
                "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue"
            )
        return (
            f"Get-ChildItem -LiteralPath {qp} -Force -ErrorAction SilentlyContinue | "
            "Where-Object { -not $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) } | "
            "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue"
        )
    if target == "recycle_bin":
        return "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"
    if target == "crash_dumps_and_wer":
        q_dumps = ps_single_quote(str(paths.crash_dumps))
        return (
            f"Remove-Item -Path ({q_dumps} + '\\*') -Recurse -Force -ErrorAction SilentlyContinue"
        )
    if target == "shader_cache":
        q_shader = ps_single_quote(str(paths.shader_cache))
        return (
            f"Remove-Item -Path ({q_shader} + '\\*') -Recurse -Force -ErrorAction SilentlyContinue"
        )
    if target == "dev_caches":
        return "pip cache purge; uv cache clean; npm cache clean --force"
    if target == "windows_temp":
        qp = ps_single_quote(str(paths.windows_temp))
        return (
            f"Get-ChildItem -LiteralPath {qp} -Force -ErrorAction SilentlyContinue | "
            "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue"
        )
    if target == "windows_update_cache":
        qp = ps_single_quote(str(paths.windows_update_download))
        return (
            "Stop-Service -Name wuauserv -Force; "
            "try { Remove-Item -Path (" + qp + " + '\\*') -Recurse -Force "
            "-ErrorAction SilentlyContinue } finally { Start-Service -Name wuauserv }"
        )
    if target == "delivery_optimization":
        return "Delete-DeliveryOptimizationCache -Force"
    if target == "dism_component_cleanup":
        return "Dism.exe /Online /Cleanup-Image /StartComponentCleanup"
    return ""


def build_cleanup_manual_commands(
    targets: list[str],
    paths: CleanupTargetPaths,
    min_age_days: int,
) -> ManualCommands:
    """Build official PowerShell cleanup command summary."""
    cmds = [_build_target_ps_command(t, paths, min_age_days) for t in targets]
    apply_str = "; ".join(c for c in cmds if c)
    return ManualCommands(
        apply=apply_str,
        rollback="Disk cleanup deletes temporary/cache files and cannot be rolled back.",
    )


def _run_dev_caches_cleanup(paths: CleanupTargetPaths) -> tuple[float, list[str]]:
    before_mb = 0.0
    for d in (paths.pip_cache, paths.uv_cache, paths.npm_cache):
        mb, _ = measure_directory(d)
        if mb:
            before_mb += mb

    ran: list[str] = []
    if paths.pip_cache.is_dir():
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pip", "cache", "purge"],
                capture_output=True,
                text=True,
                timeout=30.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode == 0:
                ran.append("pip cache purge")
        except OSError:
            pass

    if paths.uv_cache.is_dir() and (uv_bin := shutil.which("uv")):
        try:
            proc = subprocess.run(
                [uv_bin, "cache", "clean"],
                capture_output=True,
                text=True,
                timeout=30.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode == 0:
                ran.append("uv cache clean")
        except OSError:
            pass

    if paths.npm_cache.is_dir() and (npm_bin := shutil.which("npm")):
        try:
            proc = subprocess.run(
                [npm_bin, "cache", "clean", "--force"],
                capture_output=True,
                text=True,
                timeout=30.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode == 0:
                ran.append("npm cache clean --force")
        except OSError:
            pass

    after_mb = 0.0
    for d in (paths.pip_cache, paths.uv_cache, paths.npm_cache):
        mb, _ = measure_directory(d)
        if mb:
            after_mb += mb

    freed = round(max(0.0, before_mb - after_mb), 1)
    return freed, ran


def _execute_target(
    target: str,
    paths: CleanupTargetPaths,
    min_age_days: int,
) -> dict[str, Any]:
    if target == "user_temp":
        freed, deleted, skipped = _clear_directory_safe(paths.user_temp, min_age_days=min_age_days)
        return {
            "target": target,
            "freed_mb": freed,
            "deleted_files": deleted,
            "skipped_locked": skipped,
        }

    if target == "windows_temp":
        freed, deleted, skipped = _clear_directory_safe(
            paths.windows_temp, min_age_days=min_age_days
        )
        return {
            "target": target,
            "freed_mb": freed,
            "deleted_files": deleted,
            "skipped_locked": skipped,
        }

    if target == "shader_cache":
        freed, deleted, skipped = _clear_directory_safe(paths.shader_cache, min_age_days=0)
        return {
            "target": target,
            "freed_mb": freed,
            "deleted_files": deleted,
            "skipped_locked": skipped,
        }

    if target == "crash_dumps_and_wer":
        total_freed = 0.0
        total_deleted = 0
        total_skipped = 0
        for folder in (paths.crash_dumps, paths.wer_reports[0], paths.wer_reports[1]):
            if folder.is_dir():
                f_mb, d_cnt, s_cnt = _clear_directory_safe(folder, min_age_days=0)
                total_freed += f_mb
                total_deleted += d_cnt
                total_skipped += s_cnt
        return {
            "target": target,
            "freed_mb": round(total_freed, 1),
            "deleted_files": total_deleted,
            "skipped_locked": total_skipped,
        }

    if target == "dev_caches":
        freed, tools_ran = _run_dev_caches_cleanup(paths)
        return {"target": target, "freed_mb": freed, "tools_executed": tools_ran}

    if target == "recycle_bin":
        from win_doctor_mcp.collectors.disk_cleanup import query_recycle_bin

        before_mb, _ = query_recycle_bin(str(paths.system_drive_root))
        run_powershell("Clear-RecycleBin -Force -ErrorAction SilentlyContinue", timeout=30.0)
        after_mb, _ = query_recycle_bin(str(paths.system_drive_root))
        freed = (
            round(max(0.0, (before_mb or 0.0) - (after_mb or 0.0)), 1)
            if before_mb is not None
            else None
        )
        return {"target": target, "freed_mb": freed}

    if target == "delivery_optimization":
        before_mb, _ = measure_directory(paths.delivery_opt_cache)
        run_powershell("Delete-DeliveryOptimizationCache -Force", timeout=60.0)
        after_mb, _ = measure_directory(paths.delivery_opt_cache)
        freed = (
            round(max(0.0, (before_mb or 0.0) - (after_mb or 0.0)), 1)
            if before_mb is not None and after_mb is not None
            else None
        )
        return {"target": target, "freed_mb": freed}

    if target == "windows_update_cache":
        before_mb, _ = measure_directory(paths.windows_update_download)
        run_powershell("Stop-Service -Name wuauserv -Force", timeout=30.0)
        try:
            freed, deleted, skipped = _clear_directory_safe(
                paths.windows_update_download, min_age_days=0
            )
        finally:
            run_powershell("Start-Service -Name wuauserv", timeout=30.0)
        return {
            "target": target,
            "freed_mb": freed if freed > 0 else before_mb,
            "deleted_files": deleted,
            "skipped_locked": skipped,
        }

    if target == "dism_component_cleanup":
        proc = subprocess.run(
            ["Dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180.0,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise RuntimeError(f"DISM component cleanup failed: {detail}")
        return {"target": target, "freed_mb": None, "status": "completed"}

    raise ValueError(f"Unsupported cleanup target: {target}")


def run_disk_cleanup(
    targets: list[str],
    dry_run: bool = True,
    min_age_days: int = 1,
    *,
    actions_enabled: bool = True,
    storage_dir: Path | None = None,
    paths: CleanupTargetPaths | None = None,
) -> dict[str, Any]:
    """Safely reclaim disk space across strictly whitelisted official Windows/dev targets."""
    tool_name = "run_disk_cleanup"
    elevated = is_elevated()
    age_days = clamp_int(min_age_days, 0, 365)

    if not targets:
        return make_error_response(
            tool=tool_name,
            error="targets list cannot be empty.",
            hint=f"Valid targets: {', '.join(VALID_CLEANUP_TARGETS)}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    deduped: list[str] = []
    invalid: list[str] = []
    for raw in targets:
        t = (raw or "").strip()
        if t not in VALID_CLEANUP_TARGETS:
            invalid.append(t)
        elif t not in deduped:
            deduped.append(t)

    if invalid:
        return make_error_response(
            tool=tool_name,
            error=f"Unsupported cleanup target(s): {', '.join(invalid)}.",
            hint=f"Only whitelisted targets are allowed: {', '.join(VALID_CLEANUP_TARGETS)}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if not is_windows():
        return make_error_response(
            tool=tool_name,
            error="Disk cleanup is only supported on Windows.",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    resolved_paths = paths or resolve_cleanup_paths()
    manual_cmds = build_cleanup_manual_commands(deduped, resolved_paths, age_days)
    admin_targets = [t for t in deduped if t in ELEVATED_CLEANUP_TARGETS]
    user_targets = [t for t in deduped if t not in ELEVATED_CLEANUP_TARGETS]

    if dry_run:
        candidates, _, free_gb = collect_cleanup_candidates(paths=resolved_paths)
        cand_map = {c.target: c for c in candidates}
        planned = []
        est_total = 0.0
        for t in deduped:
            c = cand_map[t]
            if c.size_mb is not None:
                est_total += c.size_mb
            planned.append(
                {
                    "target": t,
                    "display_name": c.display_name,
                    "official_tool": c.official_tool,
                    "estimated_mb": c.size_mb,
                    "requires_elevation": c.requires_elevation,
                }
            )
        return make_success_response(
            tool=tool_name,
            data={
                "dry_run": True,
                "applied": False,
                "reversible": False,
                "min_age_days": age_days,
                "system_drive_free_gb": free_gb,
                "total_estimated_mb": round(est_total, 1),
                "requires_elevation": bool(admin_targets) and not elevated,
                "targets": planned,
                "manual_commands": manual_cmds.model_dump(),
                "note": (
                    "Disk cleanup permanently deletes temporary/cache files and cannot be "
                    "rolled back. Call again with dry_run=false after user confirmation."
                ),
            },
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )

    if admin_targets and not elevated:
        admin_cmds = build_cleanup_manual_commands(admin_targets, resolved_paths, age_days)
        hint_extra = (
            f" Non-elevated targets ({', '.join(user_targets)}) can be run without Admin."
            if user_targets
            else ""
        )
        return make_error_response(
            tool=tool_name,
            error=(
                "Administrator privileges are required for cleanup target(s): "
                f"{', '.join(admin_targets)}."
            ),
            hint=(
                "Run these commands in an elevated PowerShell window, or launch your "
                f"MCP client as Administrator.{hint_extra}"
            ),
            is_elevated=False,
            actions_enabled=actions_enabled,
            requires_elevation=True,
            blocked_by_guardrail=False,
            manual_commands=admin_cmds,
        )

    free_before = get_system_drive_free_gb(resolved_paths.system_drive_root)
    results: list[dict[str, Any]] = []
    warnings: list[str] = []
    total_freed_mb = 0.0

    for t in deduped:
        try:
            res = _execute_target(t, resolved_paths, age_days)
            results.append(res)
            if isinstance(res.get("freed_mb"), (int, float)):
                total_freed_mb += float(res["freed_mb"])
        except (PowerShellError, RuntimeError, OSError) as exc:
            msg = exc.message if isinstance(exc, PowerShellError) else str(exc)
            warnings.append(f"{t}: {msg}")
            results.append({"target": t, "error": msg})

    free_after = get_system_drive_free_gb(resolved_paths.system_drive_root)
    total_freed_mb = round(total_freed_mb, 1)

    entry = append_change(
        action_type=tool_name,
        target={"targets": deduped},
        previous_state={
            "reversible": False,
            "system_drive_free_gb": free_before,
        },
        new_state={
            "targets": deduped,
            "freed_mb": total_freed_mb,
            "system_drive_free_gb": free_after,
        },
        storage_dir=storage_dir,
    )

    return make_success_response(
        tool=tool_name,
        data={
            "dry_run": False,
            "applied": True,
            "reversible": False,
            "change_id": entry["change_id"],
            "min_age_days": age_days,
            "total_freed_mb": total_freed_mb,
            "system_drive_free_gb_before": free_before,
            "system_drive_free_gb_after": free_after,
            "results": results,
        },
        is_elevated=elevated,
        actions_enabled=actions_enabled,
        warnings=warnings,
    )
