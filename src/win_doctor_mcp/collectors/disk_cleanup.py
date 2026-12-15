"""Tool 9 (v0.2): Read-only disk cleanup & storage reclamation scanner."""

from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from win_doctor_mcp.platform.privileges import is_elevated, is_windows
from win_doctor_mcp.schemas import (
    CleanupCandidateItem,
    DiskCleanupCandidatesData,
    DiskCleanupSummary,
    SystemStorageFileItem,
    make_error_response,
    make_success_response,
)

FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


@dataclass(frozen=True, slots=True)
class CleanupTargetPaths:
    """Resolved filesystem paths for whitelisted cleanup categories."""

    user_temp: Path
    crash_dumps: Path
    wer_reports: tuple[Path, Path]
    shader_cache: Path
    pip_cache: Path
    uv_cache: Path
    npm_cache: Path
    windows_temp: Path
    windows_update_download: Path
    delivery_opt_cache: Path
    system_drive_root: Path


def resolve_cleanup_paths() -> CleanupTargetPaths:
    """Resolve standard Windows and developer cache paths from environment variables."""
    sys_drive = os.environ.get("SYSTEMDRIVE", "C:").rstrip("\\") + "\\"
    sys_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    prog_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    temp_dir = Path(os.environ.get("TEMP") or os.environ.get("TMP") or (local_app / "Temp"))

    return CleanupTargetPaths(
        user_temp=temp_dir,
        crash_dumps=local_app / "CrashDumps",
        wer_reports=(
            prog_data / "Microsoft" / "Windows" / "WER" / "ReportArchive",
            prog_data / "Microsoft" / "Windows" / "WER" / "ReportQueue",
        ),
        shader_cache=local_app / "D3DSCache",
        pip_cache=local_app / "pip" / "Cache",
        uv_cache=local_app / "uv" / "cache",
        npm_cache=local_app / "npm-cache",
        windows_temp=sys_root / "Temp",
        windows_update_download=sys_root / "SoftwareDistribution" / "Download",
        delivery_opt_cache=sys_root / "SoftwareDistribution" / "DeliveryOptimization" / "Cache",
        system_drive_root=Path(sys_drive),
    )


def is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    """Return True if a DirEntry is a symlink or Windows NTFS junction/reparse point."""
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def measure_directory(path: Path) -> tuple[float | None, int | None]:
    """Safely measure total MB and file count inside a directory without following links."""
    if not path.exists():
        return 0.0, 0
    if not path.is_dir():
        return None, None

    total_bytes = 0
    file_count = 0
    any_accessible = False
    stack = [str(path)]

    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                any_accessible = True
                for entry in it:
                    if is_reparse_or_symlink(entry):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            total_bytes += int(st.st_size)
                            file_count += 1
                    except OSError:
                        continue
        except PermissionError:
            if cur == str(path):
                return None, None
            continue
        except OSError:
            continue

    if not any_accessible:
        return None, None
    return round(total_bytes / (1024 * 1024), 1), file_count


def _combine_measurements(paths: list[Path]) -> tuple[float | None, int | None]:
    total_mb = 0.0
    total_files = 0
    saw_any = False
    for p in paths:
        mb, cnt = measure_directory(p)
        if mb is not None and cnt is not None:
            total_mb += mb
            total_files += cnt
            saw_any = True
    if not saw_any:
        return None, None
    return round(total_mb, 1), total_files


def query_recycle_bin(root: str = "C:\\") -> tuple[float | None, int | None]:
    """Query Recycle Bin byte size and item count via Win32 SHQueryRecycleBinW."""
    if not is_windows():
        return None, None
    try:
        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(root, ctypes.byref(info))
        if hr != 0:
            return None, None
        size_mb = round(max(0, int(info.i64Size)) / (1024 * 1024), 1)
        items = max(0, int(info.i64NumItems))
        return size_mb, items
    except OSError:
        return None, None


def get_system_drive_free_gb(root: Path | None = None) -> float | None:
    """Return free space on the Windows system drive in GB."""
    target = str(root or resolve_cleanup_paths().system_drive_root)
    try:
        return round(psutil.disk_usage(target).free / (1024**3), 1)
    except OSError:
        return None


def _collect_system_files(root: Path) -> list[SystemStorageFileItem]:
    specs = [
        (
            "hiberfil.sys",
            "Hibernation & Fast Startup file. Disable via `powercfg /h off` (Admin) "
            "if you do not use Hibernate or Fast Startup.",
        ),
        (
            "pagefile.sys",
            "Windows virtual memory paging file. Managed by Windows; do not delete manually.",
        ),
        (
            "swapfile.sys",
            "Windows UWP/Modern app swap file. Managed automatically by Windows.",
        ),
        (
            "Windows.old",
            "Previous Windows installation backup. Reclaim via Storage Sense or Disk Cleanup.",
        ),
    ]
    found: list[SystemStorageFileItem] = []
    for fname, note in specs:
        fpath = root / fname
        try:
            st = os.stat(fpath, follow_symlinks=False)
            if os.path.isdir(fpath):
                mb, _ = measure_directory(fpath)
                size_gb = round((mb or 0.0) / 1024.0, 2)
            else:
                size_gb = round(int(st.st_size) / (1024**3), 2)
            found.append(
                SystemStorageFileItem(
                    name=fname,
                    path=str(fpath),
                    size_gb=size_gb,
                    note=note,
                )
            )
        except OSError:
            continue
    return found


def collect_cleanup_candidates(
    paths: CleanupTargetPaths | None = None,
) -> tuple[list[CleanupCandidateItem], list[SystemStorageFileItem], float | None]:
    """Measure all 9 whitelisted cleanup targets and major system storage files."""
    p = paths or resolve_cleanup_paths()

    user_temp_mb, user_temp_files = measure_directory(p.user_temp)
    rb_mb, rb_items = query_recycle_bin(str(p.system_drive_root))
    crash_mb, crash_files = _combine_measurements(
        [p.crash_dumps, p.wer_reports[0], p.wer_reports[1]]
    )
    shader_mb, shader_files = measure_directory(p.shader_cache)
    dev_mb, dev_files = _combine_measurements([p.pip_cache, p.uv_cache, p.npm_cache])
    win_temp_mb, win_temp_files = measure_directory(p.windows_temp)
    wu_mb, wu_files = measure_directory(p.windows_update_download)
    do_mb, do_files = measure_directory(p.delivery_opt_cache)

    candidates = [
        CleanupCandidateItem(
            target="user_temp",
            display_name="User Temporary Files (%TEMP%)",
            official_tool="Windows Temp Cleanup (Remove-Item $env:TEMP\\*)",
            path=str(p.user_temp),
            size_mb=user_temp_mb,
            file_count=user_temp_files,
            requires_elevation=False,
            reversible=False,
            note="Safe to clean; files newer than min_age_days are skipped by default.",
        ),
        CleanupCandidateItem(
            target="recycle_bin",
            display_name="Windows Recycle Bin",
            official_tool="Clear-RecycleBin -Force",
            path=str(p.system_drive_root) + "$Recycle.Bin",
            size_mb=rb_mb,
            file_count=rb_items,
            requires_elevation=False,
            reversible=False,
            note="Permanently empties items currently in the Recycle Bin.",
        ),
        CleanupCandidateItem(
            target="crash_dumps_and_wer",
            display_name="Local Crash Dumps & Windows Error Reports",
            official_tool="Remove-Item CrashDumps / WER ReportArchive",
            path=str(p.crash_dumps),
            size_mb=crash_mb,
            file_count=crash_files,
            requires_elevation=False,
            reversible=False,
            note="Old application crash dumps and diagnostic error archives.",
        ),
        CleanupCandidateItem(
            target="shader_cache",
            display_name="DirectX Shader Cache (D3DSCache)",
            official_tool="Remove-Item $env:LOCALAPPDATA\\D3DSCache\\*",
            path=str(p.shader_cache),
            size_mb=shader_mb,
            file_count=shader_files,
            requires_elevation=False,
            reversible=False,
            note="Safe to clear; games/apps rebuild shaders on demand.",
        ),
        CleanupCandidateItem(
            target="dev_caches",
            display_name="Developer Package Caches (pip / uv / npm)",
            official_tool="pip cache purge / uv cache clean / npm cache clean --force",
            path=f"{p.pip_cache}; {p.uv_cache}; {p.npm_cache}",
            size_mb=dev_mb,
            file_count=dev_files,
            requires_elevation=False,
            reversible=False,
            note="Downloaded package archive caches; packages re-download if reinstalled.",
        ),
        CleanupCandidateItem(
            target="windows_temp",
            display_name="Windows System Temp (C:\\Windows\\Temp)",
            official_tool="Remove-Item $env:SystemRoot\\Temp\\*",
            path=str(p.windows_temp),
            size_mb=win_temp_mb,
            file_count=win_temp_files,
            requires_elevation=True,
            reversible=False,
            note="Requires Administrator privileges for full system temp access.",
        ),
        CleanupCandidateItem(
            target="windows_update_cache",
            display_name="Windows Update Download Cache",
            official_tool="Stop-Service wuauserv -> Clear SoftwareDistribution\\Download -> Start",
            path=str(p.windows_update_download),
            size_mb=wu_mb,
            file_count=wu_files,
            requires_elevation=True,
            reversible=False,
            note="Requires Administrator privileges; Windows Update re-downloads needed files.",
        ),
        CleanupCandidateItem(
            target="delivery_optimization",
            display_name="Windows Delivery Optimization Cache",
            official_tool="Delete-DeliveryOptimizationCache -Force",
            path=str(p.delivery_opt_cache),
            size_mb=do_mb,
            file_count=do_files,
            requires_elevation=True,
            reversible=False,
            note="Official Delivery Optimization peer-cache cleaner (requires Admin).",
        ),
        CleanupCandidateItem(
            target="dism_component_cleanup",
            display_name="Windows Component Store Cleanup (WinSxS)",
            official_tool="Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
            path=str(p.windows_temp.parent / "WinSxS"),
            size_mb=None,
            file_count=None,
            requires_elevation=True,
            reversible=False,
            note=(
                "Safe WinSxS superseded component cleanup via official DISM "
                "(size not pre-scanned to keep diagnostics fast; requires Admin)."
            ),
        ),
    ]

    candidates.sort(key=lambda c: (c.requires_elevation, -(c.size_mb or -1.0), c.target))
    sys_files = _collect_system_files(p.system_drive_root)
    free_gb = get_system_drive_free_gb(p.system_drive_root)
    return candidates, sys_files, free_gb


def get_disk_cleanup_candidates(
    *,
    actions_enabled: bool = False,
    paths: CleanupTargetPaths | None = None,
) -> dict[str, Any]:
    """Scan safe, official Windows & developer cleanup categories and system storage files."""
    tool_name = "get_disk_cleanup_candidates"
    elevated = is_elevated()

    try:
        candidates, sys_files, free_gb = collect_cleanup_candidates(paths=paths)
        total_mb = round(sum(c.size_mb for c in candidates if c.size_mb is not None), 1)
        non_elev_mb = round(
            sum(
                c.size_mb for c in candidates if c.size_mb is not None and not c.requires_elevation
            ),
            1,
        )

        data = DiskCleanupCandidatesData(
            summary=DiskCleanupSummary(
                total_measurable_reclaimable_mb=total_mb,
                non_elevated_reclaimable_mb=non_elev_mb,
                system_drive_free_gb=free_gb,
            ),
            candidates=candidates,
            system_files=sys_files,
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            truncated=False,
            total_matched=len(candidates),
            returned_count=len(candidates),
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to scan disk cleanup candidates: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
        )
