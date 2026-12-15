"""Hardcoded safety guardrails that cannot be bypassed by AI callers."""

from __future__ import annotations

import os
from dataclasses import dataclass

from win_doctor_mcp.platform.file_version import (
    extract_executable_path,
    is_microsoft_company,
    normalize_windows_path,
)

CRITICAL_WINDOWS_SERVICES: frozenset[str] = frozenset(
    {
        "rpcss",
        "dcomlaunch",
        "rpceptmapper",
        "lsm",
        "plugplay",
        "power",
        "profsvc",
        "sams",
        "samss",
        "schedule",
        "systemeventsbroker",
        "usermanager",
        "eventlog",
        "winmgmt",
        "cryptsvc",
        "dhcp",
        "dnscache",
        "nsi",
        "wlansvc",
        "netman",
        "netprofm",
        "lanmanworkstation",
        "lanmanserver",
        "bfe",
        "mpssvc",
        "windefend",
        "securityhealthservice",
        "wscsvc",
        "audiosrv",
        "audioendpointbuilder",
        "wuauserv",
        "trustedinstaller",
        "bits",
        "appinfo",
        "vss",
        "defragsvc",
        "brokerinfrastructure",
        "coremessagingregistrar",
        "staterepository",
    }
)

_PROTECTED_STARTUP_NAMES: frozenset[str] = frozenset({"securityhealth", "windowsdefender"})


@dataclass(frozen=True, slots=True)
class GuardrailResult:
    """Result of a safety guardrail evaluation."""

    allowed: bool
    reason: str | None = None


def _is_system_folder_non_driverstore(path: str | None) -> bool:
    if not path:
        return False
    norm = normalize_windows_path(path).lower()
    in_sys = "\\windows\\system32\\" in norm or "\\windows\\syswow64\\" in norm
    return in_sys and "\\driverstore\\" not in norm


def _is_system_folder(path: str | None) -> bool:
    if not path:
        return False
    norm = normalize_windows_path(path).lower()
    return "\\windows\\system32\\" in norm or "\\windows\\syswow64\\" in norm


def check_service(
    service_name: str,
    executable_path: str | None = None,
    company: str | None = None,
) -> GuardrailResult:
    """Block modifications to critical Windows, Microsoft, or svchost/System32 services."""
    clean_name = (service_name or "").strip().lower()
    if not clean_name:
        return GuardrailResult(allowed=False, reason="Service name cannot be empty.")

    if clean_name in CRITICAL_WINDOWS_SERVICES:
        return GuardrailResult(
            allowed=False,
            reason=f"Service '{service_name}' is in the protected critical Windows services list.",
        )

    if is_microsoft_company(company):
        return GuardrailResult(
            allowed=False,
            reason=(
                f"Service '{service_name}' is published by Microsoft ('{company}') "
                "and is protected."
            ),
        )

    if executable_path:
        norm = normalize_windows_path(executable_path)
        if os.path.basename(norm).lower() == "svchost.exe":
            return GuardrailResult(
                allowed=False,
                reason=f"Service '{service_name}' runs inside svchost.exe and is protected.",
            )
        if _is_system_folder_non_driverstore(norm):
            return GuardrailResult(
                allowed=False,
                reason=(
                    f"Service '{service_name}' resides in Windows System32/SysWOW64 "
                    f"('{norm}') and is protected."
                ),
            )

    return GuardrailResult(allowed=True)


def check_scheduled_task(
    task_path: str,
    task_name: str,
    author: str | None = None,
) -> GuardrailResult:
    """Block modifications to Microsoft-owned scheduled tasks."""
    norm_path = (task_path or "\\").strip().replace("/", "\\")
    if not norm_path.startswith("\\"):
        norm_path = "\\" + norm_path
    if not norm_path.endswith("\\"):
        norm_path = norm_path + "\\"

    if norm_path.lower().startswith("\\microsoft\\"):
        return GuardrailResult(
            allowed=False,
            reason=f"Scheduled task '{norm_path}{task_name}' is under \\Microsoft\\ and protected.",
        )

    if norm_path == "\\" and author and "microsoft" in author.lower():
        return GuardrailResult(
            allowed=False,
            reason=(
                f"Root scheduled task '{task_name}' has Microsoft author ('{author}') "
                "and is protected."
            ),
        )

    return GuardrailResult(allowed=True)


def check_startup_item(
    name: str,
    source: str,
    command: str | None = None,
    company: str | None = None,
) -> GuardrailResult:
    """Block modifications to Windows security or Microsoft System32 startup entries."""
    clean_name = (name or "").strip().lower()
    if clean_name in _PROTECTED_STARTUP_NAMES:
        return GuardrailResult(
            allowed=False,
            reason=f"Startup item '{name}' ({source}) is a protected Windows security component.",
        )

    exe_path = extract_executable_path(command) if command else None
    if is_microsoft_company(company) and _is_system_folder(exe_path):
        return GuardrailResult(
            allowed=False,
            reason=(
                f"Startup item '{name}' ({source}) is a Microsoft System32 binary and is protected."
            ),
        )

    return GuardrailResult(allowed=True)
