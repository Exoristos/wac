"""Unit tests for safety guardrails (services, scheduled tasks, startup items)."""

from __future__ import annotations

from win_doctor_mcp.safety import guardrails


def test_critical_services_are_blocked_case_insensitive() -> None:
    for name in ("WinDefend", "wlansvc", "RpcSs", "Dhcp", "stateRepository", "AudioSrv"):
        res = guardrails.check_service(name)
        assert res.allowed is False
        assert res.reason is not None


def test_microsoft_company_and_svchost_and_system32_are_blocked() -> None:
    assert guardrails.check_service("CustomSvc", company="Microsoft Corporation").allowed is False
    assert (
        guardrails.check_service(
            "CustomSvc",
            executable_path=r"C:\Windows\System32\svchost.exe",
            company="ThirdParty",
        ).allowed
        is False
    )
    assert (
        guardrails.check_service(
            "CustomSvc",
            executable_path=r"C:\Windows\System32\foo.exe",
            company="ThirdParty",
        ).allowed
        is False
    )


def test_third_party_driverstore_and_program_files_services_are_allowed() -> None:
    assert (
        guardrails.check_service(
            "ArmouryCrateService",
            executable_path=r"C:\Program Files\ASUS\ArmouryCrate.Service.exe",
            company="ASUSTeK Computer Inc.",
        ).allowed
        is True
    )
    assert (
        guardrails.check_service(
            "RtkAudioService",
            executable_path=r"C:\Windows\System32\DriverStore\FileRepository\rtk.inf\RtkSvc.exe",
            company="Realtek Semiconductor Corp.",
        ).allowed
        is True
    )


def test_scheduled_task_guardrails() -> None:
    assert (
        guardrails.check_scheduled_task(r"\Microsoft\Windows\Defrag", "ScheduledDefrag").allowed
        is False
    )
    assert (
        guardrails.check_scheduled_task("\\", "MsRootTask", author="Microsoft Corporation").allowed
        is False
    )
    assert (
        guardrails.check_scheduled_task("\\Adobe\\", "AdobeGCInvoker", author="Adobe Inc.").allowed
        is True
    )
    assert (
        guardrails.check_scheduled_task("\\", "VendorUpdater", author="Vendor Inc.").allowed is True
    )


def test_startup_item_guardrails() -> None:
    assert guardrails.check_startup_item("SecurityHealth", r"HKLM\Run").allowed is False
    assert guardrails.check_startup_item("WindowsDefender", r"HKLM\Run").allowed is False
    assert (
        guardrails.check_startup_item(
            "MsSysTool",
            r"HKLM\Run",
            command=r"C:\Windows\System32\mstool.exe",
            company="Microsoft Corporation",
        ).allowed
        is False
    )
    assert (
        guardrails.check_startup_item(
            "Steam",
            r"HKCU\Run",
            command=r'"C:\Program Files (x86)\Steam\steam.exe" -silent',
            company="Valve Corporation",
        ).allowed
        is True
    )
