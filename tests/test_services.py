"""Unit tests for get_third_party_services."""

from __future__ import annotations

from win_doctor_mcp.collectors import services
from win_doctor_mcp.platform.file_version import AuthenticodeInfo, FileVersionInfo


def test_services_filters_microsoft_and_handles_svchost_and_turkish(monkeypatch) -> None:
    ps_rows = [
        {
            "Name": "WinDefend",
            "DisplayName": "Microsoft Defender Antivirus Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r'"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"',
            "ProcessId": 100,
        },
        {
            "Name": "MsSvcHost",
            "DisplayName": "MS Hosted Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r"C:\Windows\system32\svchost.exe -k netsvcs",
            "ProcessId": 200,
        },
        {
            "Name": "VendorSvcHost",
            "DisplayName": "Vendor Hosted Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r"C:\Windows\system32\svchost.exe -k vendor",
            "ProcessId": 300,
        },
        {
            "Name": "TürkçeServis",
            "DisplayName": "Özel Türkçe Servis",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r'"C:\Program Files\Şirket Adı\özel_servis.exe" --flag',
            "ProcessId": 300,  # shared PID with VendorSvcHost to test dedup
        },
        {
            "Name": "StoppedAutoVendor",
            "DisplayName": "Stopped Auto Vendor",
            "State": "Stopped",
            "StartMode": "Auto",
            "PathName": r"C:\Program Files\Acme\updater.exe",
            "ProcessId": 0,
        },
    ]

    monkeypatch.setattr(services, "is_windows", lambda: True)
    monkeypatch.setattr(services, "run_powershell_json_list", lambda _s, timeout=15.0: ps_rows)
    monkeypatch.setattr(
        services,
        "read_service_dll",
        lambda name: (
            r"C:\Windows\System32\ms_svc.dll"
            if name == "MsSvcHost"
            else r"C:\Program Files\Vendor\vendor_svc.dll"
            if name == "VendorSvcHost"
            else None
        ),
    )

    def _fake_ver(path: str) -> FileVersionInfo:
        low = path.lower()
        if "msmpeng" in low or "ms_svc" in low:
            return FileVersionInfo(company_name="Microsoft Corporation")
        if "vendor_svc" in low:
            return FileVersionInfo(company_name="Vendor Corp")
        if "özel_servis" in low:
            return FileVersionInfo(company_name="Türkçe Yazılım A.Ş.")
        return FileVersionInfo(company_name="Acme Inc.")

    monkeypatch.setattr(services, "get_file_version_info", _fake_ver)
    monkeypatch.setattr(
        services,
        "_get_process_private_mb",
        lambda pid, cache: 50.0 if pid == 300 else None,
    )

    resp = services.get_third_party_services(limit=10, include_stopped_auto=True)
    assert resp["ok"] is True
    assert resp["total_matched"] == 3
    assert resp["data"]["summary"]["running_count"] == 2
    assert resp["data"]["summary"]["auto_stopped_count"] == 1
    assert resp["data"]["summary"]["total_running_private_mb"] == 50.0
    names = [s["name"] for s in resp["data"]["services"]]
    assert "WinDefend" not in names
    assert "MsSvcHost" not in names
    assert "TürkçeServis" in names
    assert "VendorSvcHost" in names
    assert "StoppedAutoVendor" in names


def test_services_authenticode_fallback_excludes_ms_and_keeps_signed_vendor(monkeypatch) -> None:
    ps_rows = [
        {
            "Name": "LSM",
            "DisplayName": "LSM",
            "State": "Running",
            "StartMode": "Unknown",
            "PathName": None,
            "ProcessId": 1212,
        },
        {
            "Name": "MsNoVerSvc",
            "DisplayName": "MS Service Without CompanyName",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r'"C:\Program Files\MSHelper\mshelper.exe"',
            "ProcessId": 400,
        },
        {
            "Name": "SignedVendorSvc",
            "DisplayName": "Signed Vendor Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r'"C:\Program Files\Vendor\svc.exe"',
            "ProcessId": 500,
        },
    ]
    monkeypatch.setattr(services, "is_windows", lambda: True)
    monkeypatch.setattr(services, "run_powershell_json_list", lambda _s, timeout=15.0: ps_rows)
    monkeypatch.setattr(services, "get_file_version_info", lambda _p: FileVersionInfo())
    monkeypatch.setattr(services, "_get_process_private_mb", lambda _pid, _c: 12.0)
    monkeypatch.setattr(
        services,
        "get_authenticode_info_batch",
        lambda _paths: {
            r"c:\program files\mshelper\mshelper.exe": AuthenticodeInfo(
                is_valid=True,
                is_os_binary=True,
                subject="CN=Microsoft Windows, O=Microsoft Corporation, C=US",
                organization="Microsoft Corporation",
            ),
            r"c:\program files\vendor\svc.exe": AuthenticodeInfo(
                is_valid=True,
                is_os_binary=False,
                subject="CN=Vendor LLC, O=Vendor LLC, C=US",
                organization="Vendor LLC",
            ),
        },
    )

    resp = services.get_third_party_services(limit=10)
    assert resp["ok"] is True
    assert resp["total_matched"] == 1
    assert resp["data"]["services"][0]["name"] == "SignedVendorSvc"
    assert resp["data"]["services"][0]["company"] == "Vendor LLC"
