"""Unit tests for get_third_party_drivers."""

from __future__ import annotations

from win_doctor_mcp.collectors import drivers
from win_doctor_mcp.platform.file_version import AuthenticodeInfo, FileVersionInfo
from win_doctor_mcp.platform.powershell import PowerShellError


def test_drivers_excludes_microsoft_and_normalizes_paths(monkeypatch) -> None:
    rows = [
        {
            "Name": "Ntfs",
            "DisplayName": "Ntfs",
            "ServiceType": "File System Driver",
            "StartMode": "Boot",
            "PathName": r"\SystemRoot\system32\DRIVERS\ntfs.sys",
        },
        {
            "Name": "rt640x64",
            "DisplayName": "Realtek Gaming 2.5GbE",
            "ServiceType": "Kernel Driver",
            "StartMode": "Manual",
            "PathName": r"\SystemRoot\System32\DriverStore\FileRepository\rt640x64.sys",
        },
        {
            "Name": "vgk",
            "DisplayName": "Vanguard",
            "ServiceType": "Kernel Driver",
            "StartMode": "Boot",
            "PathName": r"\??\C:\Program Files\Riot Vanguard\vgk.sys",
        },
    ]

    monkeypatch.setattr(drivers, "is_windows", lambda: True)
    monkeypatch.setattr(drivers, "run_powershell_json_list", lambda _s, timeout=15.0: rows)

    def _fake_ver(path: str) -> FileVersionInfo:
        low = path.lower()
        if "ntfs.sys" in low:
            return FileVersionInfo(company_name="Microsoft Corporation")
        if "rt640x64" in low:
            return FileVersionInfo(
                company_name="Realtek Semiconductor Corp.",
                file_description="Realtek NDIS Driver",
                file_version="10.68",
            )
        return FileVersionInfo(
            company_name="Riot Games, Inc.",
            file_description="Vanguard Driver",
            file_version="1.0",
        )

    monkeypatch.setattr(drivers, "get_file_version_info", _fake_ver)
    monkeypatch.setattr(drivers, "get_authenticode_info_batch", lambda _paths: {})

    resp = drivers.get_third_party_drivers(limit=30)
    assert resp["ok"] is True
    assert resp["total_matched"] == 2
    names = [d["name"] for d in resp["data"]["drivers"]]
    assert names == ["rt640x64", "vgk"]
    assert resp["data"]["drivers"][1]["driver_path"] == r"C:\Program Files\Riot Vanguard\vgk.sys"


def test_drivers_powershell_error_returns_clean_envelope(monkeypatch) -> None:
    monkeypatch.setattr(drivers, "is_windows", lambda: True)

    def _fail(_s: str, timeout: float = 15.0):
        raise PowerShellError("CIM failed", hint="Retry")

    monkeypatch.setattr(drivers, "run_powershell_json_list", _fail)
    resp = drivers.get_third_party_drivers()
    assert resp["ok"] is False
    assert resp["error"] == "CIM failed"
    assert resp["hint"] == "Retry"


def test_drivers_authenticode_fallback_excludes_ms_and_populates_vendor(monkeypatch) -> None:
    rows = [
        {
            "Name": "CimFS",
            "DisplayName": "CimFS",
            "ServiceType": "File System Driver",
            "StartMode": "System",
            "PathName": r"\SystemRoot\system32\drivers\CimFS.sys",
        },
        {
            "Name": "ThirdPartyNoVer",
            "DisplayName": "ThirdPartyNoVer",
            "ServiceType": "Kernel Driver",
            "StartMode": "Manual",
            "PathName": r"\??\C:\Program Files\Acme\acme.sys",
        },
    ]
    monkeypatch.setattr(drivers, "is_windows", lambda: True)
    monkeypatch.setattr(drivers, "run_powershell_json_list", lambda _s, timeout=15.0: rows)
    monkeypatch.setattr(drivers, "get_file_version_info", lambda _p: FileVersionInfo())
    monkeypatch.setattr(
        drivers,
        "get_authenticode_info_batch",
        lambda _paths: {
            r"c:\windows\system32\drivers\cimfs.sys": AuthenticodeInfo(
                is_valid=True,
                is_os_binary=True,
                subject="CN=Microsoft Windows, O=Microsoft Corporation, C=US",
                organization="Microsoft Corporation",
            ),
            r"c:\program files\acme\acme.sys": AuthenticodeInfo(
                is_valid=True,
                is_os_binary=False,
                subject='CN="Acme Corp", O="Acme, Inc.", C=US',
                organization="Acme, Inc.",
            ),
        },
    )

    resp = drivers.get_third_party_drivers(limit=30)
    assert resp["ok"] is True
    assert resp["total_matched"] == 1
    assert resp["data"]["drivers"][0]["name"] == "ThirdPartyNoVer"
    assert resp["data"]["drivers"][0]["company"] == "Acme, Inc."
