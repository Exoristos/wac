"""Unit tests for get_startup_items and StartupApproved binary decoding."""

from __future__ import annotations

import struct

from win_doctor_mcp.collectors import startup
from win_doctor_mcp.platform.file_version import FileVersionInfo, parse_lnk_target_bytes


def test_decode_startup_approved_masks() -> None:
    assert startup.decode_startup_approved(None) is True
    assert startup.decode_startup_approved(b"") is True
    assert startup.decode_startup_approved(b"\x02" + b"\x00" * 11) is True
    assert startup.decode_startup_approved(b"\x06" + b"\x00" * 11) is True
    assert startup.decode_startup_approved(b"\x03" + b"\x00" * 11) is False
    assert startup.decode_startup_approved(b"\x07" + b"\x00" * 11) is False


def test_get_startup_items_filtering_and_limit(monkeypatch) -> None:
    monkeypatch.setattr(startup, "is_windows", lambda: True)
    monkeypatch.setattr(
        startup,
        "_read_approved_map",
        lambda spec: {"disabledapp": b"\x03" + b"\x00" * 11} if spec.source == "HKCU\\Run" else {},
    )
    monkeypatch.setattr(
        startup,
        "_collect_registry_entries",
        lambda spec: (
            [
                ("EnabledApp", r'"C:\Program Files\App1\app1.exe" --silent'),
                ("DisabledApp", r'"C:\Program Files\App2\app2.exe"'),
            ]
            if spec.source == "HKCU\\Run"
            else []
        ),
    )
    monkeypatch.setattr(startup, "_collect_folder_entries", lambda _spec: [])
    monkeypatch.setattr(
        startup,
        "get_file_version_info",
        lambda _p: FileVersionInfo(company_name="Acme Corp"),
    )

    resp_enabled = startup.get_startup_items(limit=30, include_disabled=False)
    assert resp_enabled["ok"] is True
    assert resp_enabled["total_matched"] == 1
    assert resp_enabled["data"]["summary"] == {"enabled_count": 1, "disabled_count": 1}
    assert resp_enabled["data"]["items"][0]["name"] == "EnabledApp"

    resp_all = startup.get_startup_items(limit=1, include_disabled=True)
    assert resp_all["truncated"] is True
    assert resp_all["total_matched"] == 2
    assert resp_all["returned_count"] == 1


def _build_synthetic_lnk(target_path: str) -> bytes:
    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0, 0x4C)
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 0x14, 0x02)  # HasLinkInfo only

    base_bytes = target_path.encode("utf-16-le") + b"\x00\x00"
    suffix_bytes = b"\x00\x00"
    li_header_size = 0x24
    u_base_off = li_header_size
    u_suffix_off = u_base_off + len(base_bytes)
    li_size = u_suffix_off + len(suffix_bytes)

    link_info = bytearray(li_size)
    struct.pack_into("<III", link_info, 0, li_size, li_header_size, 0x01)
    struct.pack_into("<II", link_info, 0x1C, u_base_off, u_suffix_off)
    link_info[u_base_off:u_suffix_off] = base_bytes
    link_info[u_suffix_off:] = suffix_bytes
    return bytes(header) + bytes(link_info)


def test_startup_folder_lnk_resolution(monkeypatch) -> None:
    target = r"C:\Program Files\MyApp\myapp.exe"
    assert parse_lnk_target_bytes(_build_synthetic_lnk(target)) == target

    monkeypatch.setattr(startup, "is_windows", lambda: True)
    monkeypatch.setattr(startup, "_read_approved_map", lambda _spec: {})
    monkeypatch.setattr(startup, "_collect_registry_entries", lambda _spec: [])
    monkeypatch.setattr(
        startup,
        "_collect_folder_entries",
        lambda spec: (
            [("MyApp.lnk", r"C:\Users\u\AppData\Roaming\Startup\MyApp.lnk")]
            if spec.source == "StartupFolder (User)"
            else []
        ),
    )
    monkeypatch.setattr(startup, "resolve_lnk_target", lambda _p: target)
    monkeypatch.setattr(
        startup,
        "get_file_version_info",
        lambda p: FileVersionInfo(company_name="MyApp Corp" if p == target else None),
    )

    resp = startup.get_startup_items(limit=30)
    assert resp["ok"] is True
    assert resp["total_matched"] == 1
    item = resp["data"]["items"][0]
    assert item["command"] == target
    assert item["company"] == "MyApp Corp"
