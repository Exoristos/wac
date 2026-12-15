"""Unit tests for get_background_network_summary."""

from __future__ import annotations

from types import SimpleNamespace

import psutil

from win_doctor_mcp.collectors import network


def test_normalize_remote_ip_filters_and_unmaps() -> None:
    assert network.normalize_remote_ip("127.0.0.1") is None
    assert network.normalize_remote_ip("::1") is None
    assert network.normalize_remote_ip("0.0.0.0") is None
    assert network.normalize_remote_ip("169.254.1.5") is None
    assert network.normalize_remote_ip("224.0.0.251") is None
    assert network.normalize_remote_ip("::ffff:162.159.135.233") == ("162.159.135.233", False)
    assert network.normalize_remote_ip("::ffff:192.168.1.10") == ("192.168.1.10", True)


def test_background_network_summary_fallback_and_grouping(monkeypatch) -> None:
    def _deny(kind: str = "inet"):
        raise psutil.AccessDenied(pid=0)

    conns = [
        SimpleNamespace(
            pid=101,
            raddr=SimpleNamespace(ip="::ffff:162.159.135.233", port=443),
            status="ESTABLISHED",
        ),
        SimpleNamespace(
            pid=102, raddr=SimpleNamespace(ip="162.159.135.233", port=443), status="ESTABLISHED"
        ),
        SimpleNamespace(
            pid=102, raddr=SimpleNamespace(ip="192.168.1.50", port=8080), status="CLOSE_WAIT"
        ),
        SimpleNamespace(
            pid=101, raddr=SimpleNamespace(ip="127.0.0.1", port=9000), status="ESTABLISHED"
        ),
        SimpleNamespace(pid=101, raddr=(), status="LISTEN"),
    ]

    class _FakeIterProc:
        def net_connections(self, kind: str = "inet"):
            return conns

    monkeypatch.setattr(network.psutil, "net_connections", _deny)
    monkeypatch.setattr(network.psutil, "process_iter", lambda _attrs=None: [_FakeIterProc()])
    monkeypatch.setattr(
        network,
        "_get_pid_metadata",
        lambda pid, _cache: ("Discord.exe", r"C:\Users\u\Discord.exe", 200 * 1024 * 1024),
    )

    resp = network.get_background_network_summary(limit=25, include_private_ips=False)
    assert resp["ok"] is True
    assert len(resp["warnings"]) == 1
    assert resp["data"]["summary"]["total_remote_connections"] == 2
    assert resp["data"]["summary"]["established_connections"] == 2
    grp = resp["data"]["processes"][0]
    assert grp["name"] == "Discord.exe"
    assert grp["process_count"] == 2
    assert grp["private_mb"] == 400.0
    assert grp["top_remote_endpoints"][0] == {
        "ip": "162.159.135.233",
        "port": 443,
        "count": 2,
        "is_private_ip": False,
    }
