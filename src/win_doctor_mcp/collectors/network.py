"""Tool 8: Process-grouped background network connections summary (zero reverse DNS)."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import psutil

from win_doctor_mcp.platform.privileges import is_elevated
from win_doctor_mcp.schemas import (
    BackgroundNetworkData,
    NetworkProcessItem,
    NetworkSummary,
    RemoteEndpointItem,
    clamp_limit,
    make_error_response,
    make_success_response,
)


@dataclass
class _NetGroupAccumulator:
    name: str
    exe_path: str | None
    pids: set[int] = field(default_factory=set)
    private_bytes: int = 0
    connection_count: int = 0
    established_count: int = 0
    status_counts: Counter[str] = field(default_factory=Counter)
    endpoint_counts: Counter[tuple[str, int, bool]] = field(default_factory=Counter)


def normalize_remote_ip(raw_ip: str) -> tuple[str, bool] | None:
    """Normalize IPv4-mapped IPv6 and filter non-routable local addresses.

    Returns (normalized_ip_str, is_private) or None if the address should be excluded.
    """
    if not raw_ip:
        return None
    cleaned = raw_ip.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return None

    return str(addr), bool(addr.is_private)


def _iter_inet_connections() -> tuple[list[tuple[int, Any]], bool]:
    """Return (pid, conn) pairs via psutil, falling back to per-process on AccessDenied."""
    try:
        return [
            (int(getattr(c, "pid", None) or 0), c) for c in psutil.net_connections(kind="inet")
        ], False
    except psutil.AccessDenied:
        conns: list[tuple[int, Any]] = []
        for proc in psutil.process_iter(["pid"]):
            try:
                info = getattr(proc, "info", None)
                proc_pid = int(
                    (info.get("pid") if isinstance(info, dict) else None)
                    or getattr(proc, "pid", 0)
                    or 0
                )
                for c in proc.net_connections(kind="inet"):
                    c_pid = int(getattr(c, "pid", None) or proc_pid or 0)
                    conns.append((c_pid, c))
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
        return conns, True


def _get_pid_metadata(
    pid: int,
    cache: dict[int, tuple[str, str | None, int]],
) -> tuple[str, str | None, int]:
    if pid in cache:
        return cache[pid]
    if pid <= 0:
        meta = ("System", None, 0)
        cache[pid] = meta
        return meta
    try:
        proc = psutil.Process(pid)
        name = proc.name() or f"pid_{pid}"
        try:
            exe_path: str | None = proc.exe() or None
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            exe_path = None
        try:
            mem = proc.memory_info()
            priv = int(getattr(mem, "private", None) or getattr(mem, "rss", 0))
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            priv = 0
        meta = (name, exe_path, priv)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        meta = (f"pid_{pid}", None, 0)
    cache[pid] = meta
    return meta


def get_background_network_summary(
    limit: int = 25,
    include_private_ips: bool = True,
    *,
    actions_enabled: bool = False,
) -> dict[str, Any]:
    """Summarize remote network connections grouped by process executable with zero DNS."""
    tool_name = "get_background_network_summary"
    elevated = is_elevated()
    clamped_limit = clamp_limit(limit)
    warnings: list[str] = []

    try:
        raw_conns, used_fallback = _iter_inet_connections()
        if used_fallback:
            warnings.append(
                "System-wide net_connections raised AccessDenied; fell back to accessible "
                "processes. Run elevated for complete socket visibility."
            )

        pid_cache: dict[int, tuple[str, str | None, int]] = {}
        groups: dict[str, _NetGroupAccumulator] = {}
        total_remote = 0
        established_total = 0

        for pid, conn in raw_conns:
            raddr = getattr(conn, "raddr", None)
            if not raddr:
                continue
            remote_ip = getattr(raddr, "ip", None)
            if remote_ip is None and isinstance(raddr, tuple) and raddr:
                remote_ip = raddr[0]
            remote_port = getattr(raddr, "port", None)
            if remote_port is None and isinstance(raddr, tuple) and len(raddr) > 1:
                remote_port = raddr[1]
            if not remote_ip:
                continue

            normalized = normalize_remote_ip(str(remote_ip))
            if normalized is None:
                continue
            ip_str, is_private = normalized
            if not include_private_ips and is_private:
                continue

            status = str(getattr(conn, "status", None) or "UNKNOWN").upper()
            port = int(remote_port or 0)

            name, exe_path, priv_bytes = _get_pid_metadata(pid, pid_cache)
            key = exe_path.lower() if exe_path else name.lower()

            acc = groups.get(key)
            if acc is None:
                acc = _NetGroupAccumulator(name=name, exe_path=exe_path)
                groups[key] = acc
            elif acc.exe_path is None and exe_path is not None:
                acc.exe_path = exe_path

            if pid not in acc.pids:
                acc.pids.add(pid)
                acc.private_bytes += priv_bytes

            acc.connection_count += 1
            total_remote += 1
            if status == "ESTABLISHED":
                acc.established_count += 1
                established_total += 1
            acc.status_counts[status] += 1
            acc.endpoint_counts[(ip_str, port, is_private)] += 1

        mb = 1024 * 1024
        process_items: list[NetworkProcessItem] = []
        for acc in groups.values():
            sorted_endpoints = sorted(
                acc.endpoint_counts.items(),
                key=lambda kv: (-kv[1], kv[0][0], kv[0][1]),
            )[:5]
            top_endpoints = [
                RemoteEndpointItem(ip=ip_s, port=prt, count=cnt, is_private_ip=priv_flag)
                for (ip_s, prt, priv_flag), cnt in sorted_endpoints
            ]
            process_items.append(
                NetworkProcessItem(
                    name=acc.name,
                    exe_path=acc.exe_path,
                    process_count=len(acc.pids),
                    private_mb=round(acc.private_bytes / mb, 1),
                    connection_count=acc.connection_count,
                    established_count=acc.established_count,
                    status_breakdown=dict(sorted(acc.status_counts.items())),
                    top_remote_endpoints=top_endpoints,
                )
            )

        process_items.sort(
            key=lambda p: (-p.connection_count, -p.established_count, -p.private_mb, p.name.lower())
        )
        total_matched = len(process_items)
        returned = process_items[:clamped_limit]

        data = BackgroundNetworkData(
            summary=NetworkSummary(
                total_remote_connections=total_remote,
                established_connections=established_total,
                unique_process_groups=total_matched,
            ),
            processes=returned,
        )
        return make_success_response(
            tool=tool_name,
            data=data,
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            truncated=total_matched > len(returned),
            total_matched=total_matched,
            returned_count=len(returned),
            warnings=warnings,
        )
    except Exception as exc:
        return make_error_response(
            tool=tool_name,
            error=f"Failed to summarize background network connections: {exc}",
            is_elevated=elevated,
            actions_enabled=actions_enabled,
            warnings=warnings,
        )
