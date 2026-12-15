"""Tests verifying read-only vs --enable-actions tool and prompt registration."""

from __future__ import annotations

import asyncio

from win_doctor_mcp.__main__ import parse_args
from win_doctor_mcp.server import create_server

READ_ONLY_TOOLS = {
    "get_system_health_overview",
    "get_memory_breakdown",
    "get_grouped_processes",
    "get_third_party_services",
    "get_third_party_drivers",
    "get_scheduled_tasks",
    "get_startup_items",
    "get_background_network_summary",
    "get_disk_cleanup_candidates",
    "save_baseline_snapshot",
    "compare_with_baseline",
}

ACTION_TOOLS = {
    "set_service_startup",
    "set_startup_item_enabled",
    "set_scheduled_task_enabled",
    "set_power_plan",
    "run_disk_cleanup",
    "list_change_history",
    "rollback_change",
}

EXPECTED_PROMPTS = {
    "full_performance_audit",
    "ram_leak_investigation",
}


def test_default_read_only_mode_registers_exact_11_tools_and_2_prompts() -> None:
    server = create_server(enable_actions=False)
    tools = asyncio.run(server.list_tools())
    prompts = asyncio.run(server.list_prompts())

    tool_names = {t.name for t in tools}
    prompt_names = {p.name for p in prompts}

    assert len(tools) == 11
    assert tool_names == READ_ONLY_TOOLS
    assert tool_names.isdisjoint(ACTION_TOOLS)

    assert len(prompts) == 2
    assert prompt_names == EXPECTED_PROMPTS


def test_enable_actions_mode_registers_exact_18_tools_and_2_prompts() -> None:
    server = create_server(enable_actions=True)
    tools = asyncio.run(server.list_tools())
    prompts = asyncio.run(server.list_prompts())

    tool_names = {t.name for t in tools}
    prompt_names = {p.name for p in prompts}

    assert len(tools) == 18
    assert tool_names == (READ_ONLY_TOOLS | ACTION_TOOLS)

    assert len(prompts) == 2
    assert prompt_names == EXPECTED_PROMPTS


def test_cli_flag_parsing() -> None:
    assert parse_args([]).enable_actions is False
    assert parse_args(["--enable-actions"]).enable_actions is True
