"""Unit tests for the one-command MCP client install/uninstall/status wizard."""

from __future__ import annotations

import json
from pathlib import Path

from win_doctor_mcp import installer


def test_detect_clients_handles_antigravity_msix_claude_cursor_and_claude_code(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    localappdata = tmp_path / "localappdata"

    (home / ".gemini" / "config").mkdir(parents=True)
    msix_claude = (
        localappdata
        / "Packages"
        / "Claude_abc123"
        / "LocalCache"
        / "Roaming"
        / "Claude"
        / "claude_desktop_config.json"
    )
    msix_claude.parent.mkdir(parents=True)
    (home / ".cursor").mkdir(parents=True)
    (home / ".claude.json").write_text("{}", encoding="utf-8")

    targets = {
        t.client_id: t
        for t in installer.detect_clients(home=home, appdata=appdata, localappdata=localappdata)
    }
    assert targets["antigravity"].detected is True
    assert targets["antigravity"].config_path == home / ".gemini" / "config" / "mcp_config.json"
    assert targets["claude-desktop"].detected is True
    assert targets["claude-desktop"].config_path == msix_claude
    assert targets["cursor"].detected is True
    assert targets["claude-code"].detected is True


def test_install_preserves_existing_keys_and_uninstall_cleans_up(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp_config.json"
    cfg.write_text(
        json.dumps(
            {
                "theme": "dark",
                "mcpServers": {
                    "other-server": {"command": "node", "args": ["index.js"]},
                },
            }
        ),
        encoding="utf-8",
    )

    entry = installer.build_server_entry(enable_actions=True, runner="uvx")
    assert entry == {"command": "uvx", "args": ["win-doctor-mcp", "--enable-actions"]}

    dry_ok, _ = installer.install_to_config(cfg, "win-doctor", entry, dry_run=True)
    assert dry_ok is True
    assert "win-doctor" not in json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]

    ok, _ = installer.install_to_config(cfg, "win-doctor", entry, dry_run=False)
    assert ok is True
    saved = json.loads(cfg.read_text(encoding="utf-8"))
    assert saved["theme"] == "dark"
    assert "other-server" in saved["mcpServers"]
    assert saved["mcpServers"]["win-doctor"] == entry

    rm_ok, _ = installer.uninstall_from_config(cfg, "win-doctor", dry_run=False)
    assert rm_ok is True
    after_rm = json.loads(cfg.read_text(encoding="utf-8"))
    assert "win-doctor" not in after_rm["mcpServers"]
    assert "other-server" in after_rm["mcpServers"]


def test_install_rejects_malformed_json_without_overwriting(tmp_path: Path) -> None:
    cfg = tmp_path / "broken.json"
    cfg.write_text("{not valid json", encoding="utf-8")

    ok, msg = installer.install_to_config(
        cfg, "win-doctor", {"command": "uvx", "args": ["win-doctor-mcp"]}
    )
    assert ok is False
    assert "Invalid JSON" in msg
    assert cfg.read_text(encoding="utf-8") == "{not valid json"


def test_run_install_status_and_runner_modes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    localappdata = tmp_path / "localappdata"
    (home / ".gemini" / "config").mkdir(parents=True)

    py_entry = installer.build_server_entry(enable_actions=False, runner="python")
    assert py_entry["args"] == ["-m", "win_doctor_mcp"]

    code = installer.run_install_cli(
        client="antigravity",
        enable_actions=True,
        runner="uvx",
        home=home,
        appdata=appdata,
        localappdata=localappdata,
    )
    assert code == 0

    statuses = {
        r["client_id"]: r
        for r in installer.get_install_status(home=home, appdata=appdata, localappdata=localappdata)
    }
    assert statuses["antigravity"]["installed"] is True
    assert statuses["antigravity"]["actions_enabled"] is True
    assert statuses["cursor"]["installed"] is False
