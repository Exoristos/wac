"""One-command MCP client configuration installer for Antigravity, Claude, and Cursor."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

RunnerMode = Literal["auto", "exe", "uvx", "python"]
ClientChoice = Literal["auto", "antigravity", "claude-desktop", "cursor", "claude-code", "all"]


@dataclass(frozen=True, slots=True)
class ClientTarget:
    """Detected or supported MCP client configuration target."""

    client_id: str
    display_name: str
    config_path: Path
    detected: bool


def _resolve_base_dirs(
    *,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> tuple[Path, Path, Path]:
    resolved_home = home or Path.home()
    resolved_appdata = appdata or Path(
        os.environ.get("APPDATA") or (resolved_home / "AppData" / "Roaming")
    )
    resolved_local = localappdata or Path(
        os.environ.get("LOCALAPPDATA") or (resolved_home / "AppData" / "Local")
    )
    return resolved_home, resolved_appdata, resolved_local


def _find_claude_desktop_target(appdata: Path, localappdata: Path) -> ClientTarget:
    classic_cfg = appdata / "Claude" / "claude_desktop_config.json"
    if classic_cfg.is_file():
        return ClientTarget(
            client_id="claude-desktop",
            display_name="Claude Desktop",
            config_path=classic_cfg,
            detected=True,
        )

    packages_dir = localappdata / "Packages"
    if packages_dir.is_dir():
        for pkg in sorted(packages_dir.glob("Claude_*")):
            msix_cfg = pkg / "LocalCache" / "Roaming" / "Claude" / "claude_desktop_config.json"
            if msix_cfg.is_file() or msix_cfg.parent.is_dir():
                return ClientTarget(
                    client_id="claude-desktop",
                    display_name="Claude Desktop",
                    config_path=msix_cfg,
                    detected=True,
                )

    return ClientTarget(
        client_id="claude-desktop",
        display_name="Claude Desktop",
        config_path=classic_cfg,
        detected=classic_cfg.parent.is_dir(),
    )


def detect_clients(
    *,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> list[ClientTarget]:
    """Discover supported MCP client config locations and whether they exist on this PC."""
    user_home, app_dir, local_dir = _resolve_base_dirs(
        home=home,
        appdata=appdata,
        localappdata=localappdata,
    )

    ag_cfg = user_home / ".gemini" / "config" / "mcp_config.json"
    ag_target = ClientTarget(
        client_id="antigravity",
        display_name="Antigravity",
        config_path=ag_cfg,
        detected=ag_cfg.is_file() or ag_cfg.parent.is_dir(),
    )

    claude_desktop_target = _find_claude_desktop_target(app_dir, local_dir)

    cursor_cfg = user_home / ".cursor" / "mcp.json"
    cursor_target = ClientTarget(
        client_id="cursor",
        display_name="Cursor",
        config_path=cursor_cfg,
        detected=(
            cursor_cfg.is_file() or cursor_cfg.parent.is_dir() or (app_dir / "Cursor").is_dir()
        ),
    )

    claude_code_cfg = user_home / ".claude.json"
    claude_code_target = ClientTarget(
        client_id="claude-code",
        display_name="Claude Code",
        config_path=claude_code_cfg,
        detected=claude_code_cfg.is_file(),
    )

    return [ag_target, claude_desktop_target, cursor_target, claude_code_target]


def build_server_entry(
    *,
    enable_actions: bool = False,
    runner: RunnerMode = "auto",
) -> dict[str, Any]:
    """Build the mcpServers JSON entry for win-doctor-mcp."""
    args: list[str] = []
    if runner == "uvx":
        command = "uvx"
        args.append("win-doctor-mcp")
    elif runner == "python":
        command = sys.executable
        args.extend(["-m", "win_doctor_mcp"])
    elif runner == "exe":
        exe_candidate = Path(sys.executable).parent / "win-doctor-mcp.exe"
        alt_candidate = Path(sys.executable).parent / "win-doctor-mcp"
        if exe_candidate.is_file():
            command = str(exe_candidate)
        elif alt_candidate.is_file():
            command = str(alt_candidate)
        else:
            command = sys.executable
            args.extend(["-m", "win_doctor_mcp"])
    else:  # auto
        exe_candidate = Path(sys.executable).parent / "win-doctor-mcp.exe"
        alt_candidate = Path(sys.executable).parent / "win-doctor-mcp"
        if exe_candidate.is_file():
            command = str(exe_candidate)
        elif alt_candidate.is_file():
            command = str(alt_candidate)
        elif shutil.which("uvx"):
            command = "uvx"
            args.append("win-doctor-mcp")
        else:
            command = sys.executable
            args.extend(["-m", "win_doctor_mcp"])

    if enable_actions:
        args.append("--enable-actions")

    return {"command": command, "args": args}


def _read_config_json(config_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not config_path.is_file():
        return {}, None
    try:
        raw = config_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, f"Could not read {config_path}: {exc}"
    if not raw.strip():
        return {}, None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON in {config_path}: {exc}"
    if not isinstance(parsed, dict):
        return None, f"Expected a JSON object at top level of {config_path}."
    return parsed, None


def _atomic_write_json(config_path: Path, data: dict[str, Any]) -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = config_path.with_name(f".{config_path.name}.{secrets.token_hex(4)}.tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp_path, config_path)


def install_to_config(
    config_path: Path,
    server_name: str,
    entry: dict[str, Any],
    *,
    dry_run: bool = False,
) -> tuple[bool, str]:
    """Safely merge win-doctor-mcp into an MCP client's mcpServers JSON file."""
    data, err = _read_config_json(config_path)
    if err is not None or data is None:
        return False, err or "Failed to read config."

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        return False, f"'mcpServers' in {config_path} is not a JSON object."

    servers[server_name] = entry
    if dry_run:
        return True, f"[dry-run] Would write '{server_name}' to {config_path}"

    try:
        _atomic_write_json(config_path, data)
    except OSError as exc:
        return False, f"Failed to write {config_path}: {exc}"
    return True, f"Installed '{server_name}' into {config_path}"


def uninstall_from_config(
    config_path: Path,
    server_name: str,
    *,
    dry_run: bool = False,
) -> tuple[bool, str]:
    """Remove win-doctor-mcp from an MCP client's mcpServers JSON file if present."""
    if not config_path.is_file():
        return True, f"Skipped (not found): {config_path}"

    data, err = _read_config_json(config_path)
    if err is not None or data is None:
        return False, err or "Failed to read config."

    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or server_name not in servers:
        return True, f"Not installed in {config_path}"

    del servers[server_name]
    if dry_run:
        return True, f"[dry-run] Would remove '{server_name}' from {config_path}"

    try:
        _atomic_write_json(config_path, data)
    except OSError as exc:
        return False, f"Failed to write {config_path}: {exc}"
    return True, f"Removed '{server_name}' from {config_path}"


def get_install_status(
    server_name: str = "win-doctor",
    *,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> list[dict[str, Any]]:
    """Return installation status for all supported MCP clients."""
    statuses: list[dict[str, Any]] = []
    for target in detect_clients(home=home, appdata=appdata, localappdata=localappdata):
        installed = False
        actions_enabled = False
        error: str | None = None

        if target.config_path.is_file():
            data, err = _read_config_json(target.config_path)
            if err is not None:
                error = err
            elif isinstance(data, dict):
                servers = data.get("mcpServers")
                if isinstance(servers, dict) and server_name in servers:
                    entry = servers[server_name]
                    if isinstance(entry, dict):
                        installed = True
                        raw_args = entry.get("args")
                        if isinstance(raw_args, list):
                            actions_enabled = "--enable-actions" in [str(a) for a in raw_args]

        statuses.append(
            {
                "client_id": target.client_id,
                "display_name": target.display_name,
                "config_path": str(target.config_path),
                "detected": target.detected,
                "installed": installed,
                "actions_enabled": actions_enabled,
                "error": error,
            }
        )
    return statuses


def _select_targets(
    client: ClientChoice,
    *,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> list[ClientTarget]:
    all_targets = detect_clients(home=home, appdata=appdata, localappdata=localappdata)
    if client == "all":
        return all_targets
    if client == "auto":
        return [t for t in all_targets if t.detected]
    return [t for t in all_targets if t.client_id == client]


def run_install_cli(
    *,
    client: ClientChoice = "auto",
    enable_actions: bool = False,
    runner: RunnerMode = "auto",
    server_name: str = "win-doctor",
    dry_run: bool = False,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> int:
    """Install win-doctor-mcp into one or more MCP client config files."""
    targets = _select_targets(client, home=home, appdata=appdata, localappdata=localappdata)
    if not targets:
        print(
            "No supported MCP clients detected. Specify --client antigravity, "
            "claude-desktop, cursor, or claude-code explicitly."
        )
        return 1

    entry = build_server_entry(enable_actions=enable_actions, runner=runner)
    mode_label = "actions enabled (--enable-actions)" if enable_actions else "read-only (default)"
    print(f"Configuring '{server_name}' ({mode_label}):")
    print(f"  Command: {entry['command']} {' '.join(entry['args'])}")

    failures = 0
    for target in targets:
        ok, msg = install_to_config(target.config_path, server_name, entry, dry_run=dry_run)
        prefix = "[OK]" if ok else "[ERR]"
        print(f"  {prefix} {target.display_name}: {msg}")
        if not ok:
            failures += 1

    if failures == 0 and not dry_run:
        print("\nRestart or reload your MCP client(s) to activate win-doctor-mcp.")
    return 1 if failures else 0


def run_uninstall_cli(
    *,
    client: ClientChoice = "auto",
    server_name: str = "win-doctor",
    dry_run: bool = False,
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> int:
    """Uninstall win-doctor-mcp from one or more MCP client config files."""
    targets = _select_targets(client, home=home, appdata=appdata, localappdata=localappdata)
    if not targets:
        print("No matching MCP client configurations found.")
        return 0

    failures = 0
    for target in targets:
        ok, msg = uninstall_from_config(target.config_path, server_name, dry_run=dry_run)
        prefix = "[OK]" if ok else "[ERR]"
        print(f"  {prefix} {target.display_name}: {msg}")
        if not ok:
            failures += 1
    return 1 if failures else 0


def run_status_cli(
    *,
    server_name: str = "win-doctor",
    home: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> int:
    """Print detected MCP client installation status."""
    rows = get_install_status(
        server_name=server_name,
        home=home,
        appdata=appdata,
        localappdata=localappdata,
    )
    print(f"MCP Client Status for '{server_name}':")
    for row in rows:
        det = "yes" if row["detected"] else "no"
        if row["error"]:
            state = f"ERROR ({row['error']})"
        elif row["installed"]:
            mode = "actions-enabled" if row["actions_enabled"] else "read-only"
            state = f"INSTALLED ({mode})"
        else:
            state = "not configured"
        print(
            f"  - {row['display_name']} [{row['client_id']}] | "
            f"detected={det} | {state} | {row['config_path']}"
        )
    return 0
