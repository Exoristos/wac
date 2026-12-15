"""CLI entry point for win-doctor-mcp stdio MCP server and client install wizard."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from win_doctor_mcp import __version__
from win_doctor_mcp.installer import run_install_cli, run_status_cli, run_uninstall_cli
from win_doctor_mcp.server import create_server

_CLIENT_CHOICES = ["auto", "antigravity", "claude-desktop", "cursor", "claude-code", "all"]
_RUNNER_CHOICES = ["auto", "exe", "uvx", "python"]


def _env_actions_enabled() -> bool:
    val = os.environ.get("WIN_DOCTOR_ALLOW_ACTIONS", "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the stdio MCP server."""
    parser = argparse.ArgumentParser(
        prog="win-doctor-mcp",
        description=(
            "Read-first Windows system diagnostic and reversible optimization MCP server. "
            "Subcommands: install, uninstall, status."
        ),
    )
    parser.add_argument(
        "--enable-actions",
        action="store_true",
        default=False,
        help=(
            "Register opt-in reversible optimization and rollback tools "
            "(also enabled via WIN_DOCTOR_ALLOW_ACTIONS=1)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser.parse_args(argv)


def _run_subcommand(argv: Sequence[str]) -> int:
    sub = argv[0]
    rest = list(argv[1:])

    if sub == "install":
        p = argparse.ArgumentParser(prog="win-doctor-mcp install")
        p.add_argument("--client", choices=_CLIENT_CHOICES, default="auto")
        p.add_argument("--enable-actions", action="store_true", default=False)
        p.add_argument("--runner", choices=_RUNNER_CHOICES, default="auto")
        p.add_argument("--server-name", default="win-doctor")
        p.add_argument("--dry-run", action="store_true", default=False)
        ns = p.parse_args(rest)
        return run_install_cli(
            client=ns.client,
            enable_actions=bool(ns.enable_actions),
            runner=ns.runner,
            server_name=ns.server_name,
            dry_run=bool(ns.dry_run),
        )

    if sub == "uninstall":
        p = argparse.ArgumentParser(prog="win-doctor-mcp uninstall")
        p.add_argument("--client", choices=_CLIENT_CHOICES, default="auto")
        p.add_argument("--server-name", default="win-doctor")
        p.add_argument("--dry-run", action="store_true", default=False)
        ns = p.parse_args(rest)
        return run_uninstall_cli(
            client=ns.client,
            server_name=ns.server_name,
            dry_run=bool(ns.dry_run),
        )

    p = argparse.ArgumentParser(prog="win-doctor-mcp status")
    p.add_argument("--server-name", default="win-doctor")
    ns = p.parse_args(rest)
    return run_status_cli(server_name=ns.server_name)


def main(argv: Sequence[str] | None = None) -> None:
    """Launch the stdio MCP server or execute install/uninstall/status wizard."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in {"install", "uninstall", "status"}:
        raise SystemExit(_run_subcommand(raw_argv))

    args = parse_args(raw_argv)
    enable_actions = bool(args.enable_actions or _env_actions_enabled())
    server = create_server(enable_actions=enable_actions)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
