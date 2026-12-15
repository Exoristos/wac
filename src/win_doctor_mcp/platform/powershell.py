"""UTF-8 PowerShell execution helper with EncodedCommand and CREATE_NO_WINDOW."""

from __future__ import annotations

import base64
import json
import subprocess
from typing import Any

from win_doctor_mcp.platform.privileges import is_windows

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_UTF8_PREAMBLE = (
    "$ErrorActionPreference = 'Stop'\n"
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
    "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
)


class PowerShellError(RuntimeError):
    """Raised when a PowerShell command fails, times out, or returns invalid JSON."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint or "Verify PowerShell execution is available and retry."


def ps_single_quote(value: str) -> str:
    """Safely wrap a string in PowerShell single quotes."""
    return "'" + value.replace("'", "''") + "'"


def encode_powershell_command(script: str) -> str:
    """Prepend UTF-8 preamble and encode the script as UTF-16LE Base64."""
    full_script = f"{_UTF8_PREAMBLE}{script}"
    return base64.b64encode(full_script.encode("utf-16-le")).decode("ascii")


def parse_ps_json_list(raw: str) -> list[dict[str, Any]]:
    """Normalize ConvertTo-Json output where 0 items is empty and 1 item is a dict."""
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PowerShellError(
            f"Failed to parse PowerShell JSON list output: {exc}",
            hint="Ensure the PowerShell script writes only JSON to stdout.",
        ) from exc

    if parsed is None:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    raise PowerShellError(
        f"Unexpected JSON type from PowerShell list query: {type(parsed).__name__}",
    )


def parse_ps_json_object(raw: str) -> dict[str, Any] | None:
    """Parse ConvertTo-Json output expected to represent a single object."""
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PowerShellError(
            f"Failed to parse PowerShell JSON object output: {exc}",
            hint="Ensure the PowerShell script writes only JSON to stdout.",
        ) from exc

    if parsed is None:
        return None
    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        if not parsed:
            return None
        if len(parsed) == 1 and isinstance(parsed[0], dict):
            return parsed[0]
    raise PowerShellError(
        f"Unexpected JSON type from PowerShell object query: {type(parsed).__name__}",
    )


def run_powershell(script: str, timeout: float = 15.0) -> str:
    """Execute a PowerShell script cleanly without flashing a console window."""
    if not is_windows():
        raise PowerShellError(
            "PowerShell execution is only supported on Windows.",
            hint="Run win-doctor-mcp on Windows 10 or 11.",
        )

    encoded = encode_powershell_command(script)
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise PowerShellError(
            f"PowerShell command timed out after {timeout:.1f}s.",
            hint="System WMI/CIM service may be busy; try again or increase timeout.",
        ) from exc
    except FileNotFoundError as exc:
        raise PowerShellError(
            "powershell.exe was not found on PATH.",
            hint="Ensure Windows PowerShell is installed and accessible.",
        ) from exc
    except OSError as exc:
        raise PowerShellError(f"Failed to launch PowerShell: {exc}") from exc

    if proc.returncode != 0:
        err_detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        raise PowerShellError(
            f"PowerShell failed: {err_detail}",
            hint="Check permissions or whether the target WMI/Task provider is available.",
        )

    return proc.stdout


def run_powershell_json_list(script: str, timeout: float = 15.0) -> list[dict[str, Any]]:
    """Run a PowerShell script and normalize its JSON output to a list of dicts."""
    return parse_ps_json_list(run_powershell(script, timeout=timeout))


def run_powershell_json_object(script: str, timeout: float = 15.0) -> dict[str, Any] | None:
    """Run a PowerShell script and normalize its JSON output to a single dict or None."""
    return parse_ps_json_object(run_powershell(script, timeout=timeout))
