"""Local JSON/JSONL storage for baseline snapshots and reversible change history."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from win_doctor_mcp.schemas import utc_now_iso


def get_storage_dir(storage_dir: Path | None = None) -> Path:
    """Return the local data directory (%LOCALAPPDATA%\\win-doctor-mcp)."""
    if storage_dir is not None:
        return storage_dir
    override = os.environ.get("WIN_DOCTOR_DATA_DIR")
    if override:
        return Path(override)
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "win-doctor-mcp"
    return Path.home() / "AppData" / "Local" / "win-doctor-mcp"


def get_baseline_path(storage_dir: Path | None = None) -> Path:
    """Return the path to baseline.json."""
    return get_storage_dir(storage_dir) / "baseline.json"


def get_history_path(storage_dir: Path | None = None) -> Path:
    """Return the path to history.jsonl."""
    return get_storage_dir(storage_dir) / "history.jsonl"


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, target)


def save_baseline(record: dict[str, Any], storage_dir: Path | None = None) -> Path:
    """Persist baseline snapshot atomically to baseline.json."""
    path = get_baseline_path(storage_dir)
    _atomic_write_text(path, json.dumps(record, indent=2, ensure_ascii=False))
    return path


def load_baseline(storage_dir: Path | None = None) -> dict[str, Any] | None:
    """Load baseline.json if it exists, else return None."""
    path = get_baseline_path(storage_dir)
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else None


def generate_change_id() -> str:
    """Generate a unique sortable change ID like chg_20261215_143500_a1b2."""
    ts = utc_now_iso().replace("-", "").replace(":", "").replace("T", "_").rstrip("Z")
    return f"chg_{ts}_{secrets.token_hex(2)}"


def _read_all_history_entries(storage_dir: Path | None = None) -> list[dict[str, Any]]:
    path = get_history_path(storage_dir)
    if not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text:
            continue
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            entries.append(parsed)
    return entries


def _write_all_history_entries(
    entries: list[dict[str, Any]],
    storage_dir: Path | None = None,
) -> Path:
    path = get_history_path(storage_dir)
    lines = [json.dumps(entry, ensure_ascii=False) for entry in entries]
    content = "\n".join(lines) + ("\n" if lines else "")
    _atomic_write_text(path, content)
    return path


def append_change(
    *,
    action_type: str,
    target: dict[str, Any],
    previous_state: dict[str, Any],
    new_state: dict[str, Any],
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Append a change record to history.jsonl before applying mutation."""
    path = get_history_path(storage_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "change_id": generate_change_id(),
        "timestamp": utc_now_iso(),
        "action_type": action_type,
        "target": target,
        "previous_state": previous_state,
        "new_state": new_state,
        "rolled_back": False,
        "rollback_timestamp": None,
    }
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def remove_change(change_id: str, storage_dir: Path | None = None) -> bool:
    """Remove an unapplied entry if the underlying system mutation failed."""
    entries = _read_all_history_entries(storage_dir)
    filtered = [e for e in entries if e.get("change_id") != change_id]
    if len(filtered) == len(entries):
        return False
    _write_all_history_entries(filtered, storage_dir)
    return True


def list_changes(
    limit: int = 30,
    storage_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Return history entries sorted newest-first alongside total count."""
    entries = _read_all_history_entries(storage_dir)
    total = len(entries)
    newest_first = list(reversed(entries))
    return newest_first[:limit], total


def find_change(
    change_id: str = "last",
    storage_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Find a change entry by exact change_id, or 'last' reversible unrolled-back entry."""
    entries = _read_all_history_entries(storage_dir)
    if change_id == "last":
        for entry in reversed(entries):
            if entry.get("rolled_back", False):
                continue
            prev = entry.get("previous_state")
            if isinstance(prev, dict) and prev.get("reversible") is False:
                continue
            return entry
        return None
    for entry in reversed(entries):
        if entry.get("change_id") == change_id:
            return entry
    return None


def mark_rolled_back(change_id: str, storage_dir: Path | None = None) -> dict[str, Any] | None:
    """Mark a history entry as rolled_back=True while preserving the audit line."""
    entries = _read_all_history_entries(storage_dir)
    updated: dict[str, Any] | None = None
    ts = utc_now_iso()
    for entry in entries:
        if entry.get("change_id") == change_id:
            entry["rolled_back"] = True
            entry["rollback_timestamp"] = ts
            updated = entry
            break
    if updated is not None:
        _write_all_history_entries(entries, storage_dir)
    return updated
