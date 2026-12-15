"""Privilege and OS detection helpers."""

from __future__ import annotations

import ctypes
import sys


def is_windows() -> bool:
    """Return True when running on Windows."""
    return sys.platform == "win32"


def is_elevated() -> bool:
    """Return True if the current process has Administrator privileges."""
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False
