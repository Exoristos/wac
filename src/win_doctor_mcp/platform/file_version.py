"""Fast PE version-resource reader via Win32 version.dll and path helpers."""

from __future__ import annotations

import ctypes
import os
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache

from win_doctor_mcp.platform.powershell import (
    PowerShellError,
    ps_single_quote,
    run_powershell_json_list,
)
from win_doctor_mcp.platform.privileges import is_windows

_EXEC_PATH_RE = re.compile(
    r"^(.+?\.(?:exe|sys|dll|com|bat|cmd|vbs|ps1|msc))(?:\s|$)",
    re.IGNORECASE,
)

_FALLBACK_CODEPAGES = ("040904B0", "040904E4", "000004B0", "04090000")
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_X509_FIELD_RE = re.compile(r'(?:^|,\s*)(O|CN)=("([^"]+)"|([^,]+))')


@dataclass(frozen=True, slots=True)
class FileVersionInfo:
    """PE Version resource string fields."""

    company_name: str | None = None
    file_description: str | None = None
    file_version: str | None = None
    product_name: str | None = None


@dataclass(frozen=True, slots=True)
class AuthenticodeInfo:
    """Authenticode signature metadata for binaries lacking PE CompanyName."""

    is_valid: bool
    is_os_binary: bool
    subject: str | None = None
    organization: str | None = None


_AUTHENTICODE_CACHE: dict[str, AuthenticodeInfo] = {}


def is_microsoft_company(company: str | None) -> bool:
    """Return True when the PE CompanyName indicates Microsoft."""
    return bool(company and "microsoft" in company.lower())


def normalize_windows_path(raw: str) -> str:
    """Normalize kernel/service/registry paths like \\SystemRoot\\ and \\??\\."""
    path = raw.strip().strip('"').strip("'")
    if not path:
        return ""

    if path.startswith("\\??\\"):
        path = path[4:]

    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows").rstrip("\\")
    lower = path.lower()
    if lower.startswith("\\systemroot\\"):
        path = system_root + "\\" + path[len("\\systemroot\\") :]
    elif lower.startswith("system32\\") or lower.startswith("syswow64\\"):
        path = system_root + "\\" + path

    path = os.path.expandvars(path)
    return path


def extract_executable_path(command_line: str | None) -> str | None:
    """Extract the executable path from a service PathName or Registry Run command."""
    if not command_line:
        return None
    stripped = command_line.strip()
    if not stripped:
        return None

    if stripped.startswith('"'):
        end_idx = stripped.find('"', 1)
        if end_idx > 1:
            return normalize_windows_path(stripped[1:end_idx])

    match = _EXEC_PATH_RE.match(stripped)
    if match:
        return normalize_windows_path(match.group(1))

    first_token = stripped.split()[0]
    return normalize_windows_path(first_token) if first_token else None


def _get_version_dll() -> ctypes.WinDLL | None:
    if not is_windows():
        return None
    dll = ctypes.WinDLL("version", use_last_error=True)
    dll.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    dll.GetFileVersionInfoSizeW.restype = ctypes.c_uint32

    dll.GetFileVersionInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    dll.GetFileVersionInfoW.restype = ctypes.c_bool

    dll.VerQueryValueW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    dll.VerQueryValueW.restype = ctypes.c_bool
    return dll


@lru_cache(maxsize=1024)
def get_file_version_info(path: str) -> FileVersionInfo:
    """Read CompanyName, FileDescription, FileVersion, and ProductName via version.dll."""
    if not is_windows() or not path:
        return FileVersionInfo()

    normalized = normalize_windows_path(path)
    if not normalized or not os.path.isfile(normalized):
        return FileVersionInfo()

    try:
        dll = _get_version_dll()
        if dll is None:
            return FileVersionInfo()

        handle = ctypes.c_uint32(0)
        size = dll.GetFileVersionInfoSizeW(normalized, ctypes.byref(handle))
        if size == 0:
            return FileVersionInfo()

        buf = ctypes.create_string_buffer(size)
        if not dll.GetFileVersionInfoW(normalized, 0, size, buf):
            return FileVersionInfo()

        codepages: list[str] = []
        trans_ptr = ctypes.c_void_p()
        trans_len = ctypes.c_uint32(0)
        if (
            dll.VerQueryValueW(
                buf,
                r"\VarFileInfo\Translation",
                ctypes.byref(trans_ptr),
                ctypes.byref(trans_len),
            )
            and trans_len.value >= 4
            and trans_ptr.value
        ):
            count = trans_len.value // 4
            arr = ctypes.cast(trans_ptr.value, ctypes.POINTER(ctypes.c_uint16))
            for i in range(count):
                lang = arr[i * 2]
                cp = arr[i * 2 + 1]
                codepages.append(f"{lang:04X}{cp:04X}")

        for fallback in _FALLBACK_CODEPAGES:
            if fallback not in codepages:
                codepages.append(fallback)

        def _query_field(field_name: str) -> str | None:
            for cp in codepages:
                val_ptr = ctypes.c_void_p()
                val_len = ctypes.c_uint32(0)
                sub_block = f"\\StringFileInfo\\{cp}\\{field_name}"
                if (
                    dll.VerQueryValueW(
                        buf,
                        sub_block,
                        ctypes.byref(val_ptr),
                        ctypes.byref(val_len),
                    )
                    and val_len.value > 0
                    and val_ptr.value
                ):
                    text = ctypes.wstring_at(val_ptr.value).strip()
                    if text:
                        return text
            return None

        return FileVersionInfo(
            company_name=_query_field("CompanyName"),
            file_description=_query_field("FileDescription"),
            file_version=_query_field("FileVersion"),
            product_name=_query_field("ProductName"),
        )
    except OSError:
        return FileVersionInfo()


def parse_x509_organization(subject: str | None) -> str | None:
    """Extract the O= (or fallback CN=) organization name from an X.509 Subject string."""
    if not subject:
        return None
    fields: dict[str, str] = {}
    for match in _X509_FIELD_RE.finditer(subject):
        key = match.group(1)
        val = (match.group(3) or match.group(4) or "").strip()
        if val and key not in fields:
            fields[key] = val
    return fields.get("O") or fields.get("CN")


def is_microsoft_authenticode(info: AuthenticodeInfo | None) -> bool:
    """Return True if a valid Authenticode signature identifies a Microsoft or OS binary."""
    if info is None or not info.is_valid:
        return False
    return bool(info.is_os_binary or is_microsoft_company(info.subject))


def get_authenticode_info_batch(paths: Sequence[str]) -> dict[str, AuthenticodeInfo]:
    """Batch-query Authenticode signatures via a single PowerShell call, with caching."""
    results: dict[str, AuthenticodeInfo] = {}
    uncached: list[str] = []
    seen_uncached: set[str] = set()

    for raw in paths:
        if not raw:
            continue
        norm = normalize_windows_path(raw)
        if not norm:
            continue
        key = norm.lower()
        if key in _AUTHENTICODE_CACHE:
            results[key] = _AUTHENTICODE_CACHE[key]
        elif key not in seen_uncached and os.path.isfile(norm):
            seen_uncached.add(key)
            uncached.append(norm)

    if not uncached or not is_windows():
        return results

    ps_paths = ", ".join(ps_single_quote(p) for p in uncached)
    script = (
        f"@({ps_paths}) | ForEach-Object {{\n"
        "  $sig = Get-AuthenticodeSignature -LiteralPath $_\n"
        "  [PSCustomObject]@{\n"
        "    Path = $_\n"
        "    Status = $sig.Status.ToString()\n"
        "    IsOSBinary = [bool]$sig.IsOSBinary\n"
        "    Subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } "
        "else { $null }\n"
        "  }\n"
        "} | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        rows = run_powershell_json_list(script, timeout=15.0)
    except PowerShellError:
        return results

    for row in rows:
        raw_path = str(row.get("Path") or "").strip()
        if not raw_path:
            continue
        key = normalize_windows_path(raw_path).lower()
        status = row.get("Status")
        is_valid = (
            str(status).strip().lower() == "valid" if isinstance(status, str) else status == 0
        )
        subject_raw = row.get("Subject")
        subject = str(subject_raw).strip() if subject_raw else None
        info = AuthenticodeInfo(
            is_valid=is_valid,
            is_os_binary=bool(row.get("IsOSBinary", False)),
            subject=subject,
            organization=parse_x509_organization(subject) if is_valid else None,
        )
        _AUTHENTICODE_CACHE[key] = info
        results[key] = info

    return results


def _read_cstr_ansi(data: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    encoding = "mbcs" if is_windows() else "utf-8"
    return data[offset:end].decode(encoding, errors="replace")


def _read_cstr_utf16(data: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    pos = offset
    while pos + 1 < len(data):
        if data[pos : pos + 2] == b"\x00\x00":
            break
        pos += 2
    return data[offset:pos].decode("utf-16-le", errors="replace")


def parse_lnk_target_bytes(data: bytes) -> str | None:
    """Parse target local path from raw Windows Shell Link (.lnk) binary bytes."""
    if len(data) < 0x4C:
        return None
    header_size = struct.unpack_from("<I", data, 0)[0]
    if header_size != 0x4C or data[4:20] != _LNK_CLSID:
        return None

    flags = struct.unpack_from("<I", data, 0x14)[0]
    offset = 0x4C

    if flags & 0x01:  # HasLinkTargetIDList
        if offset + 2 > len(data):
            return None
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size

    if (flags & 0x02) and offset + 0x1C <= len(data):  # HasLinkInfo
        _, li_header_size, li_flags = struct.unpack_from("<III", data, offset)
        if li_flags & 0x01:  # VolumeIDAndLocalBasePath
            base_path = ""
            suffix = ""
            if li_header_size >= 0x24 and offset + 0x24 <= len(data):
                u_base_off, u_suffix_off = struct.unpack_from("<II", data, offset + 0x1C)
                if u_base_off:
                    base_path = _read_cstr_utf16(data, offset + u_base_off)
                if u_suffix_off:
                    suffix = _read_cstr_utf16(data, offset + u_suffix_off)
            if not base_path:
                a_base_off = struct.unpack_from("<I", data, offset + 0x10)[0]
                a_suffix_off = struct.unpack_from("<I", data, offset + 0x18)[0]
                if a_base_off:
                    base_path = _read_cstr_ansi(data, offset + a_base_off)
                if a_suffix_off:
                    suffix = _read_cstr_ansi(data, offset + a_suffix_off)
            combined = os.path.join(base_path, suffix) if (base_path and suffix) else base_path
            if combined.strip():
                return normalize_windows_path(combined)

    return None


@lru_cache(maxsize=256)
def resolve_lnk_target(lnk_path: str) -> str | None:
    """Resolve the target executable path of a Windows .lnk shortcut file."""
    if not lnk_path or not lnk_path.lower().endswith(".lnk"):
        return None
    norm = normalize_windows_path(lnk_path)
    if not norm or not os.path.isfile(norm):
        return None

    try:
        with open(norm, "rb") as fh:
            target = parse_lnk_target_bytes(fh.read())
        if target:
            return target
    except OSError:
        return None

    if is_windows():
        try:
            import pythoncom  # type: ignore[import-not-found]
            import win32com.client  # type: ignore[import-not-found]

            pythoncom.CoInitialize()
            try:
                shell = win32com.client.Dispatch("WScript.Shell")
                raw_target = shell.CreateShortcut(norm).TargetPath
                if raw_target:
                    return normalize_windows_path(str(raw_target))
            finally:
                pythoncom.CoUninitialize()
        except Exception:  # noqa: BLE001
            return None

    return None
