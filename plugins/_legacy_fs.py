from __future__ import annotations

import re
import shlex
from typing import Iterable

_WINDOWS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_WINDOWS_UNSAFE_RE = re.compile(r'[&|<>^%!\r\n\x00"]')

def supports_native_vfs(session) -> bool:
    compatibility = getattr(session, "compatibility", None)
    if compatibility is None:
        compatibility = getattr(getattr(session, "client", None), "compatibility", None)

    if compatibility is None:
        # Preserve the historic behaviour when the shell is used with a
        # custom client that does not expose a compatibility profile.
        return True

    return bool(compatibility.supports_vfs_dir_get)

def compatibility(session):
    value = getattr(session, "compatibility", None)
    if value is None:
        value = getattr(getattr(session, "client", None), "compatibility", None)
    return value

def detect_os(session, host: str, path_hint: str = "") -> str:
    """Detect a host OS with a short key that fits the Zabbix 4.x limit."""
    try:
        value = session.executor.execute(
            host=host,
            key="system.uname",
            interval=5,
            timeout=45,
        )
        text = str(value or "").lower()
        if any(token in text for token in ("windows", "microsoft", "mingw")):
            return "windows"
        if text:
            return "linux"
    except Exception:
        pass

    if _WINDOWS_PATH_RE.match(str(path_hint).strip()):
        return "windows"
    return "linux"

def quote_item_parameter(value: str) -> str:
    value = str(value)
    if "\x00" in value:
        raise ValueError("NUL byte is not allowed")
    if "\r" in value or "\n" in value:
        raise ValueError("multiline values are not allowed")
    return '"' + value.replace('"', '\\"') + '"'

def system_run_key(command: str) -> str:
    return f"system.run[{quote_item_parameter(command)},wait]"

def _windows_path(path: str) -> str:
    path = str(path).strip()
    if not path:
        raise ValueError("directory is empty")
    if _WINDOWS_UNSAFE_RE.search(path):
        raise ValueError(
            "Windows path contains shell metacharacters that are unsafe in the "
            "legacy system.run fallback"
        )
    return path

def _posix_path(path: str) -> str:
    path = str(path).strip()
    if not path:
        raise ValueError("directory is empty")
    if "\x00" in path or "\r" in path or "\n" in path:
        raise ValueError("path contains an invalid control character")
    return path

def build_list_key(os_type: str, directory: str) -> str:
    if os_type == "windows":
        path = _windows_path(directory)
        command = f'cmd /d /c dir /a /b "{path}"'
    else:
        path = _posix_path(directory)
        command = f"LC_ALL=C ls -la -- {shlex.quote(path)}"
    return system_run_key(command)

def build_find_filter_key(
    os_type: str,
    directory: str,
    *,
    extension: str | None = None,
    contains: str | None = None,
    depth: int = -1,
) -> str:
    extension = str(extension or "").strip().lstrip(".") or None
    if extension and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", extension):
        raise ValueError(f"invalid extension: {extension}")

    if contains and extension:
        pattern = f"*{contains}*.{extension}"
    elif contains:
        pattern = f"*{contains}*"
    elif extension:
        pattern = f"*.{extension}"
    else:
        pattern = "*"

    if os_type == "windows":
        if _WINDOWS_UNSAFE_RE.search(pattern):
            raise ValueError(
                "filename filter contains shell metacharacters that are unsafe "
                "in the legacy system.run fallback"
            )
        path = _windows_path(directory).rstrip("/\\")
        if re.fullmatch(r"[A-Za-z]:", path):
            path += "\\"
        separator = "" if path.endswith(("\\", "/")) else "\\"
        command = f'cmd /d /c dir /s /b /a-d "{path}{separator}{pattern}"'
    else:
        path = _posix_path(directory)
        depth_option = ""
        if int(depth) >= 0:
            depth_option = f" -maxdepth {int(depth) + 1}"
        command = (
            f"find {shlex.quote(path)}{depth_option} -type f "
            f"-iname {shlex.quote(pattern)} -print"
        )
    return system_run_key(command)


def build_find_key(os_type: str, directory: str, extension: str) -> str:
    return build_find_filter_key(
        os_type,
        directory,
        extension=extension,
    )

def output_lines(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        source: Iterable = value
    else:
        source = str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")

    lines = []
    for line in source:
        text = str(line).rstrip()
        if text:
            lines.append(text)
    return lines

def legacy_notice(session) -> str:
    profile = compatibility(session)
    version = getattr(profile, "raw_version", "<6.0")
    return (
        f"Compatibility fallback for Zabbix API {version}: "
        "vfs.dir.get is unavailable, using a short system.run command."
    )
