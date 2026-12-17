from __future__ import annotations

import json
from datetime import datetime, timezone


TABLE_LINE = "-" * 86


class DirectoryFormatError(ValueError):
    """vfs.dir.get returned data that cannot be rendered as a directory list."""


def _decode_json_layers(value, max_layers=4):
    """Decode normal and accidentally double-encoded JSON results.

    Depending on the API/client path, ``lastvalue`` may occasionally arrive as
    a JSON string containing another JSON document.  Decode a few layers so
    both of these are accepted:

        [{"basename": "file.txt", ...}]
        "[{\\"basename\\":\\"file.txt\\", ...}]"
    """
    current = value

    if isinstance(current, (bytes, bytearray)):
        current = bytes(current).decode("utf-8-sig", errors="replace")

    for _ in range(max_layers):
        if not isinstance(current, str):
            break

        text = current.strip()
        if not text:
            return []

        # Remove a UTF-8 BOM that survived transport as text.
        text = text.lstrip("\ufeff")

        try:
            decoded = json.loads(text)
        except json.JSONDecodeError as error:
            raise DirectoryFormatError(
                f"vfs.dir.get returned invalid JSON: {error.msg} "
                f"at position {error.pos}"
            ) from error

        if decoded == current:
            break
        current = decoded

    return current


def _entries_from_result(result):
    data = _decode_json_layers(result)

    # Be tolerant of wrappers used by some helper/client layers.
    if isinstance(data, dict):
        for key in ("data", "result", "value", "lastvalue"):
            candidate = data.get(key)
            if candidate is None:
                continue
            candidate = _decode_json_layers(candidate)
            if isinstance(candidate, list):
                data = candidate
                break

    if not isinstance(data, list):
        raise DirectoryFormatError(
            "vfs.dir.get result is not a JSON array "
            f"(received {type(data).__name__})"
        )

    return [item for item in data if isinstance(item, dict)]


def _entry_type(item):
    value = str(
        item.get("type")
        or item.get("TYPE")
        or ""
    ).strip().lower()

    if value in {"directory", "folder"}:
        return "dir"
    return value


def _entry_name(item):
    return str(
        item.get("basename")
        or item.get("BASENAME")
        or item.get("name")
        or item.get("NAME")
        or item.get("pathname")
        or item.get("PATHNAME")
        or ""
    )


def _size(value):
    try:
        size = float(value or 0)
    except (TypeError, ValueError):
        return ""

    if size < 0:
        return ""

    units = ("B", "KB", "MB", "GB", "TB", "PB")
    index = 0

    while size >= 1024 and index < len(units) - 1:
        size /= 1024.0
        index += 1

    if index == 0:
        return f"{int(size)} B"

    return f"{size:.1f} {units[index]}"


def _timestamp_from_item(item):
    """Return the best available modification time value.

    Newer vfs.dir.get output commonly contains both ``time`` and ``timestamp``.
    On Windows, ``time.modify`` can be an empty string while
    ``timestamp.modify`` contains the Unix timestamp, as in the user's sample.
    """
    time_data = item.get("time") or item.get("TIME") or {}
    timestamp_data = item.get("timestamp") or item.get("TIMESTAMP") or {}

    if isinstance(time_data, dict):
        for key in ("modify", "mtime", "change"):
            value = time_data.get(key)
            if value not in (None, ""):
                return value
    elif time_data not in (None, ""):
        return time_data

    if isinstance(timestamp_data, dict):
        for key in ("modify", "mtime", "change"):
            value = timestamp_data.get(key)
            if value not in (None, ""):
                return value
    elif timestamp_data not in (None, ""):
        return timestamp_data

    return None


def _time(value):
    if value in (None, ""):
        return ""

    # Unix timestamp from vfs.dir.get timestamp.modify.
    if isinstance(value, (int, float)) or (
        isinstance(value, str)
        and value.strip().lstrip("-").isdigit()
    ):
        try:
            timestamp = int(float(value))
            if timestamp > 0:
                return datetime.fromtimestamp(
                    timestamp,
                    tz=timezone.utc,
                ).astimezone().strftime("%Y-%m-%d %H:%M")
        except (OverflowError, OSError, TypeError, ValueError):
            pass

    text = str(value).strip()

    # ISO-8601 form, when supplied by the agent/platform.
    try:
        return datetime.fromisoformat(
            text.replace("Z", "+00:00")
        ).astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return text[:19]


def _modified(item):
    return _time(_timestamp_from_item(item))


def print_directory(result, directory=None):
    """Render vfs.dir.get output as a compact table.

    Returns the number of rendered records.  Invalid JSON raises
    ``DirectoryFormatError`` instead of dumping a potentially huge raw JSON
    string into the interactive terminal.
    """
    entries = _entries_from_result(result)

    entries.sort(
        key=lambda item: (
            _entry_type(item) != "dir",
            _entry_name(item).casefold(),
        )
    )

    print()
    if directory:
        print(f"Directory : {directory}")
        print()

    print(
        f'{"Type":<7} '
        f'{"Size":>11} '
        f'{"Modified":<16} '
        f'Name'
    )
    print(TABLE_LINE)

    if not entries:
        print("<empty>")
        return 0

    for item in entries:
        kind = _entry_type(item) or "?"
        name = _entry_name(item)
        size = _size(item.get("size")) if kind == "file" else ""
        modified = _modified(item)

        print(
            f"{kind:<7} "
            f"{size:>11} "
            f"{modified:<16} "
            f"{name}"
        )

    return len(entries)
