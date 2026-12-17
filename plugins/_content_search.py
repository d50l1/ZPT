from __future__ import annotations

import re
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from functools import lru_cache

from plugins._common import (
    execute_temp_item,
    format_execution_error,
    quote_item_parameter,
    worker_executor,
)


ANSI_RESET = "\033[0m"
ANSI_RED = "\033[31m"

# None keeps the default auto-detection (color only when stdout is a TTY);
# True/False force it on/off, which tests use to capture colored output.
_COLOR_OVERRIDE: bool | None = None


def set_color_override(value: bool | None) -> None:
    """Force red highlighting on/off; None restores TTY auto-detection."""
    global _COLOR_OVERRIDE
    _COLOR_OVERRIDE = value


def color_enabled() -> bool:
    if _COLOR_OVERRIDE is not None:
        return _COLOR_OVERRIDE
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def red(text: str) -> str:
    """Wrap text in red ANSI highlighting when colors are enabled."""
    text = str(text or "")
    if not text or not color_enabled():
        return text
    return f"{ANSI_RED}{text}{ANSI_RESET}"


def split_values(value: str) -> list[str]:
    """Split comma/semicolon separated values while preserving order."""
    result: list[str] = []
    for item in str(value or "").replace(";", ",").split(","):
        item = item.strip()
        if item and item not in result:
            result.append(item)
    return result


def build_contents_key(filepath: str, *, encoding: str = "") -> str:
    parameters = [
        quote_item_parameter(filepath),
        quote_item_parameter(encoding) if encoding else "",
    ]
    return "vfs.file.contents[" + ",".join(parameters) + "]"


def compile_words_regex(words: list[str], case_sensitive: bool = False) -> re.Pattern[str]:
    if not words:
        raise ValueError("words are not specified")
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile("|".join(re.escape(word) for word in words), flags)


@lru_cache(maxsize=64)
def _cached_words_pattern(words: tuple[str, ...], case_sensitive: bool) -> re.Pattern[str]:
    return compile_words_regex(list(words), case_sensitive)


def highlight_words(text: str, words, *, case_sensitive: bool = False) -> str:
    """Wrap every occurrence of the search words in red highlighting.

    Uses the very same word regex as the content scan, so exactly what was
    matched gets colored. Overlapping/adjacent matches merge into one span
    so escape sequences are never nested or doubled.
    """
    text = str(text or "")
    cleaned = tuple(word for word in (str(word) for word in words or ()) if word)
    if not text or not cleaned:
        return text
    spans = [
        (match.start(), match.end())
        for match in _cached_words_pattern(cleaned, bool(case_sensitive)).finditer(text)
        if match.end() > match.start()
    ]
    if not spans or not color_enabled():
        return text
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        parts.append(text[cursor:start])
        parts.append(f"{ANSI_RED}{text[start:end]}{ANSI_RESET}")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def search_all_lines(
    content: str,
    words: list[str],
    *,
    case_sensitive: bool = False,
) -> list[dict]:
    """Return every matching line and every matching fragment on that line."""
    pattern = compile_words_regex(words, case_sensitive)
    matches: list[dict] = []

    for line_number, line in enumerate(str(content or "").splitlines(), start=1):
        fragments = [match.group(0) for match in pattern.finditer(line)]
        if not fragments:
            continue

        if case_sensitive:
            matched_words = [word for word in words if word in line]
        else:
            folded = line.casefold()
            matched_words = [word for word in words if word.casefold() in folded]

        matches.append({
            "line_number": line_number,
            "line": line,
            "fragments": fragments,
            "matched_words": matched_words,
        })

    return matches


def scan_tasks(
    session,
    *,
    tasks: list[dict],
    words: list[str],
    workers: int = 20,
    timeout: int = 120,
    case_sensitive: bool = False,
    encoding: str = "",
    result_mode: str = "line",
    progress_prefix: str = "[SCAN]",
    debug: bool | None = None,
) -> list[dict]:
    """Read files from one or many hosts and return every matching line."""
    if not tasks:
        return []

    compile_words_regex(words, case_sensitive)
    worker_count = min(max(1, int(workers)), len(tasks))

    def scan_one(task: dict) -> dict:
        started = time.monotonic()
        host = str(task.get("host") or task.get("hostid") or "unknown")
        hostid = str(task.get("hostid") or "")
        path = str(task.get("path") or "")
        try:
            if not hostid:
                raise RuntimeError("hostid is missing")
            if not path:
                raise RuntimeError("file path is missing")

            key = build_contents_key(path, encoding=encoding)
            with worker_executor(session) as executor:
                executor.validate_key(key, feature="file content search")
                value = execute_temp_item(
                    session,
                    executor=executor,
                    host=host,
                    hostid=hostid,
                    key=key,
                    interval=1,
                    timeout=timeout,
                    item_timeout=min(timeout, 600),
                    debug=debug,
                )

            matches = search_all_lines(
                str(value or ""),
                words,
                case_sensitive=case_sensitive,
            )
            matched_words: list[str] = []
            for match in matches:
                for word in match["matched_words"]:
                    if word not in matched_words:
                        matched_words.append(word)

            return {
                "host": host,
                "hostid": hostid,
                "path": path,
                "matches": matches,
                "matched_words": matched_words,
                "error": None,
                "elapsed": time.monotonic() - started,
                "result_mode": result_mode,
            }
        except Exception as error:
            return {
                "host": host,
                "hostid": hostid,
                "path": path,
                "matches": [],
                "matched_words": [],
                "error": format_execution_error(error),
                "elapsed": time.monotonic() - started,
                "result_mode": result_mode,
            }

    results: list[dict] = []
    completed = 0
    progress_step = max(1, min(50, len(tasks) // 10 or 1))
    started = time.monotonic()

    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="find-content") as pool:
        pending = {pool.submit(scan_one, task) for task in tasks}
        while pending:
            done, pending = wait(pending, timeout=10.0, return_when=FIRST_COMPLETED)
            if not done:
                print(
                    f"{progress_prefix} {completed}/{len(tasks)} complete; "
                    f"{len(pending)} pending; {time.monotonic() - started:.0f}s"
                )
                continue

            for future in done:
                results.append(future.result())
                completed += 1
                if completed == len(tasks) or completed % progress_step == 0:
                    print(f"{progress_prefix} {completed}/{len(tasks)} file(s)")

    return results


def scan_paths(
    session,
    *,
    hostid: str,
    host_name: str,
    paths: list[str],
    words: list[str],
    workers: int = 20,
    timeout: int = 120,
    case_sensitive: bool = False,
    encoding: str = "",
    result_mode: str = "line",
    progress_prefix: str = "[SCAN]",
    debug: bool | None = None,
) -> list[dict]:
    """Backward-compatible wrapper for scanning files on one host."""
    tasks = [
        {"host": host_name, "hostid": hostid, "path": path}
        for path in paths
    ]
    return scan_tasks(
        session,
        tasks=tasks,
        words=words,
        workers=workers,
        timeout=timeout,
        case_sensitive=case_sensitive,
        encoding=encoding,
        result_mode=result_mode,
        progress_prefix=progress_prefix,
        debug=debug,
    )
