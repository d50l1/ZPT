"""Adaptive vfs.dir.get traversal.

A recursive ``vfs.dir.get`` response can exceed the value stored by Zabbix.
When that happens the JSON usually ends near 64 KiB and becomes impossible to
parse.  This module first tries the efficient recursive request, then falls
back to non-recursive breadth-first traversal.  If one exceptionally large
single directory still overflows, the request is split into disjoint filename
prefix shards.
"""

from __future__ import annotations

import json
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable

TRUNCATION_SUSPECT_BYTES = 60_000
DEFAULT_MAX_DIRECTORIES = 50_000
DEFAULT_MAX_REQUESTS = 100_000
DEFAULT_MAX_SHARD_DEPTH = 12
WALKER_API_VERSION = 2

class VfsWalkError(RuntimeError):
    """Base error for adaptive directory traversal."""

class VfsJsonError(VfsWalkError):
    """The agent returned a value that is not valid vfs.dir.get JSON."""

class VfsWalkDeadlineExceeded(VfsWalkError):
    """The per-host traversal deadline was reached."""

class VfsOutputTruncated(VfsJsonError):
    """The JSON appears to have been truncated while stored by Zabbix."""

    def __init__(self, message: str, *, size_bytes: int, position: int):
        super().__init__(message)
        self.size_bytes = int(size_bytes)
        self.position = int(position)

@dataclass
class VfsWalkResult:
    paths: list[str]
    strategy: str = "recursive"
    requests: int = 0
    directories: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def segmented(self) -> bool:
        return self.strategy == "segmented"

    @property
    def deferred(self) -> bool:
        return self.strategy == "deferred"

class AdaptiveVfsWalker:
    """Find files while avoiding oversized recursive JSON values."""

    # ASCII shards cover normal Windows/Linux names.  A final negative class
    # keeps the set exhaustive for Unicode and other punctuation.
    _SHARD_CHARACTERS = tuple("0123456789abcdefghijklmnopqrstuvwxyz._- ")
    _OTHER_FRAGMENT = r"[^0-9a-z._ \-]"

    def __init__(
        self,
        execute_key: Callable[[str], object],
        *,
        max_directories: int = DEFAULT_MAX_DIRECTORIES,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        max_shard_depth: int = DEFAULT_MAX_SHARD_DEPTH,
        deadline: float | None = None,
        progress_callback: Callable[[dict], None] | None = None,
        progress_interval: float = 10.0,
    ):
        self._execute_key = execute_key
        self.max_directories = max(1, int(max_directories))
        self.max_requests = max(1, int(max_requests))
        self.max_shard_depth = max(1, int(max_shard_depth))
        self.deadline = float(deadline) if deadline is not None else None
        self.progress_callback = progress_callback
        self.progress_interval = max(0.5, float(progress_interval))
        self._requests = 0
        self._started = time.monotonic()
        self._last_progress = 0.0

    def _check_deadline(self) -> None:
        if self.deadline is None:
            return
        if time.monotonic() >= self.deadline:
            raise VfsWalkDeadlineExceeded(
                "Adaptive vfs.dir.get traversal exceeded the per-host "
                "discovery deadline. Use a narrower directory, a finite "
                "depth, or a larger timeout."
            )

    def _emit_progress(
        self,
        stage: str,
        *,
        directory: str | None = None,
        directories: int = 0,
        force: bool = False,
    ) -> None:
        callback = self.progress_callback
        if callback is None:
            return
        now = time.monotonic()
        if not force and now - self._last_progress < self.progress_interval:
            return
        self._last_progress = now
        callback({
            "stage": stage,
            "directory": directory,
            "directories": int(directories),
            "requests": int(self._requests),
            "elapsed": now - self._started,
        })

    def find(
        self,
        directory: str,
        extensions: Iterable[str],
        *,
        depth: int = -1,
        segmented_policy: str = "auto",
    ) -> VfsWalkResult:
        """Find matching files.

        ``segmented_policy`` controls what happens when the fast recursive
        response is too large for the Zabbix value field:

        ``auto``
            Start segmented traversal immediately (legacy behaviour).
        ``defer``
            Return a lightweight ``strategy=deferred`` result after the fast
            probe.  Callers can finish other hosts and ask the operator before
            starting the expensive traversal.
        ``force``
            Skip the recursive probe and start segmented traversal directly.
        """
        directory = self._normalize_directory(directory)
        extensions = self._normalize_extensions(extensions)
        depth = int(depth)
        policy = str(segmented_policy or "auto").strip().lower()
        if policy not in {"auto", "defer", "force"}:
            raise ValueError(
                "segmented_policy must be auto, defer, or force"
            )

        self._requests = 0
        self._started = time.monotonic()
        self._last_progress = 0.0
        self._check_deadline()

        if policy == "force":
            self._emit_progress(
                "segmented-start",
                directory=directory,
                directories=0,
                force=True,
            )
            result = self._segmented_find(
                directory=directory,
                extensions=extensions,
                depth=depth,
            )
            result.warnings.insert(
                0,
                "Segmented traversal was explicitly continued after the "
                "recursive response was deferred.",
            )
            return result

        fast_key = self.build_key(
            directory=directory,
            extensions=extensions,
            entry_types="file",
            depth=depth,
        )

        try:
            entries = self._query(fast_key)
        except VfsOutputTruncated as error:
            warning = (
                "Recursive vfs.dir.get output was truncated "
                f"at {error.size_bytes} bytes."
            )
            if policy == "defer":
                self._emit_progress(
                    "segmented-deferred",
                    directory=directory,
                    directories=0,
                    force=True,
                )
                return VfsWalkResult(
                    paths=[],
                    strategy="deferred",
                    requests=self._requests,
                    directories=0,
                    warnings=[
                        warning
                        + " Slow segmented traversal was deferred until "
                        "operator confirmation."
                    ],
                )

            self._emit_progress(
                "segmented-start",
                directory=directory,
                directories=0,
                force=True,
            )
            result = self._segmented_find(
                directory=directory,
                extensions=extensions,
                depth=depth,
            )
            result.warnings.insert(
                0,
                warning + " Segmented traversal was used.",
            )
            return result

        paths = self.extract_paths(entries, extensions)
        return VfsWalkResult(
            paths=paths,
            strategy="recursive",
            requests=self._requests,
            directories=1,
        )
    # Segmented traversal
    def _segmented_find(
        self,
        *,
        directory: str,
        extensions: tuple[str, ...],
        depth: int,
    ) -> VfsWalkResult:
        queue = deque([(directory, 0)])
        visited: set[str] = set()
        found: set[str] = set()
        warnings: list[str] = []

        while queue:
            self._check_deadline()
            current, level = queue.popleft()
            marker = self._path_marker(current)
            if marker in visited:
                continue
            visited.add(marker)
            self._emit_progress(
                "segmented-progress",
                directory=current,
                directories=len(visited),
            )

            if len(visited) > self.max_directories:
                raise VfsWalkError(
                    "Segmented vfs.dir.get traversal exceeded "
                    f"the safety limit of {self.max_directories} directories. "
                    "Use a narrower start directory or a finite depth."
                )

            try:
                file_entries = self._query_directory_entries(
                    directory=current,
                    extensions=extensions,
                    entry_types="file",
                )
                found.update(self.extract_paths(file_entries, extensions))
            except Exception as error:
                if level == 0:
                    raise
                warnings.append(f"{current}: file listing failed: {error}")

            if depth >= 0 and level >= depth:
                continue

            try:
                directory_entries = self._query_directory_entries(
                    directory=current,
                    extensions=(),
                    entry_types="dir",
                )
            except Exception as error:
                if level == 0:
                    raise
                warnings.append(f"{current}: directory listing failed: {error}")
                continue

            for child in self.extract_directory_paths(directory_entries):
                child_marker = self._path_marker(child)
                if child_marker not in visited:
                    queue.append((child, level + 1))

        self._emit_progress(
            "segmented-complete",
            directory=directory,
            directories=len(visited),
            force=True,
        )
        return VfsWalkResult(
            paths=sorted(found, key=str.casefold),
            strategy="segmented",
            requests=self._requests,
            directories=len(visited),
            warnings=warnings,
        )

    def _query_directory_entries(
        self,
        *,
        directory: str,
        extensions: tuple[str, ...],
        entry_types: str,
    ) -> list[dict]:
        key = self.build_key(
            directory=directory,
            extensions=extensions,
            entry_types=entry_types,
            depth=0,
        )

        try:
            return self._query(key)
        except VfsOutputTruncated:
            return self._query_sharded(
                directory=directory,
                extensions=extensions,
                entry_types=entry_types,
            )
    # Prefix sharding for a single oversized directory
    def _query_sharded(
        self,
        *,
        directory: str,
        extensions: tuple[str, ...],
        entry_types: str,
    ) -> list[dict]:
        entries: list[dict] = []
        shards = deque(
            (self._literal_fragment(character), 1)
            for character in self._SHARD_CHARACTERS
        )
        shards.append((self._OTHER_FRAGMENT, 1))

        while shards:
            self._check_deadline()
            fragment, consumed = shards.popleft()
            self._emit_progress(
                "sharding-progress",
                directory=directory,
                directories=0,
            )
            regex = self._regex_for_fragment(
                fragment=fragment,
                extensions=extensions,
                exact=False,
            )
            key = self.build_key(
                directory=directory,
                extensions=extensions,
                entry_types=entry_types,
                depth=0,
                regex_override=regex,
            )

            try:
                entries.extend(self._query(key))
                continue
            except VfsOutputTruncated as error:
                if consumed >= self.max_shard_depth:
                    raise VfsWalkError(
                        "A single directory still exceeds the Zabbix value "
                        "limit after filename-prefix sharding: "
                        f"{directory!r} (shard depth {consumed}, "
                        f"{error.size_bytes} bytes). Use a narrower directory."
                    ) from error

            # Preserve an entity whose complete name equals the consumed
            # prefix before querying children that require one more character.
            exact_regex = self._regex_for_fragment(
                fragment=fragment,
                extensions=extensions,
                exact=True,
            )
            if exact_regex is not None:
                exact_key = self.build_key(
                    directory=directory,
                    extensions=extensions,
                    entry_types=entry_types,
                    depth=0,
                    regex_override=exact_regex,
                )
                try:
                    entries.extend(self._query(exact_key))
                except VfsOutputTruncated as error:
                    raise VfsWalkError(
                        "An exact-name vfs.dir.get shard unexpectedly "
                        f"exceeded the value limit in {directory!r}."
                    ) from error

            for character in self._SHARD_CHARACTERS:
                shards.append(
                    (fragment + self._literal_fragment(character), consumed + 1)
                )
            shards.append((fragment + self._OTHER_FRAGMENT, consumed + 1))

        return self._deduplicate_entries(entries)
    # Item-key construction
    @classmethod
    def build_key(
        cls,
        *,
        directory: str,
        extensions: Iterable[str],
        entry_types: str,
        depth: int,
        regex_override: str | None = None,
    ) -> str:
        directory_parameter = cls._quote_key_parameter(
            cls._normalize_directory(directory)
        )
        extensions = cls._normalize_extensions(
            extensions,
            allow_empty=(entry_types == "dir"),
        )
        regex = regex_override
        if regex is None:
            regex = cls._extension_regex(extensions)
        regex_parameter = cls._quote_key_parameter(regex) if regex else ""

        parameters = [
            directory_parameter,
            regex_parameter,
            "",
            entry_types,
            "",
            str(int(depth)),
            "",
            "",
            "",
            "",
            "",
        ]
        return "vfs.dir.get[" + ",".join(parameters) + "]"

    @classmethod
    def _extension_regex(cls, extensions: tuple[str, ...]) -> str:
        if not extensions:
            return ""
        alternatives = "|".join(
            "[.]" + cls._regex_literal(extension)
            for extension in extensions
        )
        return f"(?i)(?:{alternatives})$"

    @classmethod
    def _regex_for_fragment(
        cls,
        *,
        fragment: str,
        extensions: tuple[str, ...],
        exact: bool,
    ) -> str | None:
        if exact:
            # For file discovery this exact prefix is useful only when it is
            # itself a requested filename; filtering after parsing remains a
            # second guard.  Keeping the query also makes directory sharding
            # complete for names that are prefixes of other names.
            return f"(?i)^(?:{fragment})$"

        suffix = cls._extension_regex(extensions)
        if suffix:
            # _extension_regex already ends with '$' and begins with (?i).
            suffix_body = suffix[len("(?i)") :]
            return f"(?i)^(?:{fragment}).*{suffix_body}"
        return f"(?i)^(?:{fragment}).*$"

    @staticmethod
    def _literal_fragment(character: str) -> str:
        if character == ".":
            return "[.]"
        if character == "-":
            return "[-]"
        if character == " ":
            return "[ ]"
        if character == "_":
            return "_"
        return re.escape(character)

    @staticmethod
    def _regex_literal(value: str) -> str:
        replacements = {
            ".": "[.]",
            "+": "[+]",
            "-": "[-]",
            "_": "_",
        }
        result: list[str] = []
        for character in value:
            if character.isalnum():
                result.append(character)
            else:
                result.append(replacements.get(character, re.escape(character)))
        return "".join(result)

    @staticmethod
    def _quote_key_parameter(value: str) -> str:
        value = str(value)
        if any(character in value for character in ("\x00", "\r", "\n")):
            raise ValueError("item-key parameters cannot contain control characters")
        return '"' + value.replace('"', r'\"') + '"'

    @staticmethod
    def _normalize_directory(directory: str) -> str:
        value = str(directory).strip()
        if not value:
            raise ValueError("directory is empty")

        # Forward slashes avoid an ambiguous trailing backslash in C:\ while
        # Windows agents accept the normalized form.
        if re.match(r"^[A-Za-z]:[\\/]", value):
            value = value.replace("\\", "/")
            if re.fullmatch(r"[A-Za-z]:/+", value):
                return value[:2] + "/"
            return value.rstrip("/")
        if value.startswith("\\\\"):
            return "//" + value[2:].replace("\\", "/").rstrip("/")
        if value != "/":
            value = value.rstrip("/")
        return value or "/"

    @staticmethod
    def _normalize_extensions(
        extensions: Iterable[str],
        *,
        allow_empty: bool = False,
    ) -> tuple[str, ...]:
        result: list[str] = []
        for extension in extensions:
            value = str(extension).strip().lower().lstrip(".")
            if not value:
                continue
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]*", value):
                raise ValueError(f"invalid extension: {extension}")
            if value not in result:
                result.append(value)
        if not result and not allow_empty:
            raise ValueError("at least one extension is required")
        return tuple(result)
    # Result parsing
    def _query(self, key: str) -> list[dict]:
        self._check_deadline()
        self._requests += 1
        if self._requests > self.max_requests:
            raise VfsWalkError(
                "Adaptive vfs.dir.get traversal exceeded "
                f"the safety limit of {self.max_requests} requests."
            )
        value = self._execute_key(key)
        self._check_deadline()
        return self.parse_result(value)

    @staticmethod
    def parse_result(result: object) -> list[dict]:
        if result is None or result == "":
            return []
        if isinstance(result, list):
            data = result
        elif isinstance(result, str):
            text = result.strip()
            if not text:
                return []
            try:
                data = json.loads(text)
            except json.JSONDecodeError as error:
                size_bytes = len(text.encode("utf-8", errors="replace"))
                near_end = error.pos >= max(0, len(text) - 1024)
                looks_like_array = text.lstrip().startswith("[")
                missing_end = not text.rstrip().endswith("]")
                if (
                    size_bytes >= TRUNCATION_SUSPECT_BYTES
                    or (
                        size_bytes >= 8192
                        and looks_like_array
                        and missing_end
                        and near_end
                    )
                ):
                    raise VfsOutputTruncated(
                        "vfs.dir.get JSON appears truncated "
                        f"({size_bytes} bytes; parser position {error.pos})",
                        size_bytes=size_bytes,
                        position=error.pos,
                    ) from error
                raise VfsJsonError(
                    f"invalid JSON returned by vfs.dir.get: {error}"
                ) from error
        else:
            raise VfsJsonError(
                "unexpected vfs.dir.get result type: "
                f"{type(result).__name__}"
            )

        if not isinstance(data, list):
            raise VfsJsonError("vfs.dir.get returned a non-list JSON value")
        return [entry for entry in data if isinstance(entry, dict)]

    @staticmethod
    def extract_paths(
        entries: Iterable[dict],
        extensions: Iterable[str],
    ) -> list[str]:
        suffixes = tuple("." + value.lower().lstrip(".") for value in extensions)
        paths: set[str] = set()
        for entry in entries:
            path = AdaptiveVfsWalker._entry_path(entry)
            if path and path.lower().endswith(suffixes):
                paths.add(path)
        return sorted(paths, key=str.casefold)

    @staticmethod
    def extract_directory_paths(entries: Iterable[dict]) -> list[str]:
        paths = {
            path
            for entry in entries
            if (path := AdaptiveVfsWalker._entry_path(entry))
        }
        return sorted(paths, key=str.casefold)

    @staticmethod
    def _entry_path(entry: dict) -> str:
        value = (
            entry.get("pathname")
            or entry.get("PATHNAME")
            or entry.get("path")
            or entry.get("PATH")
            or ""
        )
        return str(value).strip()

    @classmethod
    def _deduplicate_entries(cls, entries: Iterable[dict]) -> list[dict]:
        result: list[dict] = []
        seen: set[str] = set()
        for entry in entries:
            path = cls._entry_path(entry)
            marker = cls._path_marker(path) if path else repr(entry)
            if marker in seen:
                continue
            seen.add(marker)
            result.append(entry)
        return result

    @staticmethod
    def _path_marker(path: str) -> str:
        value = str(path).replace("\\", "/").rstrip("/")
        if re.match(r"^[A-Za-z]:/", value) or value.startswith("//"):
            return value.casefold()
        return value
