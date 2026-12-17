from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from types import SimpleNamespace

from core.models import SelectedHost
from plugins._common import (
    confirm_slow,
    execute_temp_item,
    format_execution_error,
    parse_bool,
    parse_int,
    parse_slow,
    parse_timeout,
    worker_executor,
)
from plugins._content_search import (
    highlight_words,
    red,
    scan_tasks,
    split_values,
)
from plugins._legacy_fs import (
    build_find_filter_key,
    output_lines,
    supports_native_vfs,
)
from plugins._vfs_walk_v2 import AdaptiveVfsWalker


@dataclass(frozen=True)
class FindFilter:
    extensions: tuple[str, ...] = ()
    contains: str | None = None
    depth: int = -1

    def matches(self, path: str, root: str = "") -> bool:
        basename = re.split(r"[\\/]", str(path))[-1]
        folded = basename.casefold()
        if self.extensions and not any(
            folded.endswith("." + extension.casefold())
            for extension in self.extensions
        ):
            return False
        if self.contains and self.contains.casefold() not in folded:
            return False
        return self.depth < 0 or self._relative_depth(path, root) <= self.depth

    def server_regex(self) -> str | None:
        if not self.contains:
            return None
        contains = re.escape(self.contains)
        if not self.extensions:
            return rf"(?i).*{contains}.*"
        extensions = "|".join(re.escape(value) for value in self.extensions)
        return rf"(?i).*{contains}.*[.](?:{extensions})$"

    @staticmethod
    def _relative_depth(path: str, root: str) -> int:
        value = str(path).replace("\\", "/").rstrip("/")
        base = str(root).replace("\\", "/").rstrip("/")
        if base and value.casefold().startswith(base.casefold()):
            relative = value[len(base):].lstrip("/")
        else:
            relative = value.rsplit("/", 1)[-1]
        return relative.count("/") if relative else 0


@dataclass(frozen=True)
class FindRequest:
    directory: str
    host_selector: str | None
    file_filter: FindFilter
    words: tuple[str, ...]
    timeout: int
    slow: str
    host_workers: int
    file_workers: int
    encoding: str
    case_sensitive: bool
    result_mode: str
    debug: bool | None = None


class FilteredVfsWalker(AdaptiveVfsWalker):
    def __init__(self, *args, file_filter: FindFilter, root: str, **kwargs):
        super().__init__(*args, **kwargs)
        self.file_filter = file_filter
        self.root = root

    @staticmethod
    def _normalize_extensions(extensions, *, allow_empty=False):
        return AdaptiveVfsWalker._normalize_extensions(extensions, allow_empty=True)

    def build_key(self, *, directory, extensions, entry_types, depth, regex_override=None):
        if entry_types == "file" and regex_override is None:
            regex_override = self.file_filter.server_regex()
        return super().build_key(
            directory=directory,
            extensions=extensions,
            entry_types=entry_types,
            depth=depth,
            regex_override=regex_override,
        )

    def extract_paths(self, entries, extensions):
        return sorted(
            {
                path
                for entry in entries
                if (path := self._entry_path(entry))
                and self.file_filter.matches(path, self.root)
            },
            key=str.casefold,
        )


class Plugin:
    name = "find"
    description = "Find files on selected, named, or all hosts; optionally search file contents"
    usage = r"""Usage:
  find <directory> [host=<host|host1,host2|all>]
       [ext=<extension[,extension...]>] [contains=<filename-text>]
       [words=<word[,word...]>] [depth=-1] [timeout=120]
       [host_workers=5] [file_workers=20]
       [case=sensitive|insensitive] [result=line|match]
       [encoding=<encoding>] [slow=ask|yes|no] [debug=yes|no]

Examples:
  find C:\Users ext=log
  find C:\Users contains=backup
  find C:\Users ext=txt depth=3
  find C:\Users host=all ext=log
  find C:\Users host=srv01,srv02 ext=log
  find C:\Users host=all ext=log words=password,secret
  find "C:\Program Files" host="win10 1903,srv02" ext=ini,conf words="api key,token"
  find C:\Users ext=log debug=yes

Host selection:
  Without host=, the host selected by 'use' is searched.
  host=all searches every enabled host with a usable Zabbix agent interface.
  host=srv01,srv02 searches only the listed exact technical/visible names or host IDs.

Filters:
  ext=log,txt      One or more extensions without a leading dot.
  contains=backup  Case-insensitive substring in the file name.
  depth=3          Search no more than three directory levels below the root.
  words=a,b        Read every found file and print every matching line.

Large results:
  Oversized recursive results are deferred until fast hosts complete.
  slow=yes continues automatically; slow=no skips slow segmented traversal.

Notes:
  Matched words and contains= name matches are highlighted in red when the
  output goes to a terminal; redirected output stays plain.
"""

    DEFAULT_TIMEOUT = 120
    DEFAULT_DEPTH = -1
    DEFAULT_SLOW = "ask"
    DEFAULT_HOST_WORKERS = 5
    DEFAULT_FILE_WORKERS = 20
    OPTION_NAMES = {
        "host", "ext", "contains", "words", "depth", "timeout", "slow",
        "host_workers", "file_workers", "workers", "encoding", "case", "result", "debug",
    }

    def execute(self, args, session):
        request = self._parse_request(args)
        if request is None:
            print(self.usage)
            return

        try:
            targets, skipped = self._resolve_targets(session, request.host_selector)
            if skipped:
                self._print_skipped(skipped)
            if not targets:
                print("No matching hosts with a usable Zabbix agent interface.")
                return

            print()
            print(
                f"Finding {self._filter_label(request.file_filter)} in "
                f"{request.directory} on {len(targets)} host(s)..."
            )
            if request.words:
                print("Words: " + ", ".join(request.words))
            print(
                f"Host workers: {min(request.host_workers, len(targets))}; "
                f"file workers: {request.file_workers}"
            )
            if not supports_native_vfs(session):
                version = getattr(getattr(session, "compatibility", None), "raw_version", "<6.0")
                print(
                    f"Compatibility mode for Zabbix API {version}: "
                    "using system.run file discovery."
                )
            print()

            fast_results = self._discover_many(
                session=session,
                targets=targets,
                request=request,
                segmented_policy="defer",
                phase="fast",
            )
            deferred = [item for item in fast_results if item["strategy"] == "deferred"]
            completed = [item for item in fast_results if item["strategy"] != "deferred"]
            self._render_phase(session, completed, request, title="FAST HOST RESULTS")

            if not deferred:
                return

            deferred_names = [item["host"] for item in deferred]
            if not confirm_slow(request.slow, deferred_names):
                print()
                print("Slow segmented traversal skipped for: " + ", ".join(
                    sorted(deferred_names, key=str.casefold)
                ))
                print("Run again with slow=yes to continue automatically.")
                print()
                return

            target_by_id = {str(item["hostid"]): item for item in targets}
            slow_targets = [
                target_by_id[str(item["hostid"])]
                for item in deferred
                if str(item["hostid"]) in target_by_id
            ]
            print()
            print(
                f"Continuing slow segmented traversal on {len(slow_targets)} host(s). "
                "This may take a long time."
            )
            print()
            slow_results = self._discover_many(
                session=session,
                targets=slow_targets,
                request=request,
                segmented_policy="force",
                phase="slow",
            )
            self._render_phase(session, slow_results, request, title="SLOW HOST RESULTS")
        except Exception as error:
            print(f"find error: {format_execution_error(error)}")

    def _render_phase(self, session, discovery_results, request, *, title):
        usable = [item for item in discovery_results if not item["error"]]
        if not request.words:
            self._print_file_results(discovery_results, request, title=title)
            return

        tasks = [
            {"host": item["host"], "hostid": item["hostid"], "path": path}
            for item in usable
            for path in item["paths"]
        ]
        print()
        print(
            f"Discovered {len(tasks)} file(s) on "
            f"{len(usable)} completed host(s). Searching all file contents..."
        )
        print()
        scan_results = scan_tasks(
            session,
            tasks=tasks,
            words=list(request.words),
            workers=request.file_workers,
            timeout=request.timeout,
            case_sensitive=request.case_sensitive,
            encoding=request.encoding,
            result_mode=request.result_mode,
            debug=request.debug,
        )
        self._print_content_results(
            discovery_results,
            scan_results,
            request,
            title=title.replace("RESULTS", "MATCHES"),
        )

    def _discover_many(self, *, session, targets, request, segmented_policy, phase):
        if not targets:
            return []
        results = []
        workers = min(request.host_workers, len(targets))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"find-{phase}") as pool:
            futures = {
                pool.submit(
                    self._discover_host,
                    session,
                    target,
                    request,
                    segmented_policy,
                    segmented_policy == "force",
                ): target
                for target in targets
            }
            for future in as_completed(futures):
                target = futures[future]
                try:
                    result = future.result()
                except Exception as error:
                    result = self._result(target, error=str(error))
                results.append(result)
                self._print_status(result)
        return sorted(results, key=lambda item: item["host"].casefold())

    def _discover_host(self, session, target, request, segmented_policy, show_progress):
        started = time.monotonic()
        try:
            with worker_executor(session) as executor:
                if supports_native_vfs(session):
                    walk = self._run_walk(
                        session=session,
                        executor=executor,
                        target=target,
                        request=request,
                        segmented_policy=segmented_policy,
                        show_progress=show_progress,
                    )
                    return self._result(
                        target,
                        paths=walk.paths,
                        strategy=walk.strategy,
                        requests=walk.requests,
                        directories=walk.directories,
                        warnings=walk.warnings,
                        elapsed=time.monotonic() - started,
                    )

                paths = self._legacy_find(executor, session, target, request)
                return self._result(
                    target,
                    paths=paths,
                    strategy="legacy",
                    requests=max(1, len(request.file_filter.extensions)),
                    directories=0,
                    elapsed=time.monotonic() - started,
                )
        except Exception as error:
            return self._result(
                target,
                error=format_execution_error(error),
                elapsed=time.monotonic() - started,
            )

    def _run_walk(self, *, session, executor, target, request, segmented_policy, show_progress):
        deadline = time.monotonic() + request.timeout
        interfaceid = self._agent_interface_id(target)

        def execute_key(key):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    "find discovery deadline exceeded; use a narrower directory, "
                    "finite depth, or larger timeout"
                )
            return execute_temp_item(
                session,
                executor=executor,
                host=target.get("host"),
                hostid=target["hostid"],
                interfaceid=interfaceid,
                key=key,
                interval=1,
                timeout=max(1, min(request.timeout, int(remaining + 0.999))),
                item_timeout=min(request.timeout, 600),
                debug=request.debug,
            )

        def progress(event):
            if not show_progress:
                return
            stage = event.get("stage")
            if stage == "segmented-start":
                print(f"[FIND] {target['host']}: slow segmented traversal started")
            elif stage in ("segmented-progress", "sharding-progress"):
                print(
                    f"[FIND] {target['host']}: "
                    f"{event.get('directories', 0)} dir(s), "
                    f"{event.get('requests', 0)} request(s), "
                    f"{event.get('elapsed', 0.0):.0f}s"
                )

        walker = FilteredVfsWalker(
            execute_key,
            deadline=deadline,
            progress_callback=progress,
            file_filter=request.file_filter,
            root=request.directory,
        )
        return walker.find(
            directory=request.directory,
            extensions=request.file_filter.extensions,
            depth=request.file_filter.depth,
            segmented_policy=segmented_policy,
        )

    def _legacy_find(self, executor, session, target, request):
        os_type = self._detect_os(session, executor, target, request.directory, request.debug)
        extensions = request.file_filter.extensions or (None,)
        found = set()
        for extension in extensions:
            key = build_find_filter_key(
                os_type,
                request.directory,
                extension=extension,
                contains=request.file_filter.contains,
                depth=request.file_filter.depth,
            )
            executor.validate_key(key, feature="legacy file search")
            value = execute_temp_item(
                session,
                executor=executor,
                host=target.get("host"),
                hostid=target["hostid"],
                interfaceid=self._agent_interface_id(target),
                key=key,
                interval=1,
                timeout=request.timeout,
                debug=request.debug,
            )
            found.update(
                line.strip()
                for line in output_lines(value)
                if line.strip() and request.file_filter.matches(line.strip(), request.directory)
            )
        return sorted(found, key=str.casefold)

    @staticmethod
    def _detect_os(session, executor, target, path_hint, debug=False):
        try:
            value = execute_temp_item(
                session,
                executor=executor,
                host=target.get("host"),
                hostid=target["hostid"],
                interfaceid=Plugin._agent_interface_id(target),
                key="system.uname",
                interval=1,
                timeout=45,
                debug=debug,
            )
            text = str(value or "").casefold()
            if any(token in text for token in ("windows", "microsoft", "mingw")):
                return "windows"
            if text:
                return "linux"
        except Exception:
            pass
        return "windows" if re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", str(path_hint)) else "linux"

    def _resolve_targets(self, session, selector):
        if selector is None:
            selected = getattr(session, "selected_host", None)
            if selected is None:
                print("No host selected. Use 'use <host>' or specify host=<name|all>.")
                return [], []
            target, reason = self._validate_host(session, selected)
            return ([target] if target else []), ([{"host": selected.technical_name, "reason": reason}] if reason else [])

        value = str(selector).strip()
        all_hosts = session.hosts.list()
        if value.casefold() == "all":
            targets, skipped = [], []
            for host in all_hosts:
                if host.status != "0":
                    skipped.append({"host": host.technical_name, "reason": "host is disabled"})
                    continue
                target, reason = self._validate_host(session, host)
                if target:
                    targets.append(target)
                else:
                    skipped.append({"host": host.technical_name, "reason": reason})
            return targets, skipped

        requested = split_values(value)
        if not requested:
            print("host= is empty")
            return [], []

        targets, skipped, seen = [], [], set()
        for needle in requested:
            folded = needle.casefold()
            matches = [
                host for host in all_hosts
                if host.hostid == needle
                or host.technical_name.casefold() == folded
                or host.visible_name.casefold() == folded
            ]
            unique = {host.hostid: host for host in matches}
            if not unique:
                skipped.append({"host": needle, "reason": "host not found"})
                continue
            if len(unique) > 1:
                names = ", ".join(sorted(host.technical_name for host in unique.values()))
                skipped.append({"host": needle, "reason": f"ambiguous name: {names}"})
                continue
            host = next(iter(unique.values()))
            if host.hostid in seen:
                continue
            seen.add(host.hostid)
            if host.status != "0":
                skipped.append({"host": host.technical_name, "reason": "host is disabled"})
                continue
            target, reason = self._validate_host(session, host)
            if target:
                targets.append(target)
            else:
                skipped.append({"host": host.technical_name, "reason": reason})
        return targets, skipped

    @staticmethod
    def _validate_host(session, host: SelectedHost):
        target = session.hosts.to_api_dict(host)
        interfaces = [
            item for item in target.get("interfaces", [])
            if str(item.get("type")) == "1"
        ]
        if not interfaces:
            return None, "Zabbix agent interface not found"
        if all(str(item.get("available", "0")) == "2" for item in interfaces):
            reason = next(
                (str(item.get("error")) for item in interfaces if item.get("error")),
                "agent interface is unavailable",
            )
            return None, reason
        return target, None

    @staticmethod
    def _agent_interface_id(target):
        interfaces = [
            item for item in target.get("interfaces", [])
            if str(item.get("type")) == "1"
        ]
        if not interfaces:
            return None
        interfaces.sort(
            key=lambda item: (
                str(item.get("main", "0")),
                str(item.get("available", "0")) != "2",
            ),
            reverse=True,
        )
        return interfaces[0].get("interfaceid")

    @classmethod
    def _parse_request(cls, args):
        if len(args) < 2:
            return None
        option_index = next(
            (index for index, token in enumerate(args) if isinstance(token, str) and "=" in token),
            None,
        )
        if option_index in (None, 0):
            return None

        directory = " ".join(str(value) for value in args[:option_index]).strip()
        tokens = list(args[option_index:])
        raw: dict[str, str] = {}
        index = 0
        while index < len(tokens):
            token = str(tokens[index])
            if "=" not in token:
                print(f"Unknown argument: {token}")
                return None
            key, value = token.split("=", 1)
            key = key.strip().lower()
            if key not in cls.OPTION_NAMES:
                print(f"Unknown option: {key}")
                return None
            parts = [value]
            index += 1
            if key in {"host", "words"}:
                while index < len(tokens):
                    next_token = str(tokens[index])
                    next_key = next_token.split("=", 1)[0].strip().lower() if "=" in next_token else ""
                    if next_key in cls.OPTION_NAMES:
                        break
                    parts.append(next_token)
                    index += 1
            raw[key] = " ".join(parts).strip()

        extensions = tuple(
            value.lower().lstrip(".")
            for value in split_values(raw.get("ext", ""))
        )
        contains = raw.get("contains", "").strip() or None
        words = tuple(split_values(raw.get("words", "")))
        if not directory or not (extensions or contains):
            print("Specify ext=<extension> and/or contains=<filename-text>.")
            return None
        for extension in extensions:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", extension):
                print(f"Invalid extension: {extension}")
                return None
        if contains and any(character in contains for character in "\x00\r\n/\\"):
            print(f"Invalid contains: {contains!r}")
            return None

        timeout = parse_timeout(
            raw.get("timeout", cls.DEFAULT_TIMEOUT),
            default=cls.DEFAULT_TIMEOUT,
            minimum=10,
            maximum=600,
        )
        depth = parse_int(raw.get("depth", cls.DEFAULT_DEPTH), "depth", -1, 100)
        host_workers = parse_int(
            raw.get("host_workers", cls.DEFAULT_HOST_WORKERS),
            "host_workers", 1, 100,
        )
        file_workers = parse_int(
            raw.get("file_workers", raw.get("workers", cls.DEFAULT_FILE_WORKERS)),
            "file_workers", 1, 100,
        )
        slow = parse_slow(raw.get("slow", cls.DEFAULT_SLOW))
        if None in (timeout, depth, host_workers, file_workers, slow):
            return None

        case_value = raw.get("case", "insensitive").lower()
        if case_value in {"sensitive", "yes", "true", "1"}:
            case_sensitive = True
        elif case_value in {"insensitive", "no", "false", "0"}:
            case_sensitive = False
        else:
            print("case must be sensitive or insensitive.")
            return None

        result_mode = raw.get("result", "line").lower()
        if result_mode not in {"line", "match"}:
            print("result must be line or match.")
            return None

        if "debug" in raw:
            debug = parse_bool(raw.get("debug", ""), "debug")
            if debug is None:
                return None
        else:
            # None means: inherit shell-wide `debug on|off`.
            debug = None

        return FindRequest(
            directory=directory,
            host_selector=raw.get("host", "").strip() or None,
            file_filter=FindFilter(
                extensions=extensions,
                contains=contains,
                depth=depth,
            ),
            words=words,
            timeout=timeout,
            slow=slow,
            host_workers=host_workers,
            file_workers=file_workers,
            encoding=raw.get("encoding", "").strip(),
            case_sensitive=case_sensitive,
            result_mode=result_mode,
            debug=debug,
        )

    @staticmethod
    def _result(target, *, paths=None, error=None, elapsed=0.0, strategy="error", requests=0, directories=0, warnings=None):
        return {
            "host": str(target.get("host") or target.get("name") or target.get("hostid")),
            "name": str(target.get("name") or target.get("host") or target.get("hostid")),
            "hostid": str(target.get("hostid") or ""),
            "paths": list(paths or []),
            "error": error,
            "elapsed": float(elapsed),
            "strategy": strategy,
            "requests": int(requests),
            "directories": int(directories),
            "warnings": list(warnings or []),
        }

    @staticmethod
    def _print_status(result):
        if result["error"]:
            print(f"[FIND] {result['host']}: ERROR: {result['error']}")
        elif result["strategy"] == "deferred":
            print(f"[FIND] {result['host']}: large result deferred; slow traversal required")
        else:
            detail = ""
            if result["strategy"] == "segmented":
                detail = (
                    f"; segmented {result['directories']} dir(s), "
                    f"{result['requests']} request(s)"
                )
            print(f"[FIND] {result['host']}: {len(result['paths'])} file(s){detail}")

    @staticmethod
    def _print_skipped(skipped):
        print()
        print("SKIPPED HOSTS")
        print("-" * 78)
        for item in skipped:
            print(f"{item['host']}: {item['reason']}")
        print()

    @staticmethod
    def _print_file_results(results, request, *, title):
        print()
        print("=" * 78)
        print(f"{title}: {Plugin._filter_label(request.file_filter)} in {request.directory}")
        print("=" * 78)
        total = 0
        failures = 0
        for item in sorted(results, key=lambda row: row["host"].casefold()):
            print()
            print(f"[{item['host']}]")
            if item["error"]:
                failures += 1
                print("ERROR: " + item["error"])
                continue
            total += len(item["paths"])
            print(f"Found {len(item['paths'])} file(s) in {item['elapsed']:.1f}s")
            for path in item["paths"]:
                # Highlight the contains= filter text in file names the same
                # way words= matches are highlighted in file contents.
                print(highlight_words(path, [request.file_filter.contains]))
            if item["warnings"]:
                print(f"Warnings: {len(item['warnings'])}")
                for warning in item["warnings"][:10]:
                    print("  " + warning)
        print()
        print(f"Total: {total} file(s); hosts: {len(results)}; failed: {failures}")
        print()

    @staticmethod
    def _print_content_results(discovery_results, scan_results, request, *, title):
        matches = [item for item in scan_results if item["matches"] and not item["error"]]
        errors = [item for item in scan_results if item["error"]]
        discovery_errors = [item for item in discovery_results if item["error"]]
        total_lines = sum(len(item["matches"]) for item in matches)

        print()
        print("=" * 78)
        print(f"{title}: {', '.join(request.words)}")
        print("=" * 78)
        if not matches:
            print("No matching lines found.")

        current_host = None
        for item in sorted(matches, key=lambda row: (row["host"].casefold(), row["path"].casefold())):
            if item["host"] != current_host:
                current_host = item["host"]
                print()
                print(f"[{current_host}]")
            print()
            print(item["path"])
            if item["matched_words"]:
                print("  Words: " + ", ".join(red(word) for word in item["matched_words"]))
            for match in item["matches"]:
                if request.result_mode == "match":
                    value = ", ".join(red(fragment) for fragment in match["fragments"])
                else:
                    value = highlight_words(
                        match["line"],
                        list(request.words),
                        case_sensitive=request.case_sensitive,
                    )
                print(f"  {match['line_number']}: {value}")

        if discovery_errors or errors:
            print()
            print("ERRORS")
            print("-" * 78)
            for item in discovery_errors:
                print(f"{item['host']}: discovery: {item['error']}")
            for item in sorted(errors, key=lambda row: (row["host"].casefold(), row["path"].casefold())):
                print(f"{item['host']}: {item['path']}: {item['error']}")

        checked_hosts = len({item["hostid"] for item in scan_results})
        print()
        print(
            f"Hosts: {checked_hosts}; files: {len(scan_results)} checked; "
            f"files with matches: {len(matches)}; matching lines: {total_lines}; "
            f"errors: {len(discovery_errors) + len(errors)}"
        )
        print()

    @staticmethod
    def _filter_label(file_filter):
        parts = []
        if file_filter.extensions:
            parts.append("*." + ", *.".join(file_filter.extensions))
        if file_filter.contains:
            parts.append(f"name contains {file_filter.contains!r}")
        return " and ".join(parts) or "files"
