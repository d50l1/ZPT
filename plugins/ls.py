from __future__ import annotations

import re

from formatter.lsdir_formatter import DirectoryFormatError, print_directory
from plugins._common import (
    execute_temp_item,
    format_execution_error,
    parse_bool,
    parse_timeout,
)
from plugins._legacy_fs import (
    build_list_key,
    detect_os,
    legacy_notice,
    output_lines,
    supports_native_vfs,
)


_WINDOWS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


class Plugin:

    name = "ls"
    description = "List directory contents using vfs.dir.get"
    usage = r"""Usage:
  ls [directory] [timeout=<seconds>] [debug=yes|no]

Examples:
  ls
  ls C:\
  ls C:\Users
  ls "C:\Program Files"
  ls /var/log
  ls C:\Users timeout=300
  ls /var/log timeout=300
  ls C:\Users debug=yes

Notes:
  'ls' lists ONLY the specified directory (max_depth=0, no recursion) —
  the fast, non-recursive form of vfs.dir.get. To scan a directory tree
  (by name or content) use 'find' instead.
  'debug=yes' enables Executor diagnostics for this command only.
  Use 'debug on' to enable Executor diagnostics globally.
"""

    DEFAULT_TIMEOUT = 60
    MAX_TIMEOUT = 1800


    def execute(self, args, session):
        if args and str(args[0]).lower() in ("help", "-h", "--help"):
            self._print_help()
            return

        host = getattr(session, "current_host", None)
        if not host:
            print("No host selected")
            print("Use: use <host>")
            return

        parsed = self._parse_args(args, session)
        if parsed is None:
            return

        path, timeout, debug = parsed
        hostid = getattr(session, "current_hostid", None)

        if supports_native_vfs(session):
            try:
                key = self._build_native_key(path)
                result = execute_temp_item(
                    session,
                    host=host,
                    hostid=hostid,
                    key=key,
                    interval=1,
                    timeout=timeout,
                    item_timeout=min(timeout, 600),
                    debug=debug,
                )
            except Exception as error:
                print(f"ls error: {format_execution_error(error)}")
                return

            # vfs.dir.get returns JSON; use the existing formatter rather than
            # dumping one long JSON line to the terminal.
            try:
                print_directory(result, directory=path)
            except DirectoryFormatError as error:
                print(f"ls formatter error: {error}")
                print("Use 'ls <directory> debug=yes' to inspect item execution diagnostics.")
            except Exception as error:
                print(f"ls formatter error: {error}")
            return

        # Zabbix 4.x/5.x compatibility path. vfs.dir.get is unavailable on
        # those profiles, so preserve the project's documented system.run
        # fallback.
        os_type = getattr(session, "current_os", None)
        if os_type not in {"windows", "linux"}:
            os_type = detect_os(session, host, path_hint=path)
            try:
                session.current_os = os_type
            except Exception:
                pass

        try:
            key = build_list_key(os_type, path)
            result = execute_temp_item(
                session,
                host=host,
                hostid=hostid,
                key=key,
                interval=1,
                timeout=timeout,
                debug=debug,
            )
        except Exception as error:
            print(f"ls error: {format_execution_error(error)}")
            return

        print(legacy_notice(session))
        lines = output_lines(result)
        if not lines:
            print("Empty result.")
            return
        for line in lines:
            print(line)


    def _parse_args(self, args, session):
        timeout = self.DEFAULT_TIMEOUT
        debug = None
        path_parts = []

        for raw_arg in args:
            text = str(raw_arg)
            lower = text.lower()

            if lower.startswith("timeout="):
                value = text.split("=", 1)[1].strip()
                timeout = parse_timeout(
                    value,
                    default=self.DEFAULT_TIMEOUT,
                    minimum=1,
                    maximum=self.MAX_TIMEOUT,
                )
                if timeout is None:
                    return None
                continue

            if lower.startswith("debug="):
                debug = parse_bool(
                    text.split("=", 1)[1],
                    "debug",
                )
                if debug is None:
                    return None
                continue

            path_parts.append(text)

        if path_parts:
            path = " ".join(path_parts).strip()
            path = self._strip_quotes(path)
        else:
            path = self._get_default_path(session)
            if path is None:
                return None

        if not path:
            print("Invalid directory.")
            return None

        return path, timeout, debug


    @staticmethod
    def _get_default_path(session):
        os_type = getattr(session, "current_os", None)
        if os_type == "windows":
            return "C:\\"
        if os_type == "linux":
            return "/"

        print("Cannot determine default directory.")
        print("Host OS was not detected during 'use'.")
        print()
        print("Specify the directory explicitly:")
        print("  ls C:\\")
        print("  ls /")
        return None


    @classmethod
    def _build_native_key(cls, path):
        """Build a safe non-recursive vfs.dir.get key (max_depth=0).

        The agent's default ``max_depth`` is -1 (unlimited recursion), so a
        bare ``vfs.dir.get["dir"]`` walks the whole subtree: on large trees
        that produced huge values and slow responses (field report from a
        Windows workstation).  ``ls`` lists exactly one directory, so the
        key pins ``max_depth=0`` — the 6th parameter:
        ``vfs.dir.get["dir",,,,,0]``.  Trailing optional parameters
        (min_size, max_size, min_age, max_age, regex_excl_dir) are omitted
        and take their documented defaults; keeping the key short avoids
        trailing-empty-parameter edge cases across agent builds and proxies
        (field report: an 11-parameter variant of the same key was created
        but never picked up for polling on Zabbix 7.4.13, while the short
        form polls fine).  Recursive scanning remains ``find``'s job (its
        walker passes its own explicit depths).

        A Windows root ending in a backslash cannot be placed directly before
        the closing quote (``vfs.dir.get[\"C:\\\"]``). Windows accepts ``/``
        as a path separator for this item, so Windows paths are normalized to
        forward slashes and then quoted. Quoting also allows commas, spaces,
        and ``]`` in directory names.
        """
        value = str(path).strip()
        if not value:
            raise ValueError("directory is empty")
        if "\x00" in value or "\r" in value or "\n" in value:
            raise ValueError("directory contains an invalid control character")

        if _WINDOWS_PATH_RE.match(value):
            if value.startswith("\\\\"):
                value = "//" + value[2:].replace("\\", "/")
            else:
                value = value.replace("\\", "/")
            if re.fullmatch(r"[A-Za-z]:/+", value):
                value = value[:2] + "/"

        elif re.fullmatch(r"[A-Za-z]:", value):
            # A bare drive letter ("C:") is not a path for the agent:
            # append the separator so "ls C:" lists the drive root.
            value = value[:2] + "/"

        # Windows backslashes have already been normalized. Preserve POSIX
        # backslashes literally and escape only a literal double quote.
        value = value.replace('"', r'\"')
        # Parameter layout (Zabbix agent): dir,<regex_incl>,<regex_excl>,
        # <types_incl>,<types_excl>,<max_depth>,... — 6th parameter 0
        # disables recursion; optional parameters after it are omitted.
        return f'vfs.dir.get["{value}",,,,,0]'


    @staticmethod
    def _strip_quotes(value):
        value = str(value).strip()
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {"'", '"'}
        ):
            return value[1:-1]
        return value


    @classmethod
    def _print_help(cls):
        print(cls.usage)
        print()
        print("Parameters:")
        print("  directory")
        print("      Directory to list. If omitted, uses C:\\ on Windows or / on Linux.")
        print()
        print("  timeout=<seconds>")
        print(f"      Wait timeout. Default: {cls.DEFAULT_TIMEOUT}; maximum: {cls.MAX_TIMEOUT}.")
        print()
        print("  debug=yes|no")
        print("      Enable or disable Executor diagnostics for this command.")
        print("      Global alternative: debug on | debug off")
        print()
        print("Help:")
        print("  ls help")
        print("  ls -h")
        print("  ls --help")
