import json

from plugins._common import execute_temp_item


class Plugin:

    name = "use"
    description = "Select host and detect operating system"

    DEFAULT_TIMEOUT = 8


    def execute(
        self,
        args,
        session
    ):

        if args and args[0].lower() in (
            "help",
            "-h",
            "--help"
        ):
            self._print_help()
            return

        if not args:
            self._print_help()
            return

        target = " ".join(
            str(arg) for arg in args
        ).strip()

        target = self._strip_quotes(
            target
        )

        if not target:
            self._print_help()
            return

        try:
            host = self._resolve_host(
                session,
                target
            )
        except Exception as e:
            print(
                f"use error: {e}"
            )
            return

        if not host:
            print(
                f"Host not found: {target}"
            )
            return

        # Select through Session so SelectedHost/previous_host state is preserved.
        try:
            session.set_current_host(host)
        except Exception as e:
            print(f"use error: {e}")
            return

        selected = session.selected_host
        selected_host = selected.technical_name

        # OS detection runs synchronously, before control returns to the
        # console, so systemrun/ls/enum immediately see the real OS value.
        os_type = session.get_host_os(selected.hostid) if hasattr(session, "get_host_os") else None
        if os_type is None:
            os_type = self._detect_os(session, selected.technical_name)
            if hasattr(session, "set_host_os"):
                session.set_host_os(selected.hostid, os_type)
        if os_type not in ("windows", "linux"):
            os_type = "unknown"

        visible_name = (
            getattr(selected, "visible_name", None)
            or (host.get("name") if isinstance(host, dict) else None)
            or selected_host
        )

        if visible_name != selected_host:
            print(
                f"Selected host: {selected_host} ({visible_name})"
            )
        else:
            print(
                f"Selected host: {selected_host}"
            )

        print(f"OS: {os_type}")


    def _resolve_host(
        self,
        session,
        target
    ):

        client = getattr(
            session,
            "client",
            None
        )

        if client is None:
            raise RuntimeError(
                "session.client is not configured"
            )

        # Numeric argument normally refers to the stable number printed by
        # `hosts list` / `hosts search`.  Only when that context is unavailable
        # or the number is out of range do we fall back to treating it as a
        # real Zabbix hostid.
        if target.isdigit():

            numbered = None
            get_context = getattr(session, "get_context", None)
            if callable(get_context):
                numbered = get_context("hosts.numbered_list")

            if numbered:
                index = int(target) - 1
                if 0 <= index < len(numbered):
                    return numbered[index]

            hosts = client.host_get({
                "output": [
                    "hostid",
                    "host",
                    "name"
                ],
                "hostids": [
                    target
                ]
            })

            if hosts:
                return hosts[0]

        # Exact technical host name.
        hosts = client.host_get({
            "output": [
                "hostid",
                "host",
                "name"
            ],
            "filter": {
                "host": [
                    target
                ]
            }
        })

        if hosts:
            return hosts[0]

        # Exact visible name.
        hosts = client.host_get({
            "output": [
                "hostid",
                "host",
                "name"
            ],
            "filter": {
                "name": [
                    target
                ]
            }
        })

        if hosts:
            return hosts[0]

        # Partial search fallback.
        hosts = client.host_get({
            "output": [
                "hostid",
                "host",
                "name"
            ],
            "search": {
                "host": target,
                "name": target
            },
            "searchByAny": True
        })

        if len(hosts) == 1:
            return hosts[0]

        if len(hosts) > 1:

            print(
                "Multiple hosts found:"
            )

            for item in hosts:
                print(
                    "  "
                    f"{item.get('hostid', ''):<8} "
                    f"{item.get('host', ''):<30} "
                    f"{item.get('name', '')}"
                )

            return None

        return None


    def _detect_os(
        self,
        session,
        host
    ):

        executor = getattr(
            session,
            "executor",
            None
        )

        if executor is None:
            return "unknown"

        # system.uname is supported by both Windows and Linux agents and is
        # usually enough.  Use the structured key only as a fallback so host
        # selection normally creates just one temporary item.
        for key in (
            "system.uname",
            "system.sw.os.get"
        ):

            try:
                result = execute_temp_item(
                    session,
                    executor=executor,
                    host=host,
                    hostid=getattr(session, "current_hostid", None),
                    key=key,
                    interval=1,
                    timeout=self.DEFAULT_TIMEOUT,
                    item_timeout=self.DEFAULT_TIMEOUT,
                )
            except Exception:
                continue

            detected = self._parse_os(
                result
            )

            if detected != "unknown":
                return detected

        return "unknown"


    def _parse_os(
        self,
        result
    ):

        text = str(
            result or ""
        ).strip()

        if not text:
            return "unknown"

        if text.startswith("{"):

            try:
                data = json.loads(
                    text
                )
            except Exception:
                data = {}

            os_type = str(
                data.get("os_type")
                or data.get("type")
                or ""
            ).lower()

            if "windows" in os_type:
                return "windows"

            if "linux" in os_type:
                return "linux"

            text = " ".join(
                str(value)
                for value in data.values()
            )

        lower = text.lower()

        if (
            "windows" in lower
            or "microsoft" in lower
        ):
            return "windows"

        if any(
            token in lower
            for token in (
                "linux",
                "ubuntu",
                "debian",
                "centos",
                "rocky",
                "alma",
                "rhel",
                "red hat",
                "fedora",
                "suse"
            )
        ):
            return "linux"

        return "unknown"


    @staticmethod
    def _strip_quotes(
        value
    ):

        value = str(
            value
        ).strip()

        if len(value) >= 2:
            if (
                value.startswith('"')
                and value.endswith('"')
            ) or (
                value.startswith("'")
                and value.endswith("'")
            ):
                return value[1:-1]

        return value


    @staticmethod
    def _print_help():

        print(
            """
Usage:
  use <host>

Description:
  Selects a Zabbix host and detects its operating system once.

  The detected OS is cached in:
    session.current_os

  Possible values:
    windows
    linux
    unknown

Examples:
  use srv02
  use "win10 1903"
  use 10457

Help:
  use help
  use -h
  use --help
""".strip()
        )
