import re
import sys
import uuid
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from core.paths import REPORTS_DIR
from plugins.system_enum_parts.shared import TeeStream
from plugins._common import execute_temp_item, parse_bool, parse_timeout, resolve_hostid

class EnumCoreMixin:
    def execute(self, args, session):
        host = getattr(session, "current_host", None)

        if not host:
            print("No host selected")
            print("Use: use <host>")
            return

        options = self._parse_args(args)

        if options is None:
            self._usage()
            return

        output_path = self._build_output_path(
            host=host,
            options=options
        )

        if output_path is None:
            self._run_audit(
                host=host,
                options=options,
                session=session
            )
            return

        try:
            output_path.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            with output_path.open(
                "w",
                encoding="utf-8",
                newline="\n"
            ) as report_file:
                tee = TeeStream(
                    sys.stdout,
                    report_file
                )

                with redirect_stdout(tee):
                    self._run_audit(
                        host=host,
                        options=options,
                        session=session
                    )

        except OSError as error:
            print(
                f"Unable to save report to '{output_path}': {error}"
            )
            return

        print()
        print(
            f"Report saved: {output_path.resolve()}"
        )

    def _run_audit(self, host, options, session):
        self._findings = []
        self._finding_keys = set()
        self._windows_cache = {}
        self._executor_debug = options.get("debug")

        hostid = self._resolve_hostid(session, host)

        os_type, evidence = self._detect_os(session, host, hostid)

        if not os_type:
            print("Unable to determine host operating system.")
            if evidence:
                print(evidence)
            return

        compatibility = getattr(
            getattr(session, "client", None),
            "compatibility",
            None,
        )

        if compatibility is not None and not compatibility.supports_full_enum:
            run_allowed = False
            run_message = (
                f"disabled by the {compatibility.profile} profile: "
                f"item keys are limited to "
                f"{compatibility.max_item_key_length} characters"
            )
        else:
            run_allowed, run_message = self._check_system_run(
                session=session,
                host=host,
                os_type=os_type,
                timeout=min(options["timeout"], 60)
            )

        requested_mode = options["mode"]

        if requested_mode == "limited":
            audit_mode = "limited"
        elif requested_mode == "full":
            if not run_allowed:
                print("Full mode requested, but system.run is unavailable.")
                print(f"Reason: {run_message}")
                print("Falling back to limited mode.")
                audit_mode = "limited"
            else:
                audit_mode = "full"
        else:
            audit_mode = "full" if run_allowed else "limited"

        self._print_banner(
            host=host,
            os_type=os_type,
            audit_mode=audit_mode,
            run_allowed=run_allowed,
            run_message=run_message
        )

        if os_type == "windows":
            self._audit_windows(
                session=session,
                host=host,
                hostid=hostid,
                mode=audit_mode,
                options=options
            )
        else:
            self._audit_linux(
                session=session,
                host=host,
                hostid=hostid,
                mode=audit_mode,
                options=options
            )

        self._print_findings_summary()

    @staticmethod
    def _build_output_path(host, options):
        configured_path = options.get("output")

        if configured_path:
            return Path(configured_path).expanduser()

        if not options.get("save"):
            return None

        safe_host = re.sub(
            r"[^A-Za-z0-9_.-]+",
            "_",
            str(host)
        ).strip("_.")

        if not safe_host:
            safe_host = "host"

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        return REPORTS_DIR / f"{safe_host}_{timestamp}.txt"

    def _parse_args(self, args):
        options = {
            "mode": "auto",
            "section": "all",
            "timeout": self.DEFAULT_TIMEOUT,
            "limit": self.DEFAULT_LIMIT,
            "raw": False,
            "save": False,
            "output": None,
            # None means: inherit shell-wide Executor debug state.
            "debug": None,
        }

        known_sections = {
            "all", "summary", "os", "hotfix", "packages", "network",
            "process", "startup", "users", "groups", "members",
            "local_admins", "antivirus", "filesystem", "security", "sudo", "suid",
            "capabilities", "services", "cron", "containers", "mounts",
            "identity", "privileges"
        }

        for arg in args:
            text = str(arg).strip()
            lower = text.lower()

            if lower in known_sections:
                options["section"] = lower
                continue

            if lower.startswith("mode="):
                mode = lower.split("=", 1)[1]
                if mode not in {"auto", "full", "limited"}:
                    print(f"Invalid mode: {mode}")
                    return None
                options["mode"] = mode
                continue

            if lower.startswith("timeout="):
                value = parse_timeout(
                    lower.split("=", 1)[1],
                    default=self.DEFAULT_TIMEOUT,
                    minimum=10,
                    maximum=600,
                )
                if value is None:
                    return None
                options["timeout"] = value
                continue

            if lower.startswith("limit="):
                raw_limit = lower.split("=", 1)[1].strip()

                if raw_limit in {"all", "unlimited", "none", "0", "*"}:
                    # None is a real unlimited mode. Do not emulate it with a
                    # large number because later formatters may clamp it.
                    options["limit"] = None
                    continue

                try:
                    value = int(raw_limit)
                except ValueError:
                    print(f"Invalid limit: {text}")
                    return None

                options["limit"] = max(1, value)
                continue

            if lower.startswith("raw="):
                raw_value = lower.split("=", 1)[1].strip()

                if raw_value in {"1", "true", "yes", "on"}:
                    options["raw"] = True
                    continue

                if raw_value in {"0", "false", "no", "off"}:
                    options["raw"] = False
                    continue

                print(f"Invalid raw option: {text}")
                return None

            if lower.startswith("debug="):
                debug_value = parse_bool(
                    lower.split("=", 1)[1].strip(),
                    "debug",
                )
                if debug_value is None:
                    return None
                options["debug"] = debug_value
                continue

            if lower == "save":
                options["save"] = True
                continue

            if lower.startswith("save="):
                save_value = lower.split("=", 1)[1].strip()

                if save_value in {"1", "true", "yes", "on"}:
                    options["save"] = True
                    continue

                if save_value in {"0", "false", "no", "off"}:
                    options["save"] = False
                    continue

                print(f"Invalid save option: {text}")
                return None

            if lower.startswith("output=") or lower.startswith("file="):
                output_value = text.split("=", 1)[1].strip()
                output_value = self._strip_matching_quotes(
                    output_value
                )

                if not output_value:
                    print("Output path cannot be empty")
                    return None

                options["output"] = output_value
                options["save"] = True
                continue

            print(f"Unknown argument: {text}")
            return None

        return options

    @staticmethod
    def _strip_matching_quotes(value):
        value = str(value).strip()

        if len(value) >= 2:
            if (
                value.startswith('"')
                and value.endswith('"')
            ) or (
                value.startswith("'")
                and value.endswith("'")
            ):
                return value[1:-1].strip()

        return value

    @staticmethod
    def _usage():
        print(
            "Usage: enum [section] [mode=auto|full|limited] "
            "[timeout=90] [limit=<number>|all] [raw=true|false] "
            "[save=true|false] [output=<local-file>] [debug=yes|no]"
        )
        print()
        print("Examples:")
        print("  enum")
        print("  enum summary")
        print("  enum security mode=full")
        print("  enum process limit=250")
        print("  enum packages limit=all")
        print("  enum process raw=true limit=all")
        print("  enum mounts raw=true limit=all")
        print("  enum mode=limited")
        print("  enum save=true")
        print("  enum packages limit=all save=true")
        print("  enum output=~/zabbix_server.txt")
        print("  enum process debug=yes")

    @staticmethod
    def _resolve_hostid(session, host):
        return resolve_hostid(
            session,
            host=host,
        )

    @staticmethod
    def _read_existing_item(session, hostid, key):
        # Enumeration must not bypass Executor freshness checks. Returning a
        # cached template value here previously allowed stale process/WMI data.
        return None

    def _execute_key(
        self,
        session,
        host,
        hostid,
        key,
        timeout=None,
        prefer_existing=True,
        item_timeout=None,
    ):
        del prefer_existing
        timeout = timeout or self.DEFAULT_TIMEOUT
        if item_timeout is None:
            item_timeout = min(max(int(timeout), 10), 600)
        return execute_temp_item(
            session,
            host=host,
            hostid=hostid,
            key=key,
            interval=1,
            timeout=timeout,
            item_timeout=item_timeout,
            debug=getattr(self, "_executor_debug", False),
        )

    def _detect_os(self, session, host, hostid):
        evidence = []

        # `use <host>` performs a short background probe. Reuse its result
        # rather than issuing another chain of slow temporary-item checks.
        cached_os = (
            session.get_host_os(hostid)
            if hasattr(session, "get_host_os")
            else None
        )
        if cached_os in {"windows", "linux"}:
            return cached_os, "session OS cache"

        # 1. Host inventory can identify the platform without creating items.
        try:
            hosts = session.client.host_get({
                "hostids": [hostid],
                "output": ["hostid", "host", "name"],
                "selectInventory": ["os", "os_full", "type"]
            }) or []

            if hosts:
                inventory = hosts[0].get("inventory") or {}
                inventory_text = " ".join(
                    str(inventory.get(field, ""))
                    for field in ("os", "os_full", "type")
                ).strip()

                detected = self._classify_os_text(inventory_text)
                if detected:
                    if hasattr(session, "set_host_os"):
                        session.set_host_os(hostid, detected)
                    return detected, inventory_text
        except Exception as error:
            evidence.append(f"inventory: {error}")

        # 2. Reuse values already collected by templates.
        for key in (
            "system.sw.os.get",
            "system.sw.os.get[]",
            "system.uname",
            "system.uname[]"
        ):
            value = self._read_existing_item(session, hostid, key)
            detected = self._classify_os_text(value)
            if detected:
                return detected, str(value)

        # 3. WMI is an unambiguous Windows signal and uses a unique query key.
        try:
            value = self._execute_key(
                session=session,
                host=host,
                hostid=hostid,
                key=r'wmi.getall[root\cimv2,"SELECT Caption,Version FROM Win32_OperatingSystem"]',
                timeout=45,
                prefer_existing=True,
                item_timeout=45
            )
            detected = self._classify_os_text(value)
            if detected == "windows" or "caption" in str(value).lower():
                if hasattr(session, "set_host_os"):
                    session.set_host_os(hostid, "windows")
                return "windows", str(value)
        except Exception as error:
            evidence.append(f"WMI: {error}")

        # 4. /etc/os-release is an unambiguous Linux signal.
        for key in (
            "vfs.file.contents[/etc/os-release,UTF-8]",
            "vfs.file.contents[/etc/os-release]"
        ):
            try:
                value = self._execute_key(
                    session=session,
                    host=host,
                    hostid=hostid,
                    key=key,
                    timeout=45,
                    prefer_existing=True,
                    item_timeout=45
                )
                if value:
                    if hasattr(session, "set_host_os"):
                        session.set_host_os(hostid, "linux")
                    return "linux", str(value)
            except Exception as error:
                evidence.append(f"{key}: {error}")

        # 5. Structured OS key, then uname as the last fallback.
        for key in (
            "system.sw.os.get",
            "system.sw.os.get[]",
            "system.uname",
            "system.uname[]"
        ):
            try:
                value = self._execute_key(
                    session=session,
                    host=host,
                    hostid=hostid,
                    key=key,
                    timeout=45,
                    prefer_existing=True,
                    item_timeout=45
                )
            except Exception as error:
                evidence.append(f"{key}: {error}")
                continue

            detected = self._classify_os_text(value)
            if detected:
                if hasattr(session, "set_host_os"):
                    session.set_host_os(hostid, detected)
                return detected, str(value)

        return None, "; ".join(evidence[-6:])

    @staticmethod
    def _classify_os_text(value):
        if value in (None, ""):
            return None

        text = str(value).lower()

        if any(token in text for token in (
            "windows", "microsoft", "win32", "win64"
        )):
            return "windows"

        if any(token in text for token in (
            "linux", "ubuntu", "debian", "rocky", "centos",
            "red hat", "rhel", "suse", "alpine", "fedora",
            "oracle linux", "arch linux"
        )):
            return "linux"

        return None

    @staticmethod
    def _windows_codepage(session):
        """Return the Windows console code page for enum command output."""
        mapping = {"utf-8": "65001", "cp866": "866", "cp1251": "1251"}
        encoding = str(getattr(session, "agent_encoding", "auto") or "auto").lower()
        if encoding in mapping:
            return mapping[encoding]
        cached = None
        if hasattr(session, "get_context"):
            cached = session.get_context(
                f"agent_codepage:{getattr(session, 'current_hostid', '')}"
            )
        return mapping.get(str(cached or "utf-8").lower(), "65001")

    def _check_system_run(self, session, host, os_type, timeout):
        marker = "ZBX_ENUM_" + uuid.uuid4().hex[:12].upper()
        command = f"echo {marker}"
        key = self._build_system_run_key(command)

        try:
            value = self._execute_key(
                session=session,
                host=host,
                hostid=self._resolve_hostid(session, host),
                key=key,
                timeout=timeout,
                prefer_existing=False
            )
        except Exception as error:
            return False, self._friendly_system_run_error(error)

        if marker.lower() in str(value).lower():
            return True, "test command executed successfully"

        return False, "system.run returned an unexpected response"

    @staticmethod
    def _friendly_system_run_error(error):
        text = str(error)
        lower = text.lower()
        if any(x in lower for x in ("not allowed", "denied", "unsupported item key", "not permitted")):
            return "system.run or the test command is blocked by AllowKey/DenyKey"
        if "timeout" in lower:
            return "system.run test timed out"
        return text

    @staticmethod
    def _build_system_run_key(command):
        if any(ch in command for ch in ("\r", "\n", "\x00")):
            raise ValueError("Multiline commands are not allowed")
        escaped = str(command).replace('"', '\\"')
        return f'system.run["{escaped}",wait]'

