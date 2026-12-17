import json
import re
import time
import uuid
from plugins.system_enum_parts.shared import SEP, SEVERITY_ORDER

class LinuxAuditMixin:
    def _audit_linux(self, session, host, hostid, mode, options):
        section = options["section"]

        if section in {"all", "summary", "os"}:
            self._linux_limited_os(session, host, hostid, options)

        if section in {"all", "summary", "users"}:
            self._linux_users(session, host, hostid, options)

        if section in {"all", "groups", "members"}:
            self._linux_groups(session, host, hostid, options)

        if section in {"all", "summary", "network"}:
            self._linux_network_counters(session, host, hostid, options)

        if section in {"all", "summary", "filesystem", "mounts"}:
            self._linux_mounts(
                session, host, hostid, options,
                show_virtual=(section == "mounts")
            )

        if section in {"all", "packages", "hotfix"}:
            self._linux_packages(session, host, hostid, options)

        if section in {"all", "process"}:
            self._linux_processes_limited(session, host, hostid, options)

        if mode == "full":
            self._run_linux_full_sections(
                session, host, hostid, section, options
            )

    def _linux_limited_os(self, session, host, hostid, options):
        self._section("OPERATING SYSTEM")

        values = {}
        for key in (
            "system.sw.os.get",
            "system.uname",
            "system.sw.arch",
            "agent.version",
            "system.uptime",
        ):
            try:
                values[key] = self._execute_key(
                    session, host, hostid, key,
                    timeout=min(options["timeout"], 60),
                    prefer_existing=True
                )
            except Exception:
                values[key] = None

        os_data = self._json(values.get("system.sw.os.get"))
        if not isinstance(os_data, dict):
            os_data = {}

        pretty_name = (
            os_data.get("product_name")
            or os_data.get("version_pretty")
            or "Unknown"
        )
        kernel = os_data.get("kernel") or ""
        architecture = (
            values.get("system.sw.arch")
            or os_data.get("architecture")
            or "Unknown"
        )

        print(f"Name             : {pretty_name}")
        print(f"Architecture     : {architecture}")
        if kernel:
            print(f"Kernel           : {kernel}")
        if values.get("system.uname"):
            print(f"Uname            : {values['system.uname']}")
        if values.get("agent.version"):
            print(f"Zabbix Agent     : {values['agent.version']}")
        if values.get("system.uptime") not in (None, ""):
            print(f"Uptime           : {self._format_uptime(values['system.uptime'])}")

    def _linux_file_section(self, session, host, hostid, title, path, options):
        self._section(title)
        try:
            value = self._execute_key(
                session, host, hostid,
                f"vfs.file.contents[{path}]",
                timeout=options["timeout"],
                prefer_existing=True
            )
            section_name = str(title).strip().lower().replace(" ", "_")
            self._print_text(
                value,
                options["limit"],
                full_command=f"enum {section_name} limit=all"
            )
        except Exception as error:
            print(error)

    def _linux_users(self, session, host, hostid, options):
        self._section("USERS")
        try:
            value = self._execute_key(
                session, host, hostid, "vfs.file.contents[/etc/passwd]",
                timeout=options["timeout"], prefer_existing=True
            )
        except Exception as error:
            print(error)
            return

        users = []
        for line in str(value).splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            users.append({
                "name": parts[0],
                "uid": parts[2],
                "gid": parts[3],
                "home": parts[5],
                "shell": parts[6],
            })

        print(f"Users found      : {len(users)}")
        print()
        print(f"{'Risk':11} {'User':<24} {'UID':>7} {'GID':>7} {'Home':<30} Shell")
        print(SEP)
        interactive_shells = {
            "/bin/bash", "/bin/sh", "/bin/zsh", "/bin/ksh",
            "/usr/bin/bash", "/usr/bin/zsh",
        }
        safe_system_accounts = {"root", "sync", "shutdown", "halt"}

        for user in users if options["limit"] is None else users[:options["limit"]]:
            level = None
            try:
                uid = int(user["uid"])
            except ValueError:
                uid = -1

            if uid == 0 and user["name"] != "root":
                level = "CRITICAL"
                self._add_finding(
                    level,
                    "USERS",
                    "Additional UID 0 account was found",
                    user["name"],
                )
            elif (
                0 <= uid < 1000
                and user["name"] not in safe_system_accounts
                and user["shell"] in interactive_shells
            ):
                level = "MEDIUM"
                self._add_finding(
                    level,
                    "USERS",
                    "System account has an interactive login shell",
                    f"{user['name']} ({user['shell']})",
                )

            risk = self._severity_cell(level)
            print(
                f"{risk} {user['name'][:23]:<24} "
                f"{user['uid']:>7} {user['gid']:>7} "
                f"{user['home'][:29]:<30} {user['shell']}"
            )
        if options["limit"] is not None and len(users) > options["limit"]:
            print(
                f"... truncated: {len(users) - options['limit']} more user(s) "
                f"(all: enum users limit=all)"
            )

    def _linux_groups(self, session, host, hostid, options):
        self._section("GROUPS")
        try:
            value = self._execute_key(
                session, host, hostid, "vfs.file.contents[/etc/group]",
                timeout=options["timeout"], prefer_existing=True
            )
        except Exception as error:
            print(error)
            return

        groups = []
        for line in str(value).splitlines():
            parts = line.split(":")
            if len(parts) < 4:
                continue
            groups.append({
                "name": parts[0],
                "gid": parts[2],
                "members": parts[3] or "-",
            })

        print(f"Groups found     : {len(groups)}")
        print()
        print(f"{'Risk':11} {'Group':<30} {'GID':>7} Members")
        print(SEP)
        dangerous_groups = {
            "docker": "HIGH", "lxd": "HIGH", "lxc": "HIGH",
            "disk": "HIGH", "shadow": "HIGH",
            "sudo": "MEDIUM", "wheel": "MEDIUM",
        }
        for group in groups if options["limit"] is None else groups[:options["limit"]]:
            level = None
            if group["members"] != "-":
                level = dangerous_groups.get(group["name"].casefold())
                if level:
                    self._add_finding(
                        level,
                        "GROUPS",
                        f"Users belong to privileged group '{group['name']}'",
                        group["members"],
                    )
            risk = self._severity_cell(level)
            print(
                f"{risk} {group['name'][:29]:<30} "
                f"{group['gid']:>7} {group['members']}"
            )
        if options["limit"] is not None and len(groups) > options["limit"]:
            print(
                f"... truncated: {len(groups) - options['limit']} more group(s) "
                f"(all: enum groups limit=all)"
            )

    def _linux_network_counters(self, session, host, hostid, options):
        self._section("NETWORK INTERFACES")
        try:
            value = self._execute_key(
                session, host, hostid, "vfs.file.contents[/proc/net/dev]",
                timeout=options["timeout"], prefer_existing=True
            )
        except Exception as error:
            print(error)
            return

        interfaces = []
        for line in str(value).splitlines()[2:]:
            if ":" not in line:
                continue
            name, counters = line.split(":", 1)
            fields = counters.split()
            if len(fields) < 16:
                continue
            interfaces.append({
                "name": name.strip(),
                "rx_bytes": int(fields[0]),
                "rx_packets": int(fields[1]),
                "rx_errors": int(fields[2]),
                "rx_drops": int(fields[3]),
                "tx_bytes": int(fields[8]),
                "tx_packets": int(fields[9]),
                "tx_errors": int(fields[10]),
                "tx_drops": int(fields[11]),
            })

        print(
            f"{'Interface':<16} {'RX':>10} {'RX packets':>12} "
            f"{'RX err/drop':>13} {'TX':>10} {'TX packets':>12} {'TX err/drop':>13}"
        )
        print(SEP)
        for item in interfaces if options["limit"] is None else interfaces[:options["limit"]]:
            rx_bad = f"{item['rx_errors']}/{item['rx_drops']}"
            tx_bad = f"{item['tx_errors']}/{item['tx_drops']}"
            print(
                f"{item['name']:<16} {self._format_bytes(item['rx_bytes']):>10} "
                f"{item['rx_packets']:>12} {rx_bad:>13} "
                f"{self._format_bytes(item['tx_bytes']):>10} "
                f"{item['tx_packets']:>12} {tx_bad:>13}"
            )

        if options["limit"] is not None and len(interfaces) > options["limit"]:
            print(
                f"... truncated: {len(interfaces) - options['limit']} more interface(s) "
                f"(all: enum network limit=all)"
            )

    def _linux_mounts(self, session, host, hostid, options, show_virtual=False):
        self._section("FILESYSTEMS")
        try:
            value = self._execute_key(
                session, host, hostid, "vfs.file.contents[/proc/mounts]",
                timeout=options["timeout"], prefer_existing=True
            )
        except Exception as error:
            print(error)
            return

        virtual_types = {
            "sysfs", "proc", "devtmpfs", "devpts", "securityfs", "cgroup",
            "cgroup2", "pstore", "bpf", "tracefs", "configfs", "mqueue",
            "hugetlbfs", "debugfs", "selinuxfs", "autofs", "binfmt_misc",
            "fusectl", "rpc_pipefs"
        }

        mounts = []
        hidden_virtual = 0
        for line in str(value).splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            device, mountpoint, fs_type, options_text = parts[:4]
            if fs_type in virtual_types and not show_virtual:
                hidden_virtual += 1
                continue
            mounts.append((device, mountpoint, fs_type, options_text))

        print(f"Mounts shown     : {len(mounts)}")
        if hidden_virtual:
            print(
                f"Virtual hidden   : {hidden_virtual} "
                f"(all: enum mounts limit=all)"
            )
        print()
        print(
            f"{'Risk':11} {'Device':<24} {'Mount point':<26} "
            f"{'Type':<10} Options"
        )
        print(SEP)

        shortened_options = 0

        for device, mountpoint, fs_type, options_text in mounts if options["limit"] is None else mounts[:options["limit"]]:
            option_set = {part.casefold() for part in options_text.split(",")}
            missing = []
            level = None

            if mountpoint in {"/tmp", "/var/tmp", "/dev/shm"}:
                for required in ("nosuid", "nodev", "noexec"):
                    if required not in option_set:
                        missing.append(required)
                if missing:
                    level = "MEDIUM"
                    self._add_finding(
                        level,
                        "FILESYSTEMS",
                        f"Temporary filesystem '{mountpoint}' lacks hardening mount options",
                        "missing: " + ", ".join(missing),
                    )

            if options["raw"] or len(options_text) <= 45:
                options_display = options_text
            else:
                options_display = options_text[:42] + "..."
                shortened_options += 1

            risk = self._severity_cell(level)
            print(
                f"{risk} {device[:23]:<24} {mountpoint[:25]:<26} "
                f"{fs_type[:9]:<10} {options_display}"
            )

        if shortened_options:
            print(
                f"Options shortened: {shortened_options} "
                f"(full options: enum mounts raw=true limit=all)"
            )

        if options["limit"] is not None and len(mounts) > options["limit"]:
            print(
                f"... truncated: {len(mounts) - options['limit']} more mount(s) "
                f"(all: enum mounts limit=all)"
            )

    def _linux_packages(self, session, host, hostid, options):
        self._section("INSTALLED PACKAGES")

        # Text output is much smaller than the detailed JSON returned by
        # system.sw.packages.get and is less likely to be truncated in history.
        keys = (
            "system.sw.packages[all,all,full]",
            "system.sw.packages[all,all,short]",
        )
        last_error = None

        for key in keys:
            try:
                value = self._execute_key(
                    session, host, hostid, key,
                    timeout=options["timeout"],
                    prefer_existing=True
                )
            except Exception as error:
                last_error = error
                continue

            lines = [
                line.strip()
                for line in str(value).replace("\r\n", "\n").splitlines()
                if line.strip()
            ]

            if not lines:
                continue

            if len(lines) == 1 and "," in lines[0]:
                lines = [part.strip() for part in lines[0].split(",") if part.strip()]

            headers = [line for line in lines if line.startswith("[") and line.endswith("]")]
            packages = [line for line in lines if line not in headers]

            print(f"Packages found   : {len(packages)}")
            if headers:
                print(f"Managers         : {', '.join(h.strip('[]') for h in headers)}")
            print()

            shown = packages if options["limit"] is None else packages[:options["limit"]]
            for package in shown:
                print(package)

            if options["limit"] is not None and len(packages) > options["limit"]:
                print(
                    f"... truncated: {len(packages) - options['limit']} more package(s) "
                    f"(all: enum packages limit=all)"
                )
            return

        # Last-resort JSON formatter for hosts where only packages.get works.
        try:
            value = self._execute_key(
                session, host, hostid, "system.sw.packages.get[all,all]",
                timeout=options["timeout"], prefer_existing=True
            )
            data = self._json(value)
        except Exception as error:
            print(last_error or error)
            return

        if not isinstance(data, list):
            print("Package data is incomplete or was truncated by Zabbix.")
            return

        print(f"Packages found   : {len(data)}")
        print()
        print(f"{'Package':<42} {'Version':<30} {'Arch':<12}")
        print(SEP)
        for package in data if options["limit"] is None else data[:options["limit"]]:
            if not isinstance(package, dict):
                continue
            print(
                f"{str(package.get('name', ''))[:41]:<42} "
                f"{str(package.get('version', ''))[:29]:<30} "
                f"{str(package.get('arch', ''))[:11]:<12}"
            )
        if options["limit"] is not None and len(data) > options["limit"]:
            print(
                f"... truncated: {len(data) - options['limit']} more package(s) "
                f"(all: enum packages limit=all)"
            )

    def _linux_processes_limited(self, session, host, hostid, options):
        self._section("PROCESSES")
        last_error = None

        for key in ("proc.get[,,,summary]", "proc.get[,,,process]"):
            try:
                value = self._execute_key(
                    session, host, hostid, key,
                    timeout=options["timeout"],
                    prefer_existing=True
                )
                data = self._json(value)
            except Exception as error:
                last_error = error
                continue

            if not isinstance(data, list):
                continue

            processes = []
            kernel_hidden = 0

            for item in data:
                if not isinstance(item, dict):
                    continue

                rss = self._number(item.get("rss"), -1)
                pmem = self._number(item.get("pmem"), -1.0)

                # proc.get reports most kernel threads with inaccessible memory
                # metrics (-1). Hide them by default, but allow an explicit raw view.
                if rss < 0 and pmem < 0 and not options["raw"]:
                    kernel_hidden += 1
                    continue

                processes.append(item)

            processes.sort(
                key=lambda item: (
                    self._number(item.get("rss"), 0),
                    self._number(item.get("cputime_user"), 0)
                    + self._number(item.get("cputime_system"), 0),
                ),
                reverse=True
            )

            if options["raw"]:
                print(f"Process groups   : {len(processes)}")
            else:
                print(f"User-space groups: {len(processes)}")
                if kernel_hidden:
                    print(
                        f"Kernel entries hidden: {kernel_hidden} "
                        f"(all: enum process raw=true limit=all)"
                    )
            print()
            print(
                f"{'Name':<30} {'Count':>7} {'RSS':>10} "
                f"{'RAM %':>8} {'CPU s':>10} {'Threads':>8}"
            )
            print(SEP)

            for item in processes if options["limit"] is None else processes[:options["limit"]]:
                name = str(item.get("name") or item.get("comm") or "")[:29]
                count = int(self._number(item.get("processes"), 1))
                rss_value = self._number(item.get("rss"), -1)
                pmem_value = self._number(item.get("pmem"), -1.0)
                rss = "-" if rss_value < 0 else self._format_bytes(rss_value)
                pmem = "-" if pmem_value < 0 else f"{pmem_value:.2f}%"
                cpu = (
                    self._number(item.get("cputime_user"), 0.0)
                    + self._number(item.get("cputime_system"), 0.0)
                )
                threads = int(self._number(item.get("threads"), 0))
                print(
                    f"{name:<30} {count:>7} {rss:>10} "
                    f"{pmem:>8} {cpu:>10.2f} {threads:>8}"
                )

            if options["limit"] is not None and len(processes) > options["limit"]:
                raw_option = " raw=true" if options["raw"] else ""
                print(
                    f"... truncated: {len(processes) - options['limit']} "
                    f"more process group(s) "
                    f"(all: enum process{raw_option} limit=all)"
                )
            return

        print(last_error or "Unable to collect processes")

    def _run_linux_full_sections(self, session, host, hostid, requested, options):
        # Read-only checks inspired by linPEAS categories. They inventory
        # potential misconfigurations but do not exploit them or read secrets.
        commands = {
            "identity": "id; printf '\\n'; whoami",
            "os_details": "uname -a; printf '\\n'; cat /etc/os-release 2>/dev/null",
            "process": "ps -eo user,pid,ppid,etimes,comm,args --sort=pid",
            "network": "(ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null); printf '\\n'; ip addr 2>/dev/null; printf '\\n'; ip route 2>/dev/null",
            "services": "systemctl list-units --type=service --all --no-pager 2>/dev/null || service --status-all 2>/dev/null",
            "startup": "systemctl list-unit-files --state=enabled --no-pager 2>/dev/null; printf '\\n'; systemctl list-timers --all --no-pager 2>/dev/null",
            "sudo": "sudo -n -l 2>&1",
            "suid": "find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -printf '%m %u:%g %p\\n' 2>/dev/null",
            "capabilities": "command -v getcap >/dev/null 2>&1 && getcap -r / 2>/dev/null || echo 'getcap unavailable'",
            "cron": "printf '%s\\n' '[crontab]'; cat /etc/crontab 2>/dev/null; printf '%s\\n' '[cron.d]'; find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -maxdepth 1 -type f -printf '%m %u:%g %p\\n' 2>/dev/null",
            "mounts": "mount; printf '\\n'; df -hT 2>/dev/null",
            "containers": "test -S /var/run/docker.sock && ls -l /var/run/docker.sock || true; printf '\\n'; (docker info 2>/dev/null | head -80 || podman info 2>/dev/null | head -80 || true); printf '\\n'; cat /proc/1/cgroup 2>/dev/null",
            "permissions": "find /etc /opt /usr/local -xdev -type f -perm -0002 -printf '%m %u:%g %p\\n' 2>/dev/null",
            "firewall": "(nft list ruleset 2>/dev/null || iptables-save 2>/dev/null || firewall-cmd --list-all 2>/dev/null || true)",
        }

        selected_names = list(commands)

        mapping = {
            "summary": ["identity", "os_details", "network", "services", "mounts"],
            "security": ["identity", "sudo", "suid", "capabilities", "cron", "permissions", "containers"],
            "os": ["os_details"],
            "process": ["process"],
            "network": ["network", "firewall"],
            "services": ["services"],
            "startup": ["startup", "cron"],
            "sudo": ["sudo"],
            "suid": ["suid"],
            "capabilities": ["capabilities"],
            "cron": ["cron"],
            "filesystem": ["mounts", "permissions"],
            "mounts": ["mounts"],
            "containers": ["containers"],
            "users": ["identity", "sudo"],
        }

        if requested != "all":
            selected_names = mapping.get(requested, [])

        if requested in {"all", "summary", "security"}:
            full_command = "enum mode=full limit=all"
        else:
            full_command = f"enum {requested} mode=full limit=all"

        for name in selected_names:
            self._run_readonly_command(
                session=session,
                host=host,
                hostid=hostid,
                os_type="linux",
                title=name,
                command=commands[name],
                timeout=options["timeout"],
                limit=options["limit"],
                full_command=full_command
            )

    def _run_readonly_command(
        self,
        session,
        host,
        hostid,
        os_type,
        title,
        command,
        timeout,
        limit,
        full_command=None
    ):
        self._section(title)

        marker = "__ZBX_ENUM_DONE_" + uuid.uuid4().hex[:10] + "__"

        if os_type == "windows":
            # Force the configured Windows code page for localized console tools.
            codepage = self._windows_codepage(session)
            wrapped = (
                'cmd.exe /d /s /c "chcp ' + str(codepage)
                + ' >nul & ' + command + ' & echo ' + marker + '"'
            )
        else:
            wrapped = f"sh -c '{command}; printf \\\"\\n{marker}\\n\\\"'"

        try:
            value = self._execute_key(
                session=session,
                host=host,
                hostid=hostid,
                key=self._build_system_run_key(wrapped),
                timeout=max(timeout, 120),
                prefer_existing=False,
                item_timeout=min(max(timeout, 120), 600)
            )
        except Exception as error:
            print(error)
            return

        text = str(value)
        text = text.replace(marker, "").strip()
        text = self._redact_sensitive_output(title, text)

        before = len(getattr(self, "_findings", []))
        self._assess_command_output(os_type, title, text)
        detected = len(getattr(self, "_findings", [])) - before
        if detected > 0:
            levels = [
                item["level"]
                for item in self._findings[before:]
            ]
            highest = min(
                levels,
                key=lambda level: SEVERITY_ORDER.get(level, 99)
            )
            print(
                f"{self._severity_tag(highest)} "
                f"{detected} potential security finding(s) detected "
                "in this section; see the summary below."
            )
            print()

        self._print_text(
            text,
            limit,
            full_command=full_command
        )
