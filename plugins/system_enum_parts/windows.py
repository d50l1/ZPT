import json
import re
import time
from pathlib import Path
from plugins.system_enum_parts.shared import SEP, SEVERITY_ORDER, WINDOWS_WMI

class WindowsAuditMixin:
    def _audit_windows(self, session, host, hostid, mode, options):
        section = options["section"]

        windows_sections = [
            "os", "hotfix", "network", "process", "startup",
            "users", "groups", "members", "antivirus"
        ]

        if section == "summary":
            windows_sections = ["os", "network", "antivirus"]
        elif section != "all":
            if section == "security":
                windows_sections = [
                    "users", "groups", "members", "startup", "antivirus"
                ]
            elif section in windows_sections:
                windows_sections = [section]
            else:
                windows_sections = []

        for name in windows_sections:
            if name == "hotfix":
                self._run_windows_hotfix(
                    session=session,
                    host=host,
                    hostid=hostid,
                    mode=mode,
                    options=options,
                )
                continue

            if name == "startup":
                self._run_windows_startup(
                    session=session,
                    host=host,
                    hostid=hostid,
                    mode=mode,
                    options=options,
                )
                continue

            if name == "users":
                self._run_windows_users(
                    session=session,
                    host=host,
                    hostid=hostid,
                    timeout=options["timeout"],
                    limit=options["limit"],
                    mode=mode,
                )
                continue

            if name == "members":
                self._run_windows_members(
                    session=session,
                    host=host,
                    hostid=hostid,
                    timeout=options["timeout"],
                    limit=options["limit"],
                    raw=options.get("raw", False),
                    mode=mode,
                )
                continue

            if name == "antivirus":
                self._run_windows_antivirus(
                    session=session,
                    host=host,
                    hostid=hostid,
                    timeout=options["timeout"],
                    limit=options["limit"],
                )
                continue

            self._run_windows_wmi_section(
                session, host, hostid, name,
                options["timeout"], options["limit"]
            )

        if section == "local_admins" and mode != "full":
            self._run_windows_local_admins(
                session=session,
                host=host,
                hostid=hostid,
                timeout=options["timeout"],
                limit=options["limit"],
                mode=mode,
            )

        if mode == "full":
            self._run_windows_full_sections(
                session, host, hostid, section, options
            )

    def _run_windows_startup(self, session, host, hostid, mode, options):
        """Collect Windows autostart entries from registry and startup folders.

        The legacy WMI startup provider can be extremely slow or permanently
        block on otherwise healthy Windows systems. Registry values and startup
        folders provide the same useful inventory without that dependency.
        """
        self._section("STARTUP")

        timeout = min(max(int(options["timeout"]), 30), 180)
        limit = options["limit"]
        records = []
        errors = []

        registry_locations = (
            (
                "HKLM Run",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "All users",
            ),
            (
                "HKLM RunOnce",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "All users",
            ),
            (
                "HKLM 32-bit Run",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "All users",
            ),
            (
                "HKLM 32-bit RunOnce",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                "All users",
            ),
            (
                "HKCU Run",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "Agent account",
            ),
            (
                "HKCU RunOnce",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "Agent account",
            ),
        )

        for source, path, user in registry_locations:
            try:
                raw = self._windows_registry_get(
                    session=session,
                    host=host,
                    hostid=hostid,
                    path=path,
                    mode="values",
                    timeout=timeout,
                    item_timeout=timeout,
                )
            except Exception as error:
                errors.append(f"{source}: {error}")
                continue

            for entry in self._extract_registry_values(raw):
                records.append({
                    "Source": source,
                    "Name": entry.get("name") or "(Default)",
                    "Command": entry.get("data") or "",
                    "Location": entry.get("fullkey") or path,
                    "User": user,
                })

        # Enumerate Run/RunOnce values from all currently loaded user hives.
        try:
            hku_raw = self._windows_registry_get(
                session=session,
                host=host,
                hostid=hostid,
                path="HKU",
                mode="keys",
                timeout=timeout,
                item_timeout=timeout,
            )
            loaded_hives = [
                value for value in self._extract_registry_subkeys(hku_raw)
                if re.fullmatch(r"S-1-5-(?:18|19|20|21-.+)", str(value), re.I)
                and not str(value).casefold().endswith("_classes")
            ]
        except Exception as error:
            errors.append(f"Loaded user hives: {error}")
            loaded_hives = []

        for sid in loaded_hives[:32]:
            for leaf in ("Run", "RunOnce"):
                path = (
                    f"HKU\\{sid}\\SOFTWARE\\Microsoft\\Windows"
                    f"\\CurrentVersion\\{leaf}"
                )
                try:
                    raw = self._windows_registry_get(
                        session=session,
                        host=host,
                        hostid=hostid,
                        path=path,
                        mode="values",
                        timeout=timeout,
                        item_timeout=timeout,
                    )
                except Exception:
                    # Missing Run keys are normal for most profiles.
                    continue

                for entry in self._extract_registry_values(raw):
                    records.append({
                        "Source": f"HKU {leaf}",
                        "Name": entry.get("name") or "(Default)",
                        "Command": entry.get("data") or "",
                        "Location": entry.get("fullkey") or path,
                        "User": sid,
                    })

        # Common Startup folder does not require WMI or system.run.
        program_data = self._windows_registry_data(
            session=session,
            host=host,
            hostid=hostid,
            path=(
                r"HKLM\SYSTEM\CurrentControlSet\Control"
                r"\Session Manager\Environment"
            ),
            value_name="ProgramData",
            timeout=timeout,
        ) or r"C:\ProgramData"

        common_startup = (
            str(program_data).rstrip("\\/")
            + r"\Microsoft\Windows\Start Menu\Programs\Startup"
        )
        folder_key = self._build_vfs_dir_key(common_startup)
        try:
            raw_folder = self._execute_key(
                session=session,
                host=host,
                hostid=hostid,
                key=folder_key,
                timeout=timeout,
                prefer_existing=False,
                item_timeout=timeout,
            )
            folder_items = self._json(raw_folder)
            if isinstance(folder_items, list):
                for item in folder_items:
                    if not isinstance(item, dict):
                        continue
                    name = (
                        self._dict_get_ci(item, "basename")
                        or self._dict_get_ci(item, "name")
                        or ""
                    )
                    path = (
                        self._dict_get_ci(item, "pathname")
                        or self._dict_get_ci(item, "path")
                        or ""
                    )
                    if name or path:
                        records.append({
                            "Source": "Startup folder",
                            "Name": str(name or Path(str(path)).name),
                            "Command": str(path),
                            "Location": common_startup,
                            "User": "All users",
                        })
        except Exception as error:
            errors.append(f"Common Startup folder: {error}")

        # Remove duplicates caused by HKCU and an equivalent loaded HKU hive.
        unique = []
        seen = set()
        for record in records:
            fingerprint = (
                str(record.get("Name", "")).casefold(),
                str(record.get("Command", "")).casefold(),
                str(record.get("Location", "")).casefold(),
            )
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            unique.append(record)
        records = sorted(
            unique,
            key=lambda item: (
                str(item.get("Source", "")).casefold(),
                str(item.get("Name", "")).casefold(),
            ),
        )

        print(f"Entries found    : {len(records)}")
        print("Source           : registry Run/RunOnce and Startup folders")
        if mode == "full":
            print("Additional data  : scheduled tasks and auto-start services follow below")
        print()

        if not records:
            print("No startup entries were returned by the available sources.")
            if errors:
                print("Unavailable sources:")
                for error in errors[:8]:
                    print(f"  - {error}")
            return

        shown = records if limit is None else records[:limit]
        for index, record in enumerate(shown):
            if index:
                print(SEP)
            for level, message, evidence in self._assess_windows_record(
                "startup", record
            ):
                tag = self._add_finding(level, "STARTUP", message, evidence)
                print(f"{tag} {message}")
            for field in ("Source", "Name", "Command", "Location", "User"):
                value = record.get(field)
                if value not in (None, ""):
                    print(f"{field:24}: {value}")

        if limit is not None and len(records) > limit:
            print(
                f"... truncated: {len(records) - limit} more startup item(s) "
                "(all: enum startup limit=all)"
            )

        if errors:
            print()
            print(
                f"Unavailable optional source(s): {len(errors)} "
                "(the entries above are still valid)"
            )

    @staticmethod
    def _build_vfs_dir_key(path):
        normalized = str(path).replace("\\", "/").replace('"', '\\"')
        return f'vfs.dir.get["{normalized}",,,file,,0,,,,,]'

    @classmethod
    def _extract_registry_values(cls, value):
        """Normalize registry.get[...,values] JSON from agent/agent2."""
        found = []
        seen = set()

        def get_ci(mapping, *names):
            lowered = {str(key).casefold(): item for key, item in mapping.items()}
            for name in names:
                if str(name).casefold() in lowered:
                    return lowered[str(name).casefold()]
            return None

        def walk(node):
            if isinstance(node, dict):
                name = get_ci(node, "name", "valuename", "value_name")
                data = get_ci(node, "data", "value", "value_data")
                fullkey = get_ci(node, "fullkey", "full_key", "key")
                value_type = get_ci(node, "type", "value_type")

                if name is not None and data is not None:
                    fingerprint = (
                        str(fullkey or "").casefold(),
                        str(name).casefold(),
                        str(data),
                    )
                    if fingerprint not in seen:
                        seen.add(fingerprint)
                        found.append({
                            "name": str(name),
                            "data": str(data),
                            "fullkey": str(fullkey or ""),
                            "type": str(value_type or ""),
                        })

                for item in node.values():
                    walk(item)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(value)
        return found

    def _run_windows_users(
        self, session, host, hostid, timeout, limit, mode="limited"
    ):
        """Enumerate local Windows users without Win32_UserAccount WMI.

        Win32_UserAccount can block for minutes on systems with unhealthy WMI
        providers or domain connectivity problems. In full mode use the
        LocalAccounts PowerShell module and then the WinNT ADSI provider as a
        fallback. In limited mode do not launch the known-slow WMI query.
        """
        self._section("USERS")

        if mode != "full":
            print("Local user inventory requires system.run on this host.")
            print(
                "The Win32_UserAccount WMI query is intentionally skipped "
                "because it can block until timeout."
            )
            print("Try: enum users mode=full timeout=120 limit=all")
            return

        timeout = min(max(int(timeout), 30), 180)
        collectors = (
            (
                "PowerShell Get-LocalUser",
                self._windows_get_local_user_command(),
            ),
            (
                "WinNT ADSI provider",
                self._windows_adsi_user_command(),
            ),
        )

        records = []
        source = None
        errors = []

        for label, command in collectors:
            try:
                output = self._execute_windows_command(
                    session=session,
                    host=host,
                    hostid=hostid,
                    command=command,
                    timeout=timeout,
                    item_timeout=timeout,
                )
            except Exception as error:
                errors.append(f"{label}: {error}")
                continue

            parsed = self._json(output)
            if not isinstance(parsed, (dict, list)):
                preview = str(output or "").strip().replace("\n", " | ")
                errors.append(
                    f"{label}: returned non-JSON output"
                    + (f" ({preview[:240]})" if preview else "")
                )
                continue

            records = self._normalize_windows_user_records(parsed)
            source = label
            break

        if source is None:
            print("Local user inventory is unavailable.")
            for error in errors[:4]:
                print(f"Unavailable: {error}")
            if len(errors) > 4:
                print(f"... {len(errors) - 4} more unavailable source(s)")
            return

        records = sorted(
            records,
            key=lambda item: str(item.get("Name") or "").casefold(),
        )
        self._windows_cache["users"] = records

        print(f"Collection       : {source}")
        print(f"Users found      : {len(records)}")
        print()
        print(
            f"{'Risk':11} {'Status':11} {'Name':24} "
            f"{'Full name':28} SID"
        )
        print(SEP)

        shown = records if limit is None else records[:limit]
        for item in shown:
            disabled_raw = self._dict_get_ci(item, "Disabled")
            lockout_raw = self._dict_get_ci(item, "Lockout")
            disabled_known = disabled_raw not in (None, "")
            lockout_known = lockout_raw not in (None, "")

            if disabled_known:
                status = "Disabled" if self._as_bool(disabled_raw) else "Enabled"
            else:
                status = "Unknown"

            if lockout_known and self._as_bool(lockout_raw):
                status = "Locked"

            findings = self._assess_windows_record("users", item)
            for level, message, evidence in findings:
                self._add_finding(level, "USERS", message, evidence)

            level = None
            if findings:
                level = min(
                    (entry[0] for entry in findings),
                    key=lambda value: SEVERITY_ORDER.get(value, 99),
                )

            risk = self._severity_cell(level)
            name = str(self._dict_get_ci(item, "Name") or "-")
            full_name = str(self._dict_get_ci(item, "FullName") or "-")
            sid = str(self._dict_get_ci(item, "SID") or "-")
            print(
                f"{risk} {status[:11]:11} {name[:24]:24} "
                f"{full_name[:28]:28} {sid}"
            )

        if not records:
            print("No local users were returned.")
        elif limit is not None and len(records) > limit:
            print(
                f"... truncated: {len(records) - limit} more user(s) "
                "(all: enum users mode=full limit=all)"
            )

        if errors:
            print()
            print(
                f"Fallback source(s) unavailable: {len(errors)} "
                "(the user list above is still valid)"
            )

    @staticmethod
    def _windows_get_local_user_command():
        script = (
            "$ErrorActionPreference='Stop';"
            "$cmd=Get-Command Get-LocalUser -ErrorAction SilentlyContinue;"
            "if($null -eq $cmd){throw 'Get-LocalUser is unavailable'};"
            "@(Get-LocalUser|ForEach-Object{[pscustomobject]@{"
            "Name=$_.Name;FullName=$_.FullName;Disabled=(-not $_.Enabled);"
            "Lockout=$_.LockedOut;"
            "PasswordExpires=($null -ne $_.PasswordExpires);"
            "SID=$_.SID.Value;LastLogon=$_.LastLogon}})"
            "|ConvertTo-Json -Compress -Depth 3"
        )
        return (
            'powershell.exe -NoLogo -NoProfile -NonInteractive '
            '-ExecutionPolicy Bypass -Command "& {' + script + '}"'
        )

    @staticmethod
    def _windows_adsi_user_command():
        script = (
            "$ErrorActionPreference='Stop';"
            "$c=[ADSI]('WinNT://'+$env:COMPUTERNAME);"
            "@($c.Children|Where-Object{$_.SchemaClassName -eq 'User'}|"
            "ForEach-Object{$f=[int]$_.UserFlags[0];"
            "$s=New-Object System.Security.Principal.SecurityIdentifier("
            "$_.objectSid[0],0);[pscustomobject]@{"
            "Name=[string]$_.Name[0];FullName='';"
            "Disabled=[bool]($f -band 2);Lockout=[bool]($f -band 16);"
            "PasswordExpires=$null;SID=$s.Value;LastLogon=$null}})"
            "|ConvertTo-Json -Compress -Depth 3"
        )
        return (
            'powershell.exe -NoLogo -NoProfile -NonInteractive '
            '-ExecutionPolicy Bypass -Command "& {' + script + '}"'
        )

    @classmethod
    def _normalize_windows_user_records(cls, value):
        if isinstance(value, dict):
            rows = [value]
        elif isinstance(value, list):
            rows = value
        else:
            return []

        normalized = []
        seen = set()
        for row in rows:
            if not isinstance(row, dict):
                continue

            name = cls._dict_get_ci(row, "Name")
            sid = cls._dict_get_ci(row, "SID")
            if isinstance(sid, dict):
                sid = cls._dict_get_ci(sid, "Value")

            name = str(name or "").strip()
            sid = str(sid or "").strip()
            if not name and not sid:
                continue

            fingerprint = (name.casefold(), sid.casefold())
            if fingerprint in seen:
                continue
            seen.add(fingerprint)

            normalized.append({
                "Name": name,
                "FullName": cls._dict_get_ci(row, "FullName"),
                "Disabled": cls._dict_get_ci(row, "Disabled"),
                "Lockout": cls._dict_get_ci(row, "Lockout"),
                "PasswordExpires": cls._dict_get_ci(row, "PasswordExpires"),
                "SID": sid,
                "LastLogon": cls._dict_get_ci(row, "LastLogon"),
            })

        return normalized

    def _run_windows_wmi_section(self, session, host, hostid, name, timeout, limit):
        namespace, query = WINDOWS_WMI[name]
        key = f'wmi.getall[{namespace},"{query}"]'
        self._section(name)

        try:
            result = self._execute_key(
                session, host, hostid, key,
                timeout=max(timeout, 60),
                prefer_existing=True,
                item_timeout=min(max(timeout, 60), 600)
            )
        except Exception as error:
            print(error)
            return

        data = self._json(result)
        if not isinstance(data, list):
            self._print_text(
                result,
                limit,
                full_command=f"enum {name} limit=all"
            )
            return

        self._windows_cache[name] = data

        for index, item in enumerate(data if limit is None else data[:limit]):
            if index:
                print(SEP)
            if isinstance(item, dict):
                for level, message, evidence in self._assess_windows_record(name, item):
                    tag = self._add_finding(level, name, message, evidence)
                    print(f"{tag} {message}")
                for key_name, value in item.items():
                    if value in (None, "", [], {}):
                        continue
                    if isinstance(value, list):
                        value = ", ".join(map(str, value))
                    print(f"{key_name:24}: {value}")
            else:
                print(item)

        if limit is not None and len(data) > limit:
            print(
                f"... truncated: {len(data) - limit} more item(s) "
                f"(all: enum {name} limit=all)"
            )

    def _run_windows_hotfix(self, session, host, hostid, mode, options):
        """Collect Windows patch data from registry, CBS and DISM.

        Registry values provide the reliable build/UBR patch level. In full
        mode DISM is used for the detailed installed-package list. QFE WMI is
        deliberately not used because it can block indefinitely on otherwise
        healthy Windows hosts.
        """
        self._section("HOTFIX")

        current_version = (
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        )
        fields = (
            ("ProductName", "Product"),
            ("DisplayVersion", "Display version"),
            ("ReleaseId", "Release ID"),
            ("CurrentBuildNumber", "Build"),
            ("UBR", "Update build revision"),
            ("BuildLabEx", "Build lab"),
        )

        values = {}
        for value_name, label in fields:
            value = self._windows_registry_data(
                session=session,
                host=host,
                hostid=hostid,
                path=current_version,
                value_name=value_name,
                timeout=min(max(options["timeout"], 30), 120),
            )
            if value not in (None, ""):
                values[value_name] = str(value).strip()
                print(f"{label:24}: {values[value_name]}")

        build = values.get("CurrentBuildNumber")
        ubr = values.get("UBR")
        if build and ubr:
            print(f"{'OS build':24}: {build}.{ubr}")

        cbs_path = (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion"
            r"\Component Based Servicing\Packages"
        )

        package_names = []
        registry_error = None
        try:
            raw_packages = self._windows_registry_get(
                session=session,
                host=host,
                hostid=hostid,
                path=cbs_path,
                mode="keys",
                timeout=max(options["timeout"], 120),
                item_timeout=min(max(options["timeout"], 120), 600),
            )
            package_names = self._extract_registry_subkeys(raw_packages)
        except Exception as error:
            registry_error = str(error)

        kb_ids = self._extract_kb_ids(package_names)
        relevant_packages = [
            str(name) for name in package_names
            if re.search(
                r"(rollupfix|package_for_kb|security|servicingstack|cumulative)",
                str(name),
                re.I,
            )
        ]

        source = None
        details = []

        if kb_ids:
            source = "CBS registry"
            details = kb_ids
        elif relevant_packages:
            source = "CBS registry"
            details = relevant_packages

        dism_error = None
        if not details and mode == "full":
            command = (
                'dism.exe /English /Online /Get-Packages /Format:Table '
                '2>&1 | findstr.exe /I '
                '/C:"Package_for_KB" /C:"RollupFix" '
                '/C:"ServicingStack" /C:"Security"'
            )
            try:
                dism_output = self._execute_windows_command(
                    session=session,
                    host=host,
                    hostid=hostid,
                    command=command,
                    timeout=max(options["timeout"], 300),
                    item_timeout=min(max(options["timeout"], 300), 600),
                )
                dism_lines = [
                    line.strip()
                    for line in str(dism_output).splitlines()
                    if line.strip()
                ]
                dism_kbs = self._extract_kb_ids(dism_lines)
                if dism_kbs:
                    source = "DISM installed packages"
                    details = dism_kbs
                else:
                    details = [
                        line for line in dism_lines
                        if re.search(
                            r"(package_for_|rollupfix|servicingstack|security)",
                            line,
                            re.I,
                        )
                    ]
                    if details:
                        source = "DISM installed packages"
            except Exception as error:
                dism_error = str(error)

        if details:
            print()
            print(f"Detailed source          : {source}")
            label = "KB identifiers" if all(
                re.fullmatch(r"KB\d{5,8}", item, re.I)
                for item in details
            ) else "Relevant packages"
            print(f"{label:24}: {len(details)}")
            for item in details if options["limit"] is None else details[:options["limit"]]:
                print(item)
            if options["limit"] is not None and len(details) > options["limit"]:
                print(
                    f"... truncated: {len(details) - options['limit']} more item(s) "
                    "(all: enum hotfix mode=full limit=all)"
                )
            return

        print()
        print("Detailed installed-update list is unavailable.")
        print("The patch level above is still valid and was read from the registry.")
        if mode != "full":
            print("Full details: enum hotfix mode=full timeout=300 limit=all")
        elif dism_error:
            print(f"DISM reason: {dism_error}")
        elif registry_error:
            print(f"CBS registry reason: {registry_error}")
        else:
            print("No KB identifiers were present in CBS/DISM package names.")

    @staticmethod
    def _extract_kb_ids(values):
        return sorted(
            {
                match.upper()
                for value in values or []
                for match in re.findall(r"KB\d{5,8}", str(value), re.I)
            },
            key=lambda value: int(re.sub(r"\D", "", value) or 0),
            reverse=True,
        )

    def _windows_registry_data(
        self, session, host, hostid, path, value_name, timeout=60
    ):
        escaped_path = str(path).replace('"', '\\"')
        escaped_value = str(value_name).replace('"', '\\"')
        key = f'registry.data["{escaped_path}","{escaped_value}"]'
        try:
            return self._execute_key(
                session=session,
                host=host,
                hostid=hostid,
                key=key,
                timeout=timeout,
                prefer_existing=True,
                item_timeout=min(max(timeout, 30), 600),
            )
        except Exception:
            return None

    def _windows_registry_get(
        self, session, host, hostid, path, mode="values",
        name_regexp=None, timeout=120, item_timeout=120
    ):
        escaped_path = str(path).replace('"', '\\"')
        if name_regexp is None:
            key = f'registry.get["{escaped_path}",{mode}]'
        else:
            escaped_regex = str(name_regexp).replace('"', '\\"')
            key = (
                f'registry.get["{escaped_path}",{mode},'
                f'"{escaped_regex}"]'
            )
        result = self._execute_key(
            session=session,
            host=host,
            hostid=hostid,
            key=key,
            timeout=timeout,
            prefer_existing=True,
            item_timeout=min(max(item_timeout, 30), 600),
        )
        parsed = self._json(result)
        return parsed if parsed is not None else result

    @classmethod
    def _extract_registry_subkeys(cls, value):
        names = []

        def walk(node):
            if isinstance(node, dict):
                for key, item in node.items():
                    key_cf = str(key).casefold()
                    if key_cf in {
                        "lastsubkey", "subkey", "keyname", "name"
                    } and isinstance(item, (str, int)):
                        text = str(item).strip()
                        if text:
                            names.append(text)
                    walk(item)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(value)
        return list(dict.fromkeys(names))

    def _get_windows_groups(self, session, host, hostid, timeout):
        cached = self._windows_cache.get("groups")
        if isinstance(cached, list):
            return cached

        namespace, query = WINDOWS_WMI["groups"]
        key = f'wmi.getall[{namespace},"{query}"]'
        result = self._execute_key(
            session=session,
            host=host,
            hostid=hostid,
            key=key,
            timeout=max(timeout, 90),
            prefer_existing=True,
            item_timeout=min(max(timeout, 60), 600),
        )
        groups = self._json(result)
        if isinstance(groups, list):
            self._windows_cache["groups"] = groups
            return groups
        return []

    def _execute_windows_command(
        self,
        session,
        host,
        hostid,
        command,
        timeout=120,
        item_timeout=None,
    ):
        """Run a read-only Windows command and return its captured output."""
        if item_timeout is None:
            item_timeout = min(max(int(timeout), 30), 600)

        value = self._execute_key(
            session=session,
            host=host,
            hostid=hostid,
            key=self._build_system_run_key(command),
            timeout=max(int(timeout), 30),
            prefer_existing=False,
            item_timeout=item_timeout,
        )
        return str(value or "").replace("\r\n", "\n").strip()

    @staticmethod
    def _parse_net_localgroup_output(text):
        """Parse locale-independent member rows from `net localgroup` output."""
        lines = [line.rstrip() for line in str(text or "").splitlines()]
        lower_text = "\n".join(lines).casefold()

        error_markers = (
            "system error", "the syntax of this command is", "access is denied",
            "ошибка системы", "синтаксис этой команды", "отказано в доступе",
            "der systemfehler", "zugriff verweigert", "erreur système",
            "accès refusé", "error de sistema", "acceso denegado",
        )
        if any(marker in lower_text for marker in error_markers):
            tail = " | ".join(line.strip() for line in lines[-5:] if line.strip())
            raise RuntimeError(tail or "net localgroup failed")

        separator = None
        for index, line in enumerate(lines):
            if re.fullmatch(r"\s*-{5,}\s*", line):
                separator = index
                break

        if separator is None:
            if not any(line.strip() for line in lines):
                return []
            tail = " | ".join(line.strip() for line in lines[-5:] if line.strip())
            raise RuntimeError(tail or "Unexpected net localgroup output")

        completion_markers = (
            "the command completed successfully",
            "команда выполнена успешно",
            "der befehl wurde erfolgreich ausgeführt",
            "la commande s'est terminée correctement",
            "el comando se completó correctamente",
            "il comando è stato completato correttamente",
            "opdracht voltooid",
            "polecenie zostało wykonane pomyślnie",
        )

        members = []
        for line in lines[separator + 1:]:
            value = line.strip()
            if not value:
                continue
            value_cf = value.casefold()
            if any(marker in value_cf for marker in completion_markers):
                break
            if re.fullmatch(r"-{5,}", value):
                continue
            members.append(value)

        return members

    def _resolve_windows_group_name_by_sid(
        self, session, host, hostid, sid, timeout, groups=None
    ):
        for group in groups or []:
            if str(self._dict_get_ci(group, "SID") or "") == str(sid):
                name = self._dict_get_ci(group, "Name")
                if name:
                    return str(name)

        # SID translation works across localized Windows installations and
        # avoids the expensive WMI group-association provider.
        script = (
            "$s=[System.Security.Principal.SecurityIdentifier]"
            f"'{sid}';$s.Translate([System.Security.Principal.NTAccount]).Value"
        )
        command = (
            'powershell.exe -NoLogo -NoProfile -NonInteractive '
            f'-Command "{script}" 2>&1'
        )
        output = self._execute_windows_command(
            session=session,
            host=host,
            hostid=hostid,
            command=command,
            timeout=max(timeout, 90),
            item_timeout=min(max(timeout, 90), 600),
        )
        candidates = [line.strip() for line in output.splitlines() if line.strip()]
        if not candidates:
            return None
        account = candidates[-1]
        return account.rsplit("\\", 1)[-1].strip() or None

    def _enumerate_windows_group_command(
        self, session, host, hostid, group, timeout, local_group_names=None
    ):
        group_name = self._dict_get_ci(group, "Name")
        group_sid = self._dict_get_ci(group, "SID")
        if not group_name:
            return []

        cache_key = "group_members:" + str(
            group_sid or group_name
        ).casefold()
        cached = self._windows_cache.get(cache_key)
        if isinstance(cached, list):
            return cached

        safe_name = str(group_name).replace('"', '')
        output = self._execute_windows_command(
            session=session,
            host=host,
            hostid=hostid,
            command=f'net.exe localgroup "{safe_name}" 2>&1',
            timeout=max(timeout, 90),
            item_timeout=min(max(timeout, 90), 600),
        )
        names = self._parse_net_localgroup_output(output)
        known_groups = {
            str(name).casefold() for name in (local_group_names or []) if name
        }

        normalized = []
        for account in names:
            if "\\" in account:
                domain, name = account.rsplit("\\", 1)
            else:
                domain, name = host, account
            account_type = "Group" if name.casefold() in known_groups else "Account"
            normalized.append({
                "Group": str(group_name),
                "GroupSID": str(group_sid or "-"),
                "Type": account_type,
                "Domain": domain or host,
                "Name": name,
                "SID": "-",
            })
        self._windows_cache[cache_key] = normalized
        return normalized

    def _run_windows_members(
        self, session, host, hostid, timeout, limit, raw=False, mode="limited"
    ):
        self._section("MEMBERS")

        if mode != "full":
            print("Group membership enumeration requires system.run on this host.")
            print("Heavy WMI group-association queries are intentionally skipped because they can time out.")
            print("Try: enum members mode=full timeout=180 limit=all")
            return

        try:
            groups = self._get_windows_groups(
                session, host, hostid, timeout
            )
        except Exception as error:
            groups = []
            groups_error = str(error)
        else:
            groups_error = None

        privileged = (
            ("S-1-5-32-544", "Administrators"),
            ("S-1-5-32-547", "Power Users"),
            ("S-1-5-32-551", "Backup Operators"),
            ("S-1-5-32-555", "Remote Desktop Users"),
            ("S-1-5-32-578", "Hyper-V Administrators"),
            ("S-1-5-32-580", "Remote Management Users"),
        )

        if raw:
            selected = groups
        else:
            selected = []
            for sid, fallback_name in privileged:
                group = next(
                    (
                        item for item in groups
                        if str(self._dict_get_ci(item, "SID") or "") == sid
                    ),
                    None,
                )
                if group is None:
                    try:
                        resolved_name = self._resolve_windows_group_name_by_sid(
                            session, host, hostid, sid, timeout, groups
                        )
                    except Exception:
                        resolved_name = None
                    if resolved_name:
                        group = {"Name": resolved_name, "SID": sid}
                    elif fallback_name:
                        # Keep the group visible as unavailable rather than
                        # silently dropping a privileged SID from the report.
                        group = {"Name": fallback_name, "SID": sid}
                selected.append(group)

        local_group_names = [
            self._dict_get_ci(group, "Name")
            for group in groups
            if isinstance(group, dict)
        ]

        all_members = []
        failures = []
        for group in selected:
            group_name = self._dict_get_ci(group, "Name") or "<unknown>"
            try:
                members = self._enumerate_windows_group_command(
                    session, host, hostid, group, timeout, local_group_names
                )
                all_members.extend(members)
            except Exception as error:
                failures.append(f"{group_name}: {error}")

        if not raw:
            print(
                "Scope            : privileged local groups "
                "(all groups: enum members mode=full raw=true limit=all)"
            )
        print(f"Collection       : net localgroup via system.run")
        print(f"Groups checked   : {len(selected)}")
        print(f"Members found    : {len(all_members)}")
        if failures:
            print(f"Groups unavailable: {len(failures)}")
        if groups_error:
            print(f"Group inventory warning: {groups_error}")
        print()

        print(f"{'Risk':11} {'Group':28} {'Type':16} {'Domain':22} Name")
        print(SEP)

        shown = 0
        for member in all_members:
            if limit is not None and shown >= limit:
                break
            sid = str(member.get("GroupSID") or "")
            level = "HIGH" if sid == "S-1-5-32-544" else "MEDIUM"
            message = (
                "Account belongs to the local Administrators group"
                if sid == "S-1-5-32-544"
                else "Account belongs to a privileged local group"
            )
            evidence = f"{member['Group']}: {member['Domain']}\\{member['Name']}"
            tag = self._add_finding(
                level, "LOCAL GROUP MEMBERSHIP", message, evidence
            )
            print(
                f"{tag:11} {member['Group'][:28]:28} "
                f"{member['Type'][:16]:16} {member['Domain'][:22]:22} "
                f"{member['Name']}"
            )
            shown += 1

        if not all_members:
            print("No members were returned for the selected groups.")
        elif limit is not None and len(all_members) > limit:
            command = (
                "enum members mode=full raw=true limit=all"
                if raw else "enum members mode=full limit=all"
            )
            print(
                f"... truncated: {len(all_members) - limit} more member(s) "
                f"(all: {command})"
            )

        if failures:
            print()
            for failure in failures[:10]:
                print(f"Unavailable: {failure}")
            if len(failures) > 10:
                print(f"... {len(failures) - 10} more unavailable group(s)")

    def _run_windows_antivirus(
        self, session, host, hostid, timeout, limit
    ):
        self._section("ANTIVIRUS")

        products = []
        errors = []
        queries = (
            (
                r"root\SecurityCenter2",
                "SELECT displayName,pathToSignedProductExe,"
                "pathToSignedReportingExe,productState,timestamp "
                "FROM AntiVirusProduct",
            ),
            (
                r"root\SecurityCenter",
                "SELECT displayName,pathToSignedProductExe,"
                "productUptoDate,onAccessScanningEnabled "
                "FROM AntiVirusProduct",
            ),
        )

        for namespace, query in queries:
            key = f'wmi.getall[{namespace},"{query}"]'
            try:
                result = self._execute_key(
                    session=session,
                    host=host,
                    hostid=hostid,
                    key=key,
                    timeout=min(max(timeout, 45), 120),
                    prefer_existing=True,
                    item_timeout=min(max(timeout, 45), 120),
                )
                data = self._json(result)
                if isinstance(data, list) and data:
                    products.extend(data)
                    break
            except Exception as error:
                errors.append(str(error))

        if products:
            self._windows_cache["antivirus"] = products
            for index, product in enumerate(products if limit is None else products[:limit]):
                if index:
                    print(SEP)
                name = self._dict_get_ci(product, "displayName") or "Antivirus product"
                print(f"Product                 : {name}")
                for field in (
                    "productState", "productUptoDate",
                    "onAccessScanningEnabled", "timestamp",
                    "pathToSignedProductExe", "pathToSignedReportingExe",
                ):
                    value = self._dict_get_ci(product, field)
                    if value not in (None, "", [], {}):
                        print(f"{field:24}: {value}")
            if limit is not None and len(products) > limit:
                print(
                    f"... truncated: {len(products) - limit} more product(s) "
                    "(all: enum antivirus limit=all)"
                )
            return

        # Windows Server often has no SecurityCenter namespace. Detect active
        # endpoint products from the already collected process list or a
        # compact WMI query instead of reporting a false failure.
        processes = self._windows_cache.get("process")
        if not isinstance(processes, list):
            process_names = (
                "avp.exe", "avpsus.exe", "MsMpEng.exe", "MsSense.exe",
                "SenseIR.exe", "CSFalconService.exe", "SophosHealth.exe",
                "SophosFS.exe", "ekrn.exe", "mcshield.exe",
                "SentinelAgent.exe", "SentinelServiceHost.exe", "WRSA.exe",
            )
            where = " OR ".join(
                f"Name='{name}'" for name in process_names
            )
            query = (
                "SELECT Name,ExecutablePath FROM Win32_Process WHERE " + where
            )
            key = f'wmi.getall[root\\cimv2,"{query}"]'
            try:
                result = self._execute_key(
                    session=session,
                    host=host,
                    hostid=hostid,
                    key=key,
                    timeout=min(max(timeout, 45), 120),
                    prefer_existing=True,
                    item_timeout=min(max(timeout, 45), 120),
                )
                processes = self._json(result)
            except Exception as error:
                errors.append(str(error))
                processes = []

        signatures = {
            "avp.exe": "Kaspersky Endpoint Security",
            "avpsus.exe": "Kaspersky Endpoint Security",
            "msmpeng.exe": "Microsoft Defender Antivirus",
            "mssense.exe": "Microsoft Defender for Endpoint",
            "senseir.exe": "Microsoft Defender for Endpoint",
            "csfalconservice.exe": "CrowdStrike Falcon",
            "sophoshealth.exe": "Sophos Endpoint",
            "sophosfs.exe": "Sophos Endpoint",
            "ekrn.exe": "ESET Endpoint Security",
            "mcshield.exe": "McAfee Endpoint Security",
            "sentinelagent.exe": "SentinelOne",
            "sentinelservicehost.exe": "SentinelOne",
            "wrsa.exe": "Webroot SecureAnywhere",
        }

        detected = {}
        for process in processes or []:
            if not isinstance(process, dict):
                continue
            process_name = str(self._dict_get_ci(process, "Name") or "")
            product = signatures.get(process_name.casefold())
            if product:
                detected.setdefault(product, []).append(process_name)

        if detected:
            print("Source                  : running process detection")
            for product, process_names in sorted(detected.items()):
                print(SEP)
                print(f"Product                 : {product}")
                print(f"Processes               : {', '.join(sorted(set(process_names)))}")
            return

        tag = self._add_finding(
            "MEDIUM",
            "ANTIVIRUS",
            "No antivirus or EDR product could be confirmed",
            "; ".join(errors[-3:]) or "No SecurityCenter records or known processes",
        )
        print(f"{tag} No antivirus or EDR product could be confirmed.")
        if errors:
            print("SecurityCenter is unavailable or returned no data.")

    def _run_windows_full_sections(self, session, host, hostid, requested, options):
        commands = {
            "identity": "whoami /user",
            "token_groups": "whoami /groups",
            "privileges": "whoami /priv",
            "services": "sc query state= all",
            "tasks": "schtasks /query /fo LIST /v",
            "connections": "netstat -ano",
            "firewall": "netsh advfirewall show allprofiles",
            "shares": "net share",
            "environment": "set",
        }

        include_local_admins = requested in {
            "all", "security", "users", "local_admins"
        }

        selected = commands
        if requested not in {"all", "summary", "security"}:
            mapping = {
                "services": ["services"],
                "network": ["connections", "firewall", "shares"],
                "users": ["identity", "token_groups", "privileges"],
                "identity": ["identity", "token_groups"],
                "privileges": ["privileges"],
                "local_admins": [],
                "startup": ["tasks", "services"],
            }
            names = mapping.get(requested, [])
            selected = {name: commands[name] for name in names}
        elif requested == "summary":
            selected = {
                name: commands[name]
                for name in (
                    "identity", "token_groups", "privileges",
                    "connections", "firewall"
                )
            }

        if requested in {"all", "summary", "security"}:
            full_command = "enum mode=full limit=all"
        else:
            full_command = f"enum {requested} mode=full limit=all"

        if include_local_admins:
            self._run_windows_local_admins(
                session=session,
                host=host,
                hostid=hostid,
                timeout=options["timeout"],
                limit=options["limit"],
                mode="full",
            )

        for title, command in selected.items():
            self._run_readonly_command(
                session=session,
                host=host,
                hostid=hostid,
                os_type="windows",
                title=title,
                command=command,
                timeout=options["timeout"],
                limit=options["limit"],
                full_command=full_command
            )

    def _run_windows_local_admins(
        self,
        session,
        host,
        hostid,
        timeout,
        limit,
        mode="limited",
    ):
        """Enumerate the built-in Administrators group without WMI associations."""
        self._section("LOCAL_ADMINS")

        if mode != "full":
            print("Local Administrators enumeration requires system.run on this host.")
            print("Try: enum local_admins mode=full timeout=180 limit=all")
            return

        try:
            groups = self._get_windows_groups(
                session, host, hostid, timeout
            )
        except Exception:
            groups = []

        group = next(
            (
                item for item in groups
                if str(self._dict_get_ci(item, "SID") or "") == "S-1-5-32-544"
            ),
            None,
        )

        if group is None:
            try:
                name = self._resolve_windows_group_name_by_sid(
                    session=session,
                    host=host,
                    hostid=hostid,
                    sid="S-1-5-32-544",
                    timeout=timeout,
                    groups=groups,
                )
            except Exception as error:
                print(f"Unable to resolve built-in Administrators group: {error}")
                return
            if not name:
                print("Built-in Administrators group (SID S-1-5-32-544) not found.")
                return
            group = {"Name": name, "SID": "S-1-5-32-544"}

        local_group_names = [
            self._dict_get_ci(item, "Name")
            for item in groups
            if isinstance(item, dict)
        ]
        try:
            members = self._enumerate_windows_group_command(
                session, host, hostid, group, timeout, local_group_names
            )
        except Exception as error:
            print(f"Unable to enumerate local Administrators: {error}")
            return

        group_name = self._dict_get_ci(group, "Name") or "Administrators"
        print(f"Group            : BUILTIN\\{group_name}")
        print("SID              : S-1-5-32-544")
        print("Collection       : net localgroup via system.run")
        print(f"Members          : {len(members)}")
        print()
        print(f"{'Risk':11} {'Type':18} {'Domain':28} Name")
        print(SEP)

        for member in members if limit is None else members[:limit]:
            message = "Account belongs to the local Administrators group"
            evidence = f"{member['Domain']}\\{member['Name']}"
            tag = self._add_finding(
                "HIGH", "LOCAL ADMINS", message, evidence
            )
            print(
                f"{tag:11} {member['Type'][:18]:18} "
                f"{member['Domain'][:28]:28} {member['Name']}"
            )

        if not members:
            print("No members were returned.")
        elif limit is not None and len(members) > limit:
            print(
                f"... truncated: {len(members) - limit} more member(s) "
                "(all: enum local_admins mode=full limit=all)"
            )

    @staticmethod
    def _dict_get_ci(mapping, key):
        if not isinstance(mapping, dict):
            return None
        target = str(key).casefold()
        for name, value in mapping.items():
            if str(name).casefold() == target:
                return value
        return None

    @staticmethod
    def _escape_wmi_reference(value):
        return str(value or "").replace("\\", "\\\\").replace('"', '\\"')

    @staticmethod
    def _parse_wmi_component(value):
        text = str(value or "")
        if not text:
            return None

        class_name = text.split(".", 1)[0]
        domain_match = re.search(r'Domain="([^"]*)"', text, re.IGNORECASE)
        name_match = re.search(r'Name="([^"]*)"', text, re.IGNORECASE)

        if not name_match:
            return None

        if "group" in class_name.casefold():
            member_type = "Group"
        elif "user" in class_name.casefold():
            member_type = "User"
        else:
            member_type = class_name or "Account"

        return {
            "type": member_type,
            "domain": domain_match.group(1) if domain_match else "",
            "name": name_match.group(1),
        }

