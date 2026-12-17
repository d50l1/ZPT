import json
import re
import sys
from plugins.system_enum_parts.shared import ANSI_RESET, LINE, SEVERITY_COLORS, SEVERITY_ORDER

class EnumRenderMixin:
    @staticmethod
    def _print_banner(host, os_type, audit_mode, run_allowed, run_message):
        print()
        print(LINE)
        print(f"SYSTEM AUDIT: {host}")
        print(LINE)
        print(f"Operating system : {os_type}")
        print(f"Audit mode       : {audit_mode}")
        print(f"system.run       : {'AVAILABLE' if run_allowed else 'UNAVAILABLE'}")
        if run_message:
            print(f"Details          : {run_message}")

    @staticmethod
    def _section(name):
        print()
        print(LINE)
        print(name.upper())
        print(LINE)

    @staticmethod
    def _print_text(value, limit, full_command=None):
        if value is None:
            print("<no data>")
            return

        text = str(value).replace("\r\n", "\n").rstrip()
        if not text:
            print("<empty>")
            return

        lines = text.splitlines()
        shown = lines if limit is None else lines[:limit]
        print("\n".join(shown))
        if limit is not None and len(lines) > limit:
            message = f"... truncated: {len(lines) - limit} more line(s)"
            if full_command:
                message += f" (all: {full_command})"
            print(message)

    @staticmethod
    def _json(value):
        if isinstance(value, (dict, list)):
            return value
        try:
            return json.loads(value)
        except Exception:
            return None

    @staticmethod
    def _number(value, default=0):
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _format_bytes(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return "-"

        units = ("B", "KB", "MB", "GB", "TB")
        index = 0
        while abs(number) >= 1024 and index < len(units) - 1:
            number /= 1024.0
            index += 1

        if index == 0:
            return f"{int(number)} {units[index]}"
        return f"{number:.1f} {units[index]}"

    @staticmethod
    def _format_uptime(value):
        try:
            seconds = int(float(value))
        except (TypeError, ValueError):
            return str(value)

        days, seconds = divmod(seconds, 86400)
        hours, seconds = divmod(seconds, 3600)
        minutes, seconds = divmod(seconds, 60)
        return f"{days}d {hours:02d}:{minutes:02d}:{seconds:02d}"

    @staticmethod
    def _as_bool(value):
        if isinstance(value, bool):
            return value
        return str(value).strip().casefold() in {"1", "true", "yes", "enabled"}

    @staticmethod
    def _color_enabled():
        return bool(getattr(sys.stdout, "isatty", lambda: False)())

    def _severity_tag(self, level):
        level = str(level).upper()
        tag = f"[{level}]"
        if not self._color_enabled():
            return tag
        color = SEVERITY_COLORS.get(level, "")
        return f"{color}{tag}{ANSI_RESET}" if color else tag

    def _severity_cell(self, level, width=11):
        if not level:
            return "-".ljust(width)
        level = str(level).upper()
        plain = f"[{level}]".ljust(width)
        if not self._color_enabled():
            return plain
        color = SEVERITY_COLORS.get(level, "")
        return f"{color}{plain}{ANSI_RESET}" if color else plain

    def _add_finding(self, level, category, message, evidence=None):
        level = str(level).upper()
        category = str(category).upper()
        message = str(message).strip()
        evidence = str(evidence).strip() if evidence else ""
        key = (level, category, message, evidence)

        if key in getattr(self, "_finding_keys", set()):
            return self._severity_tag(level)
        if len(getattr(self, "_findings", [])) >= 250:
            return self._severity_tag(level)

        self._finding_keys.add(key)
        self._findings.append({
            "level": level,
            "category": category,
            "message": message,
            "evidence": evidence,
        })
        return self._severity_tag(level)

    def _print_findings_summary(self):
        findings = getattr(self, "_findings", [])
        self._section("POTENTIAL SECURITY FINDINGS")

        if not findings:
            print(
                f"{self._severity_tag('INFO')} No obvious high-risk "
                "configuration was detected by the available checks."
            )
            print("This is not proof that the host is secure.")
            return

        findings = sorted(
            findings,
            key=lambda item: (
                SEVERITY_ORDER.get(item["level"], 99),
                item["category"],
                item["message"],
            )
        )
        counts = {}
        for item in findings:
            counts[item["level"]] = counts.get(item["level"], 0) + 1

        print(
            "Findings         : "
            + ", ".join(
                f"{level}: {counts[level]}"
                for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                if counts.get(level)
            )
        )
        print()

        for item in findings:
            print(
                f"{self._severity_tag(item['level'])} "
                f"{item['category']}: {item['message']}"
            )
            if item["evidence"]:
                print(f"  Evidence: {item['evidence']}")

    def _assess_windows_record(self, section, item):
        if not isinstance(item, dict):
            return []

        marks = []
        section = str(section).casefold()

        if section == "users":
            name = str(self._dict_get_ci(item, "Name") or "")
            sid = str(self._dict_get_ci(item, "SID") or "")
            disabled_raw = self._dict_get_ci(item, "Disabled")
            password_expires_raw = self._dict_get_ci(item, "PasswordExpires")
            disabled_known = disabled_raw not in (None, "")
            password_expires_known = password_expires_raw not in (None, "")
            disabled = self._as_bool(disabled_raw)
            password_expires = self._as_bool(password_expires_raw)

            if disabled_known and not disabled and sid.endswith("-500"):
                marks.append((
                    "HIGH",
                    "Built-in Administrator account is enabled",
                    f"{name} ({sid})",
                ))
            elif disabled_known and not disabled and name.casefold() in {"guest", "гость"}:
                marks.append((
                    "HIGH",
                    "Guest account appears to be enabled",
                    f"{name} ({sid})",
                ))

            if (
                disabled_known
                and not disabled
                and password_expires_known
                and not password_expires
            ):
                marks.append((
                    "MEDIUM",
                    "Enabled local account has a non-expiring password",
                    name or sid,
                ))

        elif section in {"startup", "process"}:
            command = str(
                self._dict_get_ci(item, "Command")
                or self._dict_get_ci(item, "CommandLine")
                or self._dict_get_ci(item, "ExecutablePath")
                or ""
            )
            lower = command.casefold()
            if any(
                token in lower
                for token in ("-encodedcommand", " -enc ", "frombase64string")
            ):
                marks.append((
                    "HIGH",
                    "Encoded PowerShell or Base64 execution was observed",
                    command[:240],
                ))
            elif any(
                token in lower
                for token in ("\\temp\\", "%temp%", "\\appdata\\", "\\downloads\\")
            ):
                marks.append((
                    "MEDIUM",
                    "Executable or startup command runs from a user-writable location",
                    command[:240],
                ))

        return marks

    def _assess_command_output(self, os_type, title, text):
        title_cf = str(title).casefold()

        if os_type == "linux":
            if title_cf == "sudo":
                for line in str(text).splitlines():
                    if "nopasswd:" not in line.casefold():
                        continue
                    unrestricted = re.search(
                        r"NOPASSWD:\s*(ALL|\(ALL(?::ALL)?\)\s*ALL)",
                        line,
                        re.I,
                    )
                    self._add_finding(
                        "CRITICAL" if unrestricted else "HIGH",
                        "SUDO",
                        "Passwordless sudo permission was found",
                        line.strip(),
                    )

            elif title_cf == "suid":
                safe_prefixes = (
                    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
                    "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
                )
                for line in str(text).splitlines():
                    match = re.match(r"^(\d+)\s+(\S+)\s+(.+)$", line.strip())
                    if not match:
                        continue
                    mode, owner, path = match.groups()
                    if not path.startswith(safe_prefixes):
                        self._add_finding(
                            "HIGH",
                            "SUID/SGID",
                            "Privileged executable exists outside standard system paths",
                            f"{mode} {owner} {path}",
                        )

            elif title_cf == "capabilities":
                dangerous = (
                    "cap_setuid", "cap_setgid", "cap_sys_admin",
                    "cap_dac_override", "cap_dac_read_search",
                    "cap_sys_ptrace", "cap_sys_module", "cap_sys_rawio",
                )
                for line in str(text).splitlines():
                    if any(cap in line.casefold() for cap in dangerous):
                        self._add_finding(
                            "CRITICAL" if "cap_sys_admin" in line.casefold() else "HIGH",
                            "CAPABILITIES",
                            "Executable has a high-impact Linux capability",
                            line.strip(),
                        )

            elif title_cf == "cron":
                for line in str(text).splitlines():
                    match = re.match(r"^(\d{3,4})\s+(\S+)\s+(.+)$", line.strip())
                    if not match:
                        continue
                    mode_text, owner, path = match.groups()
                    try:
                        mode = int(mode_text[-3:], 8)
                    except ValueError:
                        continue
                    if mode & 0o022:
                        self._add_finding(
                            "HIGH",
                            "CRON",
                            "Cron file is writable by group or other users",
                            f"{mode_text} {owner} {path}",
                        )

            elif title_cf == "permissions":
                for line in str(text).splitlines():
                    if line.strip():
                        self._add_finding(
                            "HIGH",
                            "FILE PERMISSIONS",
                            "World-writable file exists in a sensitive system path",
                            line.strip(),
                        )

            elif title_cf == "containers":
                for line in str(text).splitlines():
                    if "docker.sock" in line.casefold():
                        self._add_finding(
                            "HIGH",
                            "CONTAINERS",
                            "Docker socket is present and may provide host-level control",
                            line.strip(),
                        )

        else:
            if title_cf in {"identity", "privileges"}:
                dangerous_privileges = {
                    "secreatetokenprivilege": "CRITICAL",
                    "setcbprivilege": "CRITICAL",
                    "seassignprimarytokenprivilege": "HIGH",
                    "seimpersonateprivilege": "HIGH",
                    "sedebugprivilege": "HIGH",
                    "sebackupprivilege": "HIGH",
                    "serestoreprivilege": "HIGH",
                    "setakeownershipprivilege": "HIGH",
                    "seloaddriverprivilege": "HIGH",
                }
                for line in str(text).splitlines():
                    line_cf = line.casefold()
                    if "enabled" not in line_cf:
                        continue
                    for privilege, level in dangerous_privileges.items():
                        if privilege in line_cf:
                            self._add_finding(
                                level,
                                "WINDOWS PRIVILEGES",
                                "High-impact Windows token privilege is enabled",
                                line.strip(),
                            )

            elif title_cf == "firewall":
                for line in str(text).splitlines():
                    if re.search(
                        r"\bState\s+(OFF|Disable|Disabled)\b",
                        line,
                        re.I,
                    ):
                        self._add_finding(
                            "HIGH",
                            "WINDOWS FIREWALL",
                            "A Windows Firewall profile appears to be disabled",
                            line.strip(),
                        )

            elif title_cf in {"tasks", "connections"}:
                for line in str(text).splitlines():
                    line_cf = line.casefold()
                    if any(
                        token in line_cf
                        for token in (
                            "-encodedcommand", "frombase64string",
                            "\\temp\\", "\\appdata\\",
                        )
                    ):
                        self._add_finding(
                            "HIGH" if "encoded" in line_cf or "base64" in line_cf else "MEDIUM",
                            "WINDOWS EXECUTION",
                            "Potentially risky command or user-writable execution path was observed",
                            line.strip()[:240],
                        )

    @staticmethod
    def _redact_sensitive_output(title, text):
        if str(title).casefold() != "environment":
            return str(text)

        sensitive = re.compile(
            r"(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential)",
            re.I,
        )
        redacted = []
        for line in str(text).splitlines():
            if "=" in line:
                name, _ = line.split("=", 1)
                if sensitive.search(name):
                    line = f"{name}=<redacted>"
            redacted.append(line)
        return "\n".join(redacted)

