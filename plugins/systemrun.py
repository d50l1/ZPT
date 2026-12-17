from __future__ import annotations

class Plugin:
    name = "systemrun"
    description = "Execute a command on the selected host using system.run"
    usage = r"""Usage:
  systemrun [timeout=<seconds>] [-e cp1251|cp866|utf-8] <command>

Options:
  timeout=<seconds>   overall execution timeout, 5..600 (default: 120)
  -e <encoding>       Windows code page for the command output. The command is
                      wrapped into: cmd /c chcp <codepage> > nul & <command>
                      Values: cp1251 (chcp 1251), cp866 (chcp 866),
                      utf-8 (chcp 65001). Without -e the code page is
                      auto-detected once per host (UTF-8 fallback).

Examples:
  systemrun whoami
  systemrun ipconfig /all
  systemrun -e cp1251 systeminfo
  systemrun -e cp1251 cmd /c dir "C:\Program Files"
  systemrun powershell -NoProfile -Command "Get-Service"
  systemrun timeout=180 cmd /c dir C:\Users
"""
    DEFAULT_TIMEOUT = 120
    # CLI encoding name -> Windows code page number used by chcp.
    CODEPAGES = {
        "cp1251": "1251",
        "windows-1251": "1251",
        "cp866": "866",
        "utf-8": "65001",
        "utf8": "65001",
    }
    # code page number -> CLI encoding name (used by the auto-detection probe).
    CODEPAGE_NAMES = {
        "65001": "utf-8",
        "866": "cp866",
        "1251": "cp1251",
    }

    def execute(self, args, session):
        host = getattr(session, "current_host", None)
        if not host:
            print("No host selected\nUse: use <host>")
            return
        if not args:
            print(self.usage)
            return

        timeout, encoding, command_parts = self._parse_options(args)
        command = " ".join(self._restore_argument_quotes(value) for value in command_parts).strip()
        if not command:
            print(self.usage)
            return

        try:
            command = self._apply_windows_encoding(
                command, session, host, timeout, forced_encoding=encoding
            )
            key = f"system.run[{self._quote_key_parameter(command)},wait]"
            result = session.executor.execute(
                host=host, key=key, interval=5, timeout=timeout
            )
        except TimeoutError:
            print(
                "\nCommand execution timeout\n"
                "The command may still have executed but returned no output."
            )
            return
        except Exception as error:
            print(f"\nsystem.run error: {error}")
            return

        print("\n" + (str(result) if result not in (None, "") else "(command returned no output)"))


    @classmethod
    def _apply_windows_encoding(cls, command, session, host, timeout, forced_encoding=None):
        """Set the Windows console code page before launching the command.

        Zabbix API returns item values as Unicode strings, so decoding them
        again client-side would risk double conversion. Setting the code page
        on the agent side is the safe point to control command output encoding.

        The command is wrapped without outer quotes:
            cmd /c chcp <codepage> > nul & <command>
        cmd /c consumes the whole remainder of the line, so a command with
        spaces needs no extra quoting, and inner double quotes (for example
        PowerShell arguments) survive verbatim instead of being stripped by
        the cmd.exe /c outer-quote rules.
        """
        os_type = getattr(session, "current_os", None)
        if os_type == "linux":
            if forced_encoding:
                print("[!] -e <encoding> applies to Windows agents only; running the command without a code-page wrapper.")
            return command
        if os_type != "windows" and not forced_encoding:
            return command

        if forced_encoding:
            encoding = forced_encoding
            if hasattr(session, "set_context"):
                session.set_context(
                    f"agent_codepage:{getattr(session, 'current_hostid', '')}", encoding
                )
        else:
            encoding = str(getattr(session, "agent_encoding", "auto") or "auto").lower()
            if encoding == "auto":
                cached = session.get_context(f"agent_codepage:{session.current_hostid}") if hasattr(session, "get_context") else None
                if cached in cls.CODEPAGE_NAMES.values():
                    encoding = cached
                else:
                    encoding = "utf-8"
                    try:
                        probe_key = 'system.run["chcp",wait]'
                        probe = session.executor.execute(
                            host=host, key=probe_key, interval=5, timeout=min(timeout, 20)
                        )
                        import re
                        match = re.search(r"(?<!\d)(65001|866|1251)(?!\d)", str(probe or ""))
                        detected = cls.CODEPAGE_NAMES.get(match.group(1)) if match else None
                        if detected:
                            encoding = detected
                    except Exception:
                        # If the probe is unavailable, UTF-8 is the deterministic
                        # fallback; users can force a known code page via -e.
                        pass
                    if hasattr(session, "set_context"):
                        session.set_context(f"agent_codepage:{session.current_hostid}", encoding)
        codepage = cls.CODEPAGES.get(encoding)
        if not codepage:
            return command
        # system.run on Windows is executed through cmd.exe. `chcp` applies
        # to this command process and its children, not to the agent service.
        return f"cmd /c chcp {codepage} > nul & {command}"

    @classmethod
    def _parse_options(cls, args):
        """Split leading timeout=/-e options from the command tokens.

        Options are only recognised before the first command token; anything
        after it belongs to the command itself and is passed through verbatim.
        """
        timeout = cls.DEFAULT_TIMEOUT
        encoding = None
        command_parts = []
        index = 0
        while index < len(args):
            argument = str(args[index])
            lowered = argument.lower()
            if not command_parts and lowered.startswith("timeout="):
                raw = argument.split("=", 1)[1].strip()
                try:
                    timeout = max(5, min(int(raw), 600))
                except ValueError:
                    print(f"Invalid timeout: {raw}")
                index += 1
                continue
            if not command_parts and (argument == "-e" or lowered.startswith("-e=")):
                if "=" in argument:
                    value = argument.split("=", 1)[1].strip()
                else:
                    index += 1
                    value = str(args[index]).strip() if index < len(args) else ""
                value = value.lower()
                if value not in cls.CODEPAGES:
                    print(
                        "Invalid -e encoding: "
                        f"{value or '(missing)'}\n"
                        "Allowed values: cp1251, cp866, utf-8."
                    )
                    return timeout, None, []
                encoding = value
                index += 1
                continue
            command_parts.append(argument)
            index += 1
        return timeout, encoding, command_parts

    @staticmethod
    def _restore_argument_quotes(value):
        value = str(value)
        return '"' + value.replace('"', '\\"') + '"' if any(c.isspace() for c in value) else value

    @staticmethod
    def _quote_key_parameter(value):
        """Escape a value as a quoted Zabbix item key parameter.

        Double quotes become \" (the Zabbix key escape); cmd.exe receives the
        unescaped string, so quotes inside the command are preserved.
        """
        value = str(value)
        if "\x00" in value:
            raise ValueError("NUL byte is not allowed")
        if "\r" in value or "\n" in value:
            raise ValueError("multiline commands are not allowed")
        return '"' + value.replace('"', '\\"') + '"'
