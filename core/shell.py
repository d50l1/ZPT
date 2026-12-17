from core.command_line import CommandLineError, parse_command_line
from core.paths import HISTORY_FILE, ensure_directories

try:
    import readline
except ImportError:  # pragma: no cover - mainly for minimal Windows Python builds
    readline = None

class ZabbixShell:
    """Interactive command shell with persistent command history."""

    HISTORY_LIMIT = 1000

    def __init__(self, session):
        self.session = session
        ensure_directories()
        self.history_file = HISTORY_FILE
        self._history_enabled = False
        self._configure_history()
    def _prompt(self):
        if self.session.current_host:
            return f"zabbix {self.session.current_host}> "

        return "zabbix> "
    def _configure_history(self):
        """Enable arrow-key navigation and load persistent history."""
        if readline is None:
            return

        try:
            # GNU readline and libedit use different binding syntax.
            doc = getattr(readline, "__doc__", "") or ""
            if "libedit" in doc:
                readline.parse_and_bind("bind ^I rl_complete")
            else:
                readline.parse_and_bind("tab: complete")

            readline.set_history_length(self.HISTORY_LIMIT)

            if self.history_file.exists():
                readline.read_history_file(
                    str(self.history_file)
                )

            self._history_enabled = True

        except (OSError, RuntimeError):
            # History is a convenience feature and must not stop the shell.
            self._history_enabled = False
    def _remember_command(self, line):
        """Add a command when input() did not already add it."""
        if not self._history_enabled or not line:
            return

        try:
            length = readline.get_current_history_length()
            last = (
                readline.get_history_item(length)
                if length > 0
                else None
            )

            if last != line:
                readline.add_history(line)

        except (OSError, RuntimeError):
            pass
    def _save_history(self):
        if not self._history_enabled:
            return

        try:
            self.history_file.parent.mkdir(
                parents=True,
                exist_ok=True
            )
            readline.set_history_length(self.HISTORY_LIMIT)
            readline.write_history_file(
                str(self.history_file)
            )
        except (OSError, RuntimeError):
            pass
    def run(self):
        print()

        try:
            while True:
                try:
                    line = input(self._prompt()).strip()

                except KeyboardInterrupt:
                    print()
                    continue

                except EOFError:
                    print()
                    break

                if not line:
                    continue

                self._remember_command(line)

                try:
                    parsed = parse_command_line(line)
                except CommandLineError as error:
                    print(f"Command line error: {error}")
                    continue

                command = parsed.command
                args = list(parsed.args)
                self.session.set_context("shell.command_line", parsed) if hasattr(self.session, "set_context") else None

                if command == "exit":
                    if self.session.current_host:
                        self.session.clear_current_host()
                        print()
                        continue

                    print()
                    break

                if command == "help":
                    self.help(args)
                    continue

                if command == "history":
                    self.history(args)
                    continue

                if command in ("compat", "compatibility"):
                    self.compatibility()
                    continue

                if command == "debug":
                    self.debug(args)
                    continue

                if command == "cleanup":
                    self.cleanup(args)
                    continue

                plugin = self.session.plugins.get(command)

                if plugin is None:
                    print(f"Unknown command: {command}")
                    print("Use 'help' to list available commands.")
                    continue

                if self.session.guard_cancel_event.is_set() and command != "zabbixguard":
                    print("[ZABBIX GUARD] Operation blocked: Zabbix server free disk space is at or below 10%. Wait for recovery or use 'zabbixguard stop' to disable protection for this session.")
                    continue

                try:
                    plugin.execute(args, self.session)

                except KeyboardInterrupt:
                    print()

                except Exception as error:
                    print(f"Plugin error: {error}")

        finally:
            guard = self.session.plugins.get("zabbixguard")
            if guard is not None and hasattr(guard, "stop_monitoring"):
                guard.stop_monitoring()
            self._save_history()
    def history(self, args):
        """Show or clear command history."""
        if not self._history_enabled:
            print("Command history is unavailable: readline is not installed.")
            return

        if args and args[0].lower() == "clear":
            readline.clear_history()
            try:
                self.history_file.unlink(missing_ok=True)
            except OSError as error:
                print(f"Unable to remove history file: {error}")
                return

            print("Command history cleared.")
            return

        count = 20
        if args:
            try:
                count = max(1, int(args[0]))
            except ValueError:
                print("Usage: history [count|clear]")
                return

        length = readline.get_current_history_length()
        start = max(1, length - count + 1)

        if length == 0:
            print("Command history is empty.")
            return

        print()
        for index in range(start, length + 1):
            value = readline.get_history_item(index)
            if value is not None:
                print(f"{index:>5}  {value}")
        print()
    def cleanup(self, args):
        """List or remove temporary items recorded after cleanup failures."""
        action = args[0].lower() if args else "items"
        executor = getattr(self.session, "executor", None)
        if executor is None:
            print("Cleanup service is unavailable.")
            return

        if action == "list":
            entries = executor.cleanup_journal.read()
            if not entries:
                print("Cleanup journal is empty.")
                return
            print()
            for entry in entries:
                print(
                    f"itemid={entry.get('itemid')} "
                    f"hostid={entry.get('hostid')} "
                    f"key={entry.get('key')} "
                    f"error={entry.get('error')}"
                )
            print()
            return

        if action not in ("items", "run"):
            print("Usage: cleanup [list|items]")
            return

        removed, remaining = executor.cleanup_orphans()
        print(f"Removed orphan items: {removed}")
        print(f"Remaining journal entries: {len(remaining)}")
    def debug(self, args):
        """Show or change shell-wide Executor diagnostics."""
        executor = getattr(self.session, "executor", None)
        if executor is None:
            print("Executor is unavailable.")
            return

        if not args:
            state = "on" if getattr(executor, "debug_default", False) else "off"
            print(f"Executor debug: {state}")
            return

        value = str(args[0]).strip().lower()
        if value in {"on", "yes", "true", "1"}:
            enabled = True
        elif value in {"off", "no", "false", "0"}:
            enabled = False
        else:
            print("Usage: debug [on|off]")
            return

        executor.debug_default = enabled
        if hasattr(self.session, "set_context"):
            self.session.set_context("executor.debug", enabled)
        print(f"Executor debug: {'on' if enabled else 'off'}")

    def compatibility(self):
        compatibility = getattr(self.session, "compatibility", None)
        if compatibility is None:
            compatibility = getattr(
                getattr(self.session, "client", None),
                "compatibility",
                None,
            )

        if compatibility is None:
            print("Compatibility profile is unavailable.")
            return

        print()
        print(f"Zabbix API version       : {compatibility.raw_version}")
        print(f"Compatibility profile    : {compatibility.profile}")
        print(f"Maximum item key length  : {compatibility.max_item_key_length}")
        print(
            "Agent item timeout      : "
            + (
                "supported per item"
                if compatibility.supports_agent_item_timeout
                else "server/proxy global setting"
            )
        )
        print(
            "Native vfs.dir.get      : "
            + (
                "available"
                if compatibility.supports_vfs_dir_get
                else "unavailable; ls/find use system.run fallback"
            )
        )
        print(
            "Windows registry items : "
            + (
                "available"
                if compatibility.supports_registry_items
                else "unavailable before Zabbix 6.2"
            )
        )
        print(
            "SMB upload/download     : "
            + ("available" if compatibility.supports_smb_transfer else "disabled")
        )
        print(
            "Full enum mode          : "
            + ("available" if compatibility.supports_full_enum else "disabled")
        )

        if compatibility.notes:
            print()
            print("Notes:")
            for note in compatibility.notes:
                print(f"  - {note}")
        print()
    def help(self, args=None):
        args = args or []

        if args:
            self._help_command(args[0].lower())
            return

        grouped = {"Agent Commands": []}
        seen_commands = set()
        for name, plugin in self.session.plugins.items():
            command_name = str(getattr(plugin, "name", name))
            if command_name == "zabbixguard" or command_name in seen_commands:
                continue
            seen_commands.add(command_name)
            description = getattr(plugin, "description", "Plugin command")
            grouped["Agent Commands"].append((command_name, description))

        option_rows = [
            ("help [command]", "Show command list or detailed command help"),
            ("history [count]", "Show recent commands; use Up/Down arrows to navigate"),
            ("history clear", "Delete command history"),
            ("compat", "Show API-version limits and enabled features"),
            ("debug [on|off]", "Show or toggle temporary-item execution diagnostics"),
            ("cleanup [list|items]", "Retry deletion of orphan temporary items"),
            ("zabbixguard [start|stop|status]", "Manage continuous disk-space protection (15-second checks)"),
            ("exit", "Leave the selected host or close the shell"),
        ]

        print()
        print("Available commands:")
        rows = grouped["Agent Commands"]
        if rows:
            width = max(len(name) for name, _ in rows)
            print("\nAgent Commands:")
            for name, description in sorted(rows, key=lambda row: row[0]):
                print(f"  {name:<{width}}  {description}")

        width = max(len(name) for name, _ in option_rows)
        print("\nOptions:")
        for name, description in option_rows:
            print(f"  {name:<{width}}  {description}")

        print()
        print(
            f"History is saved in {self.history_file}. "
            "Use the Up and Down arrow keys to reuse commands."
        )
        print()

    def _help_command(self, command):
        builtins = {
            "help": (
                "Usage: help [command]\n"
                "Show all commands or detailed help for one command."
            ),
            "compat": (
                "Usage: compat\n"
                "Show the detected API version, item key limit, timeout mode, "
                "and features disabled by the compatibility profile."
            ),
            "compatibility": (
                "Alias for compat."
            ),
            "debug": (
                "Usage: debug [on|off]\n"
                "Show or toggle detailed temporary-item execution diagnostics.\n"
                "Debug output includes itemid, key preview, delay, interfaceid, "
                "item state, lastclock, Check-now status, and cleanup result."
            ),
            "history": (
                "Usage: history [count|clear]\n"
                "Show recent commands, or clear the persistent history.\n"
                "The Up and Down arrow keys navigate previous commands."
            ),
            "cleanup": (
                "Usage: cleanup [list|items]\n"
                "List temporary items that previously failed to delete, or "
                "retry their deletion."
            ),
            "exit": (
                "Usage: exit\n"
                "When a host is selected, return to the main prompt. "
                "Otherwise close the shell."
            ),
        }

        if command in builtins:
            print()
            print(builtins[command])
            print()
            return

        plugin = self.session.plugins.get(command)
        if plugin is None:
            print(f"Unknown command: {command}")
            return

        print()
        print(f"{command}: {getattr(plugin, 'description', 'Plugin command')}")

        # Every command must answer `help <command>`. Plugins expose their
        # usage text in different ways depending on their age, so try each
        # known channel once, in order, and print the first one that exists.
        usage = getattr(plugin, "usage", None)
        if usage:
            print()
            print(usage)
        elif getattr(plugin, "HELP", None):
            print()
            print(str(plugin.HELP).strip())
        elif callable(getattr(plugin, "help", None)):
            print()
            plugin.help()
        elif callable(getattr(plugin, "_usage", None)):
            print()
            plugin._usage()
        elif callable(getattr(plugin, "_print_help", None)):
            print()
            plugin._print_help()

        print()
