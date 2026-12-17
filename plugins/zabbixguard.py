from __future__ import annotations

import threading
import time


class Plugin:
    """Continuous disk-space protection for the Zabbix server."""

    name = "zabbixguard"
    aliases = ("zabbix-guard",)
    description = "Continuous disk-space monitoring and protection of ZPT operations"
    WARNING_PERCENT = 20.0
    CRITICAL_PERCENT = 10.0
    INTERVAL_SECONDS = 15
    # Announce a monitoring failure only after this many consecutive failed
    # checks (~45 s). A single failed probe followed by a successful one is
    # normal agent/server jitter and must not produce any message.
    FAILURE_ALERT_AFTER = 3
    # While a failure persists, remind about it at most once every
    # FAILURE_REPEAT_EVERY checks (~5 minutes at a 15-second interval).
    FAILURE_REPEAT_EVERY = 20

    usage = """Usage:
  zabbixguard [host-name]
  zabbixguard start|stop|status

Zabbix Guard starts automatically and monitors free disk space every 15 seconds.
At 20% free space it warns; at 10% or less it blocks new agent checks and
cancels active temporary-item operations. 'stop' pauses protection for this
ZPT session only. The next ZPT launch starts Guard automatically.
"""

    def __init__(self):
        self._session_auto_enabled = True
        self._shutdown = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._thread = None
        self._session = None
        self._last_state = None
        self._last_percent = None
        self._last_error = None
        self._consecutive_failures = 0

    def auto_enabled(self) -> bool:
        return self._session_auto_enabled

    def start_monitoring(self, session):
        self._session = session
        self._session_auto_enabled = True
        self._shutdown.clear()
        # Complete the initial disk-space check before the interactive prompt.
        self._check_and_update(announce=True)
        self._wake.clear()
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._monitor_loop,
                name="zabbix-guard-monitor",
                daemon=True,
            )
            self._thread.start()

    def stop_monitoring(self):
        self._shutdown.set()
        self._wake.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        self._thread = None

    def _monitor_loop(self):
        # The first sample is taken synchronously by start_monitoring(), before
        # the shell prompt. Begin periodic polling after one full interval.
        first_cycle = True
        while not self._shutdown.is_set():
            if first_cycle:
                first_cycle = False
                self._wake.wait(self.INTERVAL_SECONDS)
                self._wake.clear()
                if self._shutdown.is_set():
                    break
            if not self._session_auto_enabled:
                self._wake.wait(1.0)
                self._wake.clear()
                continue
            self._wake.clear()
            check_started = time.monotonic()
            self._check_and_update(announce=True)
            remaining = max(0.0, self.INTERVAL_SECONDS - (time.monotonic() - check_started))
            self._wake.wait(remaining)

    def _resolve_host(self, session, host_name=None):
        hosts = session.hosts.list(refresh=True)
        if host_name:
            matches = session.hosts.exact(host_name) or session.hosts.partial(host_name)
        else:
            matches = [
                host for host in hosts
                if host.technical_name.casefold() == "zabbix server"
                or host.visible_name.casefold() == "zabbix server"
            ]
            if not matches:
                matches = [
                    host for host in hosts
                    if "zabbix server" in
                    (host.technical_name + " " + host.visible_name).casefold()
                ]
        if len(matches) != 1:
            if not matches:
                raise RuntimeError("Zabbix server host was not found; use zabbixguard <host-name>.")
            names = ", ".join(host.technical_name for host in matches)
            raise RuntimeError(f"Several Zabbix server hosts match; specify one: {names}")
        return matches[0]

    def _collect(self, session, host_name=None):
        """Read existing items unchanged; create and clean up only missing ones."""
        host = self._resolve_host(session, host_name)
        required = {
            "vfs.fs.size[/,free]": ("Free disk space", "B"),
            "vfs.fs.size[/,pfree]": ("Free disk space %", "%"),
        }
        client = session.client.clone()
        try:
            rows = client.item_get({
                "output": ["itemid", "name", "key_", "lastvalue", "lastclock", "units", "status", "state", "error"],
                "hostids": [host.hostid],
                "search": {"key_": "vfs.fs.size["},
                "sortfield": "name",
            }) or []
        except Exception:
            client.close()
            raise
        by_key = {
            str(row.get("key_", "")): row for row in rows
            if str(row.get("status", "0")) == "0"
        }
        values, sources, errors = {}, {}, {}
        missing = [key for key in required if key not in by_key]
        if missing:
            from core.executor import Executor
            executor = Executor(client, session_id=session.session_id)
            try:
                for key in missing:
                    try:
                        values[key] = str(executor.execute(
                            key, hostid=host.hostid, interval=1,
                            timeout=30, item_timeout=20, check_now=True,
                        ))
                        sources[key] = "temporary item (created and deleted by Zabbix Guard)"
                    except Exception as error:
                        values[key] = "NO DATA"
                        sources[key] = "temporary collection failed"
                        errors[key] = str(error)
            finally:
                executor.close()
        else:
            client.close()
        for key in required:
            if key in by_key:
                values[key] = str(by_key[key].get("lastvalue", "") or "NO DATA")
                sources[key] = "existing item (preserved)"
        percent = None
        try:
            percent = float(values.get("vfs.fs.size[/,pfree]", ""))
        except (TypeError, ValueError):
            pass
        return host, required, values, errors, percent, sources

    def _collect_percent(self, session):
        """Lightweight background probe: collect only the percentage value."""
        host = self._resolve_host(session)
        from core.executor import Executor

        client = session.client.clone()
        executor = Executor(client, session_id=session.session_id)
        try:
            value = executor.execute(
                "vfs.fs.size[/,pfree]",
                hostid=host.hostid,
                interval=1,
                timeout=10,
                item_timeout=8,
                check_now=True,
            )
            return float(value)
        finally:
            executor.close()

    @staticmethod
    def _format_bytes(raw):
        number = float(raw)
        scaled = number
        unit = "B"
        for candidate in ("KB", "MB", "GB", "TB", "PB"):
            if abs(scaled) < 1024:
                break
            scaled /= 1024
            unit = candidate
        return f"{scaled:.2f} {unit}"

    def _print_report(self, session, host_name=None, *, include_guard_state=True):
        host, required, values, errors, percent, sources = self._collect(session, host_name)
        print(f"\nZabbix Guard — {host.technical_name} ({host.visible_name})")
        print("-" * 76)
        free_key = "vfs.fs.size[/,free]"
        percent_key = "vfs.fs.size[/,pfree]"
        try:
            free_display = self._format_bytes(values[free_key])
        except (KeyError, TypeError, ValueError):
            free_display = "NO DATA"
        print(f"Free disk space: {free_display}")
        print(f"  Source: {sources.get(free_key, 'unavailable')}")
        print(f"  {free_key}")
        if percent is None:
            print("Free disk space %: NO DATA  [NO DATA]")
            if percent_key in errors:
                print(f"  Error: {errors[percent_key]}")
        else:
            state = self._state_for(percent)
            print(f"Free disk space %: {percent:.2f} %  [{state}]")
        print(f"  {percent_key}")
        print(f"  Source: {sources.get(percent_key, 'unavailable')}")
        print("Data source: existing item reused when present; otherwise temporary item created and removed.")
        if include_guard_state:
            state = "enabled" if self.auto_enabled() else "paused"
            print(f"Automatic protection: {state}; polling interval: {self.INTERVAL_SECONDS}s.")
            print(f"Cancellation latch: {'ACTIVE' if session.guard_cancel_event.is_set() else 'inactive'}.")
        for key, error in errors.items():
            print(f"[!] Could not collect {key}: {error}")
        return percent

    def _state_for(self, percent):
        if percent <= self.CRITICAL_PERCENT:
            return "CRITICAL — operations blocked"
        if percent <= self.WARNING_PERCENT:
            return "WARNING"
        return "OK"

    def _check_and_update(self, *, announce=False):
        if not self._session or not self._session_auto_enabled:
            return
        if not self._lock.acquire(blocking=False):
            return
        try:
            percent = self._collect_percent(self._session)
            if not self._session_auto_enabled:
                return
            self._last_percent = percent
            self._last_error = None
            self._consecutive_failures = 0
            if percent is None:
                state = "NO_DATA"
            elif percent <= self.CRITICAL_PERCENT:
                state = "CRITICAL"
                self._session.guard_cancel_event.set()
            elif percent <= self.WARNING_PERCENT:
                state = "WARNING"
                self._session.guard_cancel_event.clear()
            else:
                state = "OK"
                self._session.guard_cancel_event.clear()

            if announce and state != self._last_state:
                if state == "CRITICAL":
                    print("\n[ZABBIX GUARD] CRITICAL: free disk space is at or below 10%. New operations are blocked; active temporary-item operations are being cancelled.")
                elif state == "WARNING":
                    print(f"\n[ZABBIX GUARD] WARNING: only {percent:.2f}% disk space remains (warning threshold: 20% or less).")
                elif state == "OK":
                    # Recovered protection only after a real WARNING/CRITICAL
                    # episode. OK after a failed measurement (NO_DATA) stays
                    # silent; otherwise alternating failures produced a
                    # "recovered" message after every failed check.
                    if self._last_state is None:
                        print(f"\n[ZABBIX GUARD] Disk space OK: {percent:.2f}% free.")
                    elif self._last_state in ("WARNING", "CRITICAL"):
                        print(f"\n[ZABBIX GUARD] Disk space recovered: {percent:.2f}% free. Operation protection has been released.")
            self._last_state = state
        except Exception as error:
            self._last_error = str(error)
            self._consecutive_failures += 1
            failures = self._consecutive_failures
            announced = (
                failures == self.FAILURE_ALERT_AFTER
                or (
                    failures > self.FAILURE_ALERT_AFTER
                    and (failures - self.FAILURE_ALERT_AFTER) % self.FAILURE_REPEAT_EVERY == 0
                )
            )
            if announce and announced:
                print(f"\n[ZABBIX GUARD] WARNING: monitoring check failed {failures} times in a row: {error}")
            self._last_state = "NO_DATA"
        finally:
            self._lock.release()

    def execute(self, args, session):
        if args and args[0].lower() in {"stop", "start", "status"}:
            if len(args) != 1:
                print("Usage: zabbixguard start|stop|status")
                return
            action = args[0].lower()
            if action == "stop":
                self._session_auto_enabled = False
                cancel_event = getattr(session, "guard_cancel_event", None)
                if cancel_event is not None:
                    cancel_event.clear()
                self._wake.set()
                print("Zabbix Guard paused for this session only. It will start automatically on the next ZPT launch.")
            elif action == "start":
                self._session_auto_enabled = True
                self._wake.set()
                print("Zabbix Guard enabled and resumed; an immediate disk-space check has been requested.")
            else:
                state = "enabled" if self.auto_enabled() else "paused"
                print(f"Zabbix Guard automatic monitoring: {state}.")
                print(f"Polling interval: {self.INTERVAL_SECONDS} seconds; warning: 20% or less; stop: 10% or less.")
                try:
                    self._print_report(session)
                except Exception as error:
                    print(f"Disk-space report unavailable: {error}")
            return
        if not self._session_auto_enabled:
            print("[!] Zabbix Guard is paused for this session. Use 'zabbixguard start' to resume protection.")
            return
        try:
            self._print_report(session, args[0] if args else None)
        except Exception as error:
            print(f"Zabbix Guard error: {error}")

    def run_auto(self, session):
        self.start_monitoring(session)
        print("[*] Zabbix Guard continuous monitoring started (15-second interval; WARNING at 20% or less; stop at 10% or less).")

