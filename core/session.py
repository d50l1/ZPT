from __future__ import annotations

import uuid
import threading

from core.executor import Executor
from core.host_service import HostService
from core.models import SelectedHost

class Session:
    """Runtime session state shared by the shell and plugins."""

    def __init__(self, client=None):
        self.session_id = uuid.uuid4().hex
        # Set by Zabbix Guard when disk usage reaches the critical threshold.
        self.guard_cancel_event = threading.Event()
        self.client = None
        self.executor = None
        self.hosts = None
        self.plugins = {}

        self.user = None
        self.zabbix_url = None
        self.api_version = None
        self.auth_method = None
        self.compatibility = None
        self.agent_encoding = "auto"

        self.selected_host: SelectedHost | None = None
        self.previous_host: SelectedHost | None = None
        self.context = {}

        # Cached operating system per Zabbix hostid.
        # Values: windows / linux / unknown
        self._host_os_cache = {}
        self._host_os_pending = set()
        self._host_os_lock = threading.Lock()

        if client is not None:
            self.set_client(client)

    @property
    def current_host(self):
        """Backward-compatible technical host name used by existing plugins."""
        return self.selected_host.technical_name if self.selected_host else None

    @current_host.setter
    def current_host(self, host):
        """Backward-compatible setter used by older plugins."""
        if host is None:
            self.clear_current_host()
        else:
            self.set_current_host(host)

    @property
    def current_hostid(self):
        return self.selected_host.hostid if self.selected_host else None

    @property
    def current_os(self):
        """Return cached OS for the currently selected host."""
        if self.selected_host is None:
            return None
        return self._host_os_cache.get(str(self.selected_host.hostid))

    @current_os.setter
    def current_os(self, value):
        self.set_current_os(value)

    def set_current_os(self, value):
        if self.selected_host is None:
            raise RuntimeError("Cannot set current_os: no host selected")
        value = str(value or "unknown").strip().lower()
        if value not in {"windows", "linux", "unknown"}:
            value = "unknown"
        self._host_os_cache[str(self.selected_host.hostid)] = value

    def set_host_os(self, hostid, value):
        """Cache an OS result by hostid, independent of the currently selected host."""
        value = str(value or "unknown").strip().lower()
        if value not in {"windows", "linux", "unknown"}:
            value = "unknown"
        with self._host_os_lock:
            self._host_os_cache[str(hostid)] = value
            self._host_os_pending.discard(str(hostid))

    def begin_host_os_detection(self, hostid):
        """Return True only for the first in-flight OS probe for this host."""
        key = str(hostid)
        with self._host_os_lock:
            if key in self._host_os_pending:
                return False
            if key in self._host_os_cache:
                return False
            self._host_os_pending.add(key)
            return True

    def get_host_os(self, hostid=None, default=None):
        if hostid is None:
            hostid = self.current_hostid
        if hostid is None:
            return default
        with self._host_os_lock:
            return self._host_os_cache.get(str(hostid), default)

    def clear_host_os(self, hostid=None):
        if hostid is None:
            hostid = self.current_hostid
        if hostid is not None:
            with self._host_os_lock:
                self._host_os_cache.pop(str(hostid), None)
                self._host_os_pending.discard(str(hostid))

    def set_client(self, client):
        self.client = client
        self.executor = Executor(
            client, session_id=self.session_id,
            cancellation_event=self.guard_cancel_event,
        )
        self.hosts = HostService(client)
        self.compatibility = getattr(client, "compatibility", None)
        self._host_os_cache.clear()

    def clone_executor(self) -> Executor:
        """Return a worker executor with an independent HTTP connection pool."""
        if self.client is None:
            raise RuntimeError("Zabbix client is not configured")
        return Executor(
            self.client.clone(),
            session_id=self.session_id,
            cleanup_journal=self.executor.cleanup_journal,
            debug_default=getattr(self.executor, "debug_default", False),
            cancellation_event=self.guard_cancel_event,
        )

    def is_authenticated(self):
        return self.client is not None and getattr(self.client, "token", None) is not None

    def add_plugin(self, name, plugin):
        self.plugins[name] = plugin

    def remove_plugin(self, name):
        self.plugins.pop(name, None)

    def get_plugin(self, name):
        return self.plugins.get(name)

    def set_current_host(self, host):
        if isinstance(host, SelectedHost):
            selected = host
        elif isinstance(host, dict):
            selected = SelectedHost.from_api(host)
        else:
            if self.hosts is None:
                raise RuntimeError("Host service is unavailable")
            matches = self.hosts.exact(str(host))
            if len(matches) != 1:
                raise RuntimeError(f"Unable to resolve host '{host}' uniquely")
            selected = matches[0]

        if self.selected_host and self.selected_host.hostid != selected.hostid:
            self.previous_host = self.selected_host
        self.selected_host = selected

    def switch_to_previous_host(self) -> bool:
        if self.previous_host is None:
            return False
        current = self.selected_host
        self.selected_host = self.previous_host
        self.previous_host = current
        return True

    def clear_current_host(self):
        if self.selected_host is not None:
            self.previous_host = self.selected_host
        self.selected_host = None

    def get_context(self, key, default=None):
        return self.context.get(key, default)

    def set_context(self, key, value):
        self.context[key] = value

    def info(self):
        return {
            "url": self.zabbix_url,
            "user": self.user,
            "authenticated": self.is_authenticated(),
            "api_version": self.api_version,
            "auth_method": self.auth_method,
            "compatibility": (
                self.compatibility.summary() if self.compatibility is not None else None
            ),
            "current_host": self.current_host,
            "current_hostid": self.current_hostid,
            "current_os": self.current_os,
            "executor_debug": bool(getattr(self.executor, "debug_default", False)),
            "plugins": sorted(self.plugins.keys()),
        }
