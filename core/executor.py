from __future__ import annotations

from dataclasses import dataclass
import logging
import time
import uuid
from typing import Optional

import requests

from core.cleanup import CleanupJournal
from core.client import APIVersion
from core.compatibility import APICompatibility

LOGGER = logging.getLogger(__name__)

# How often the wait loops poll item.get for a fresh value. 0.5 s halves the
# detection latency of a successful command compared to the original 1 s
# cadence (the agent-side listing itself is already fast thanks to the
# non-recursive ls key); the API load stays modest because waits are short.
_POLL_INTERVAL = 0.5

# Minimum seconds between repeated user-visible clock-skew notices. The
# notice fires on the first accepted value of an execution; recursive
# listings, enum and the Guard poller run many executions in a row, so
# without throttling every command would print the note again.
_SKEW_NOTICE_INTERVAL = 600


class ZabbixCompatibilityError(RuntimeError):
    """The requested operation is not representable on this API version."""


class GuardProtectionError(RuntimeError):
    """Raised when Zabbix Guard cancels work at the critical disk threshold."""


class ExecutorError(RuntimeError):
    """Base class for temporary-item execution failures."""

    category = "executor"


class AgentCheckError(ExecutorError):
    """The Zabbix agent item became unsupported or returned an item error."""

    category = "agent"


class AgentTimeoutError(AgentCheckError):
    """The agent/server check hit its configured execution timeout."""

    category = "agent-timeout"


class UnsupportedItemError(AgentCheckError):
    """The agent reported an unsupported/unknown item key."""

    category = "unsupported-item"


class APICallTimeoutError(TimeoutError):
    """The HTTP/API request itself timed out."""

    category = "api-timeout"


class ExecutionWaitTimeout(TimeoutError):
    """ZPT waited for a fresh item value but none arrived in time."""

    category = "wait-timeout"


class ConfigurationDelayError(ExecutionWaitTimeout):
    """A newly created item was not accepted for Check now in time."""

    category = "configuration-delay"


@dataclass(frozen=True)
class ItemSnapshot:
    lastclock: int
    lastvalue: str
    state: str
    error: str
    status: str

    @classmethod
    def from_item(cls, item: dict) -> "ItemSnapshot":
        try:
            lastclock = int(item.get("lastclock", 0) or 0)
        except (TypeError, ValueError):
            lastclock = 0
        return cls(
            lastclock=lastclock,
            lastvalue=str(item.get("lastvalue", "")),
            state=str(item.get("state", "0")),
            error=str(item.get("error") or "").strip(),
            status=str(item.get("status", "0")),
        )


@dataclass(frozen=True)
class CheckNowResult:
    attempted: bool
    scheduled: bool
    taskid: str | None = None
    error: str = ""
    cache_like_error: bool = False
    permission_error: bool = False


class Executor:
    """Execute Zabbix agent keys through temporary passive items."""

    ITEM_PREFIX = "__zbxsh__"

    # Class-level throttle timestamp (time.monotonic) for the clock-skew
    # notice, shared by every Executor instance in this process so repeated
    # executions (recursive listings, Guard polling) stay quiet. Seeded one
    # interval behind the import-time monotonic clock so the very first
    # notice always goes through, even on a freshly booted machine where
    # monotonic() is still smaller than the interval.
    _skew_notice_last = time.monotonic() - _SKEW_NOTICE_INTERVAL

    def __init__(
        self,
        client,
        session_id: str | None = None,
        cleanup_journal=None,
        debug_default: bool = False,
        cancellation_event=None,
    ):
        self.client = client
        self.session_id = (session_id or uuid.uuid4().hex)[:12]
        self.cleanup_journal = cleanup_journal or CleanupJournal()
        self._timeout_fallback_used = False
        self.debug_default = bool(debug_default)
        self.cancellation_event = cancellation_event

    def _check_guard(self):
        if self.cancellation_event is not None and self.cancellation_event.is_set():
            raise GuardProtectionError(
                "Operation cancelled by Zabbix Guard: free disk space is at or below 10%. "
                "New agent checks are blocked until free space recovers or Guard is stopped."
            )

    @property
    def compatibility(self) -> APICompatibility:
        compatibility = getattr(self.client, "compatibility", None)
        if compatibility is not None:
            return compatibility
        version = getattr(self.client, "api_version", None)
        if version is None:
            raw = getattr(self.client, "version", None) or "6.0.0"
            version = APIVersion.parse(raw)
        compatibility = APICompatibility.from_version(version)
        try:
            self.client.compatibility = compatibility
        except Exception:
            pass
        return compatibility

    @property
    def max_item_key_length(self) -> int:
        return self.compatibility.max_item_key_length

    @property
    def supports_agent_item_timeout(self) -> bool:
        return self.compatibility.supports_agent_item_timeout

    def supports(self, feature: str) -> bool:
        return self.compatibility.supports(feature)

    def validate_key(self, key, feature: Optional[str] = None) -> str:
        key = str(key)
        length = len(key)
        maximum = self.max_item_key_length
        if length <= maximum:
            return key
        feature_text = f" for {feature}" if feature else ""
        limited_hint = ""
        if not self.compatibility.supports_long_item_keys:
            limited_hint = (
                " Zabbix 4.x is running in limited mode. Use a shorter key "
                "or upgrade the server/frontend to Zabbix 5.0+."
            )
        raise ZabbixCompatibilityError(
            f"Item key{feature_text} is too long for Zabbix API "
            f"{self.compatibility.raw_version}: {length} characters, "
            f"maximum {maximum}.{limited_hint}"
        )

    def execute(
        self,
        key,
        host=None,
        hostid=None,
        interval=30,
        timeout=60,
        item_timeout=None,
        interfaceid=None,
        debug=None,
        check_now=True,
    ):
        """Execute a passive-agent item and return a fresh value.

        ``timeout`` is the ZPT-side wait deadline. ``item_timeout`` is the
        per-item agent timeout on Zabbix versions that support it.

        A best-effort ``task.create`` / Check now request is issued after item
        creation. If the API user is not allowed to create Check-now tasks, or
        if the just-created item has not entered the server/proxy configuration
        cache yet, normal polling with ``delay=interval`` remains the fallback.
        """
        self._check_guard()
        debug = self.debug_default if debug is None else bool(debug)
        key = self.validate_key(key)
        timeout = self._normalize_timeout(timeout)

        if hostid is None:
            try:
                hostid = self._resolve_host(host)
            except requests.exceptions.Timeout as error:
                raise APICallTimeoutError(
                    "Zabbix API HTTP timeout while resolving the target host."
                ) from error

        self._debug(
            debug,
            "start "
            f"hostid={hostid} key={self._safe_key_preview(key)!r} "
            f"interval={interval}s wait_timeout={timeout}s "
            f"item_timeout={item_timeout!r} interfaceid={interfaceid or 'auto'}",
        )

        itemid = None
        started_wall = int(time.time()) - 1
        started_mono = time.monotonic()

        try:
            try:
                itemid = self._create_item(
                    hostid=hostid,
                    key=key,
                    interval=interval,
                    item_timeout=item_timeout,
                    interfaceid=interfaceid,
                    debug=debug,
                )
            except Exception as error:
                if not self._is_duplicate_key_error(error):
                    if isinstance(error, requests.exceptions.Timeout):
                        raise APICallTimeoutError(
                            "Zabbix API HTTP timeout during item.create."
                        ) from error
                    raise

                self._debug(debug, "item.create reported duplicate key; reusing existing item")
                self._check_guard()
                existing = self._find_existing_item(hostid=hostid, key=key)
                if existing is None:
                    raise RuntimeError(
                        f"Item key '{key}' already exists, but the existing "
                        "item could not be read through item.get."
                    ) from error

                baseline = ItemSnapshot.from_item(existing)
                self._validate_item_state(existing)
                check_result = (
                    self._schedule_check_now(
                        itemid=existing.get("itemid"),
                        timeout=timeout,
                        debug=debug,
                    )
                    if check_now
                    else CheckNowResult(attempted=False, scheduled=False)
                )

                return self._wait_existing_change(
                    itemid=existing.get("itemid"),
                    key=key,
                    baseline=baseline,
                    timeout=self._remaining_timeout(started_mono, timeout),
                    check_now=check_result,
                    debug=debug,
                )

            self._check_guard()
            self._debug(
                debug,
                f"temporary item created itemid={itemid} "
                f"elapsed={time.monotonic() - started_mono:.2f}s",
            )

            check_result = (
                self._schedule_check_now(
                    itemid=itemid,
                    timeout=timeout,
                    debug=debug,
                )
                if check_now
                else CheckNowResult(attempted=False, scheduled=False)
            )

            return self._wait_value(
                itemid=itemid,
                key=key,
                timeout=self._remaining_timeout(started_mono, timeout),
                not_before=started_wall,
                check_now=check_result,
                debug=debug,
            )

        except requests.exceptions.Timeout as error:
            raise APICallTimeoutError(
                "Zabbix API HTTP timeout while executing the temporary item."
            ) from error

        finally:
            if itemid:
                deleted = self._delete_item(itemid, hostid=hostid, key=key)
                self._debug(
                    debug,
                    f"temporary item cleanup itemid={itemid} "
                    f"status={'deleted' if deleted else 'journaled'}",
                )

    def _resolve_host(self, host):
        if not host:
            raise RuntimeError("Host is not specified.")
        hosts = self.client.host_get({
            "output": ["hostid", "host", "name"],
            "filter": {"host": [str(host)]},
        })
        if not hosts:
            hosts = self.client.host_get({
                "output": ["hostid", "host", "name"],
                "search": {"name": str(host)},
                "searchByAny": True,
            })
        if not hosts:
            raise RuntimeError(f"Host '{host}' not found.")
        return hosts[0]["hostid"]

    def _agent_interface(self, hostid):
        interfaces = self.client.call("hostinterface.get", {
            "hostids": [hostid],
            "filter": {"type": 1},
            "output": ["interfaceid", "main", "available", "error"],
        })
        if not interfaces:
            raise RuntimeError("Agent interface not found.")
        interfaces = sorted(
            interfaces,
            key=lambda item: str(item.get("main", "0")),
            reverse=True,
        )
        return interfaces[0]["interfaceid"]

    def _create_item(
        self,
        hostid,
        key,
        interval,
        item_timeout,
        interfaceid=None,
        debug=False,
    ):
        if not interfaceid:
            interfaceid = self._agent_interface(hostid)
        try:
            interval = max(1, int(interval))
        except (TypeError, ValueError):
            interval = 30

        short_key = str(key).replace("\n", " ")[:150]
        payload = {
            "name": f"{self.ITEM_PREFIX}:{self.session_id}:{short_key}",
            "key_": key,
            "hostid": str(hostid),
            "type": 0,
            "value_type": 4,
            "interfaceid": str(interfaceid),
            "delay": f"{interval}s",
        }
        if item_timeout is not None and self.supports_agent_item_timeout:
            try:
                item_timeout = int(item_timeout)
            except (TypeError, ValueError):
                item_timeout = 30
            payload["timeout"] = f"{max(1, min(item_timeout, 600))}s"

        self._debug(
            debug,
            "item.create "
            f"hostid={hostid} interfaceid={interfaceid} delay={payload['delay']} "
            f"value_type=text per_item_timeout={payload.get('timeout', 'server/proxy-global')}",
        )

        try:
            result = self.client.call("item.create", payload)
        except Exception as error:
            if "timeout" in payload and self._is_timeout_parameter_error(error):
                payload = dict(payload)
                payload.pop("timeout", None)
                self._timeout_fallback_used = True
                self._debug(
                    debug,
                    "item.create rejected per-item timeout; retrying with server/proxy global timeout",
                )
                result = self.client.call("item.create", payload)
            else:
                raise
        try:
            return str(result["itemids"][0])
        except (KeyError, IndexError, TypeError) as error:
            raise RuntimeError(f"item.create returned an invalid result: {result!r}") from error

    @staticmethod
    def _normalize_timeout(timeout, default=60):
        try:
            return max(1, int(timeout))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _remaining_timeout(started_mono, total_timeout):
        remaining = int(total_timeout - (time.monotonic() - started_mono) + 0.999)
        return max(1, remaining)

    def _get_item(self, itemid):
        try:
            items = self.client.item_get({
                "itemids": [itemid],
                "output": [
                    "itemid", "key_", "lastvalue", "lastclock", "error",
                    "state", "status",
                ],
            }) or []
        except requests.exceptions.Timeout as error:
            raise APICallTimeoutError(
                f"Zabbix API HTTP timeout during item.get for itemid={itemid}."
            ) from error
        return items[0] if items else None

    def _validate_item_state(self, item, require_enabled=True):
        snapshot = ItemSnapshot.from_item(item)
        if snapshot.error:
            message = snapshot.error.lower()
            prefix = (
                f"Agent check failed for '{item.get('key_', item.get('itemid'))}': "
            )

            if any(
                marker in message
                for marker in (
                    "timeout",
                    "timed out",
                    "time limit",
                )
            ):
                raise AgentTimeoutError(prefix + snapshot.error)

            if any(
                marker in message
                for marker in (
                    "unsupported item key",
                    "unknown metric",
                    "not supported",
                )
            ):
                raise UnsupportedItemError(prefix + snapshot.error)

            raise AgentCheckError(prefix + snapshot.error)

        if snapshot.state == "1":
            raise UnsupportedItemError(
                f"Agent check for '{item.get('key_', item.get('itemid'))}' "
                "became unsupported without an error message."
            )
        if require_enabled and snapshot.status != "0":
            raise RuntimeError(
                f"Item '{item.get('key_', item.get('itemid'))}' is disabled."
            )

    def _wait_value(
        self,
        itemid,
        key,
        timeout,
        not_before,
        check_now,
        debug=False,
    ):
        timeout = self._normalize_timeout(timeout)
        started = time.monotonic()
        last_snapshot = None
        missing_seen = False
        next_check_now_retry = started + 3
        # Newest lastclock observed during this execution. The temporary item
        # was created moments ago and had no data (lastclock=0), so any value
        # newer than everything seen before is data collected after creation.
        # This stays correct when the Zabbix server clock disagrees with the
        # local clock, where an absolute lastclock >= not_before comparison
        # would reject every arriving value until the deadline.
        max_clock_seen = 0
        debug_skew_note_shown = False

        while time.monotonic() - started < timeout:
            self._check_guard()
            if (
                check_now.attempted
                and not check_now.scheduled
                and check_now.cache_like_error
                and time.monotonic() >= next_check_now_retry
            ):
                retry = self._request_check_now(itemid, debug=debug)
                check_now = retry
                next_check_now_retry = time.monotonic() + 3

            item = self._get_item(itemid)
            if item is None:
                if not missing_seen:
                    self._debug(
                        debug,
                        f"itemid={itemid} not visible through item.get yet",
                    )
                    missing_seen = True
                time.sleep(_POLL_INTERVAL)
                continue

            self._validate_item_state(item)
            snapshot = ItemSnapshot.from_item(item)

            if snapshot != last_snapshot:
                self._debug_snapshot(debug, itemid, snapshot)
                last_snapshot = snapshot

            newly_observed = snapshot.lastclock > max_clock_seen
            if newly_observed:
                max_clock_seen = snapshot.lastclock

            clock_aligned = snapshot.lastclock >= not_before
            if snapshot.lastclock > 0 and (clock_aligned or newly_observed):
                skew = not_before - snapshot.lastclock
                if skew > 60:
                    # Throttled across executions at class level: recursive
                    # listings, enum and the Guard poller run many temporary
                    # items in a row, and one notice per command is spam.
                    now_mono = time.monotonic()
                    if now_mono - Executor._skew_notice_last >= _SKEW_NOTICE_INTERVAL:
                        Executor._skew_notice_last = now_mono
                        print(
                            f"[ZPT] Note: Zabbix server clock is {skew}s behind the local "
                            f"clock (lastclock={snapshot.lastclock}); the value is accepted "
                            "anyway because the temporary item was created moments ago. "
                            "Sync the server clock (NTP) to silence this notice."
                        )
                elif skew > 5 and debug and not debug_skew_note_shown:
                    debug_skew_note_shown = True
                    self._debug(
                        True,
                        f"clock skew detected server behind local by {skew}s "
                        f"(lastclock={snapshot.lastclock}, not_before={not_before})",
                    )
                skew_text = f" clock_skew={skew}s" if skew > 5 else ""
                self._debug(
                    debug,
                    f"fresh value received itemid={itemid} lastclock={snapshot.lastclock} "
                    f"wait_elapsed={time.monotonic() - started:.2f}s{skew_text}"
                )
                return item.get("lastvalue", "")

            time.sleep(_POLL_INTERVAL)

        self._raise_wait_timeout(
            itemid=itemid,
            key=key,
            timeout=timeout,
            check_now=check_now,
            snapshot=last_snapshot,
            new_item=True,
        )

    def _wait_existing_change(
        self,
        itemid,
        key,
        baseline,
        timeout,
        check_now,
        debug=False,
    ):
        if not itemid:
            raise RuntimeError(f"Existing item '{key}' has no itemid.")
        if baseline.status != "0":
            raise RuntimeError(
                f"Existing item '{key}' is disabled; refusing to return its "
                "possibly stale value."
            )

        timeout = self._normalize_timeout(timeout)
        started = time.monotonic()
        last_snapshot = baseline
        next_check_now_retry = started + 3
        self._debug(
            debug,
            f"existing item baseline itemid={itemid} lastclock={baseline.lastclock} "
            f"state={baseline.state} status={baseline.status}",
        )

        while time.monotonic() - started < timeout:
            self._check_guard()
            if (
                check_now.attempted
                and not check_now.scheduled
                and check_now.cache_like_error
                and time.monotonic() >= next_check_now_retry
            ):
                retry = self._request_check_now(itemid, debug=debug)
                check_now = retry
                next_check_now_retry = time.monotonic() + 3

            item = self._get_item(itemid)
            if item is None:
                time.sleep(_POLL_INTERVAL)
                continue

            self._validate_item_state(item)
            current = ItemSnapshot.from_item(item)

            if current != last_snapshot:
                self._debug_snapshot(debug, itemid, current)
                last_snapshot = current

            fresh_timestamp = current.lastclock > baseline.lastclock
            same_second_new_value = (
                current.lastclock == baseline.lastclock
                and current.lastvalue != baseline.lastvalue
            )

            if fresh_timestamp or same_second_new_value:
                self._debug(
                    debug,
                    f"fresh value received from existing item itemid={itemid} "
                    f"lastclock={current.lastclock} "
                    f"wait_elapsed={time.monotonic() - started:.2f}s",
                )
                return item.get("lastvalue", "")

            time.sleep(_POLL_INTERVAL)

        self._raise_wait_timeout(
            itemid=itemid,
            key=key,
            timeout=timeout,
            check_now=check_now,
            snapshot=last_snapshot,
            new_item=False,
        )

    def _raise_wait_timeout(
        self,
        itemid,
        key,
        timeout,
        check_now,
        snapshot,
        new_item,
    ):
        state_text = ""
        if snapshot is not None:
            state_text = (
                f" Final state: lastclock={snapshot.lastclock}, "
                f"state={snapshot.state}, status={snapshot.status}"
            )
            if snapshot.error:
                state_text += f", error={snapshot.error!r}"
            state_text += "."

        key_preview = self._safe_key_preview(key)

        kind = "temporary item" if new_item else "existing item"

        if check_now.attempted and not check_now.scheduled and check_now.cache_like_error:
            raise ConfigurationDelayError(
                f"Zabbix did not accept Execute now for {kind} '{key_preview}' "
                f"while it was unavailable in the runtime configuration cache. "
                f"No fresh value arrived within {timeout} seconds. "
                f"Check-now error: {check_now.error}.{state_text}"
            )

        if check_now.scheduled:
            check_text = (
                f"Execute now was scheduled"
                + (f" as task {check_now.taskid}" if check_now.taskid else "")
                + ", but"
            )
        elif check_now.attempted:
            check_text = (
                "Execute now was unavailable"
                + (f" ({check_now.error})" if check_now.error else "")
                + "; the normal item schedule also"
            )
        else:
            check_text = "The normal item schedule"

        raise ExecutionWaitTimeout(
            f"Execution wait timeout: {check_text} did not produce a fresh value "
            f"for {kind} '{key_preview}' within {timeout} seconds.{state_text}"
        )

    def _schedule_check_now(self, itemid, timeout, debug=False):
        # Initial best-effort attempt. If the newly created item has not yet
        # entered the server/proxy configuration cache, the wait loop retries
        # Check now while it simultaneously polls for a normal scheduled value.
        del timeout
        if not itemid:
            return CheckNowResult(attempted=False, scheduled=False)
        return self._request_check_now(itemid, debug=debug)

    def _request_check_now(self, itemid, debug=False):
        params = self._check_now_params(itemid)
        self._debug(debug, f"task.create Check now itemid={itemid}")

        try:
            result = self.client.call("task.create", params)
        except Exception as error:
            text = str(error).strip()
            cache_like = self._is_check_now_cache_error(error)
            permission = self._is_permission_error(error)
            self._debug(
                debug,
                "Check now rejected "
                f"itemid={itemid} cache_like={cache_like} permission={permission} "
                f"error={text!r}",
            )
            return CheckNowResult(
                attempted=True,
                scheduled=False,
                error=text,
                cache_like_error=cache_like,
                permission_error=permission,
            )

        taskids = []
        if isinstance(result, dict):
            taskids = result.get("taskids") or []

        taskid = str(taskids[0]) if taskids else None
        self._debug(
            debug,
            f"Check now accepted itemid={itemid} taskid={taskid or 'unknown'}",
        )
        return CheckNowResult(
            attempted=True,
            scheduled=True,
            taskid=taskid,
        )

    def _check_now_params(self, itemid):
        version = tuple(self.compatibility.version_tuple)

        # Zabbix 5.0.5 introduced the task object/request format used by
        # current versions.  Older APIs use {type: 6, itemids: [...]}.
        if version < (5, 0, 5):
            return {
                "type": 6,
                "itemids": [str(itemid)],
            }

        return [
            {
                "type": 6,
                "request": {
                    "itemid": str(itemid),
                },
            }
        ]

    def _find_existing_item(self, hostid, key):
        output = [
            "itemid", "hostid", "key_", "name", "lastvalue", "lastclock",
            "error", "state", "status", "value_type", "templateid", "delay",
        ]
        queries = [
            {"hostids": [hostid], "output": output, "filter": {"key_": [key]}},
            {"hostids": [hostid], "output": output, "search": {"key_": key}, "searchByAny": True},
        ]
        seen = set()
        for params in queries:
            try:
                items = self.client.item_get(params) or []
            except Exception:
                continue
            for item in items:
                itemid = str(item.get("itemid", ""))
                if itemid in seen:
                    continue
                seen.add(itemid)
                if str(item.get("key_", "")) == str(key):
                    return item
        return None

    def _delete_item(self, itemid, hostid=None, key=None):
        try:
            self.client.call("item.delete", [str(itemid)])
            return True
        except Exception as error:
            try:
                self.cleanup_journal.record(
                    itemid=str(itemid),
                    hostid=str(hostid or ""),
                    key=self._safe_key_preview(key),
                    session_id=self.session_id,
                    error=str(error),
                )
            except Exception as journal_error:
                LOGGER.error("Unable to record orphan item %s: %s", itemid, journal_error)
            LOGGER.warning(
                "Temporary Zabbix item %s could not be deleted and was added "
                "to the cleanup journal: %s", itemid, error,
            )
            return False

    def cleanup_orphans(self):
        return self.cleanup_journal.cleanup(self.client)

    def close(self):
        close = getattr(self.client, "close", None)
        if callable(close):
            close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    @staticmethod
    def _debug(enabled, message):
        if enabled:
            print(f"[EXEC DEBUG] {message}")

    @classmethod
    def _debug_snapshot(cls, enabled, itemid, snapshot):
        if not enabled:
            return
        error_text = f" error={snapshot.error!r}" if snapshot.error else ""
        cls._debug(
            True,
            f"itemid={itemid} lastclock={snapshot.lastclock} state={snapshot.state} "
            f"status={snapshot.status}{error_text}",
        )

    @staticmethod
    def _safe_key_preview(key):
        text = str(key or "")
        if text.lower().startswith("system.run["):
            return "system.run[<redacted>]"
        if len(text) > 200:
            return text[:197] + "..."
        return text

    @staticmethod
    def _is_duplicate_key_error(error):
        message = str(error).lower()
        return "already exists" in message and "key" in message

    @staticmethod
    def _is_timeout_parameter_error(error):
        message = str(error).lower()
        return "timeout" in message and any(
            marker in message
            for marker in ("unexpected parameter", "invalid parameter", "not supported")
        )

    @staticmethod
    def _is_permission_error(error):
        message = str(error).lower()
        return any(
            marker in message
            for marker in (
                "permission denied",
                "permissions to call",
                "no permissions",
                "not authorized",
                "not authorised",
                "access denied",
            )
        ) and "does not exist" not in message

    @staticmethod
    def _is_check_now_cache_error(error):
        message = str(error).lower()
        return any(
            marker in message
            for marker in (
                "does not exist",
                "not found",
                "referred object",
                "cannot find",
                "no such",
            )
        )
