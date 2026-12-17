from __future__ import annotations

from contextlib import contextmanager

def compatibility(session):
    """Return the active API compatibility profile, when available."""
    return getattr(session, "compatibility", None) or getattr(
        getattr(session, "client", None), "compatibility", None
    )

def parse_int(value, name, minimum, maximum):
    try:
        number = int(value)
    except (TypeError, ValueError):
        print(f"Invalid {name}: {value}")
        return None
    if not minimum <= number <= maximum:
        print(f"{name} must be between {minimum} and {maximum}.")
        return None
    return number

def parse_slow(value):
    aliases = {
        "ask": "ask",
        "yes": "yes", "y": "yes", "true": "yes", "1": "yes",
        "no": "no", "n": "no", "false": "no", "0": "no",
    }
    result = aliases.get(str(value).strip().lower())
    if result is None:
        print("slow must be ask, yes, or no.")
    return result

def confirm_slow(mode, host_names, *, singular=False):
    if mode == "yes":
        return True
    if mode == "no":
        return False

    names = sorted((str(name) for name in host_names), key=str.casefold)
    print()
    if singular:
        prompt = (
            f"Continue slow segmented search on {', '.join(names)}? "
            "This may take a long time [y/N]: "
        )
    else:
        print("Deferred slow host(s): " + ", ".join(names))
        print(
            "Their recursive vfs.dir.get result was too large. Continuing "
            "uses many sequential temporary items and may take a long time."
        )
        prompt = f"Continue checking these {len(names)} slow host(s) [y/N]: "
    try:
        answer = input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.strip().lower() in {"y", "yes"}

def available_agent_hosts(session, *, require_available=True):
    """Return API-shaped enabled hosts plus hosts skipped for interface issues."""
    hosts, skipped = [], []
    for selected in session.hosts.list():
        if selected.status != "0":
            continue
        host = session.hosts.to_api_dict(selected)
        interfaces = [
            item for item in host.get("interfaces", [])
            if str(item.get("type")) == "1"
        ]
        if not interfaces:
            skipped.append({
                "host": selected.technical_name,
                "reason": "Zabbix agent interface not found",
            })
            continue
        if require_available:
            usable = [
                item for item in interfaces
                if str(item.get("available", "0")) != "2"
            ]
            if not usable:
                reason = next(
                    (item.get("error") for item in interfaces if item.get("error")),
                    "agent interface is unavailable",
                )
                skipped.append({"host": selected.technical_name, "reason": reason})
                continue
        hosts.append(host)
    return hosts, skipped

@contextmanager
def worker_executor(session):
    executor = session.clone_executor()
    try:
        yield executor
    finally:
        executor.close()

def quote_item_parameter(value):
    value = str(value)
    if not value:
        return '""'
    if not any(character in value for character in (",", "]", '"')):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_bool(value, name="value"):
    aliases = {
        "yes": True,
        "y": True,
        "true": True,
        "1": True,
        "on": True,
        "no": False,
        "n": False,
        "false": False,
        "0": False,
        "off": False,
    }
    result = aliases.get(str(value).strip().lower())
    if result is None:
        print(f"{name} must be yes/no, true/false, 1/0, or on/off.")
    return result


def parse_timeout(value, default=60, minimum=1, maximum=1800):
    if value is None or str(value).strip() == "":
        return int(default)
    return parse_int(value, "timeout", minimum, maximum)


def executor_debug(session, explicit=None):
    """Return explicit debug state or the shell-wide executor debug state."""
    if explicit is not None:
        return bool(explicit)

    executor = getattr(session, "executor", None)
    if executor is not None:
        return bool(getattr(executor, "debug_default", False))

    get_context = getattr(session, "get_context", None)
    if callable(get_context):
        return bool(get_context("executor.debug", False))

    return False


def resolve_hostid(session, host=None, hostid=None):
    """Resolve hostid while reusing the selected host whenever possible."""
    if hostid is not None:
        return str(hostid)

    selected_host = getattr(session, "current_host", None)
    selected_hostid = getattr(session, "current_hostid", None)

    if selected_hostid and (host is None or str(host) == str(selected_host)):
        return str(selected_hostid)

    if host is None:
        raise RuntimeError("Host is not specified.")

    service = getattr(session, "hosts", None)
    exact = getattr(service, "exact", None)
    if callable(exact):
        matches = exact(str(host)) or []
        if len(matches) == 1:
            return str(matches[0].hostid)

    raise RuntimeError(f"Host '{host}' not found or is ambiguous.")


def execute_temp_item(
    session,
    *,
    key,
    executor=None,
    host=None,
    hostid=None,
    interfaceid=None,
    interval=1,
    timeout=60,
    item_timeout=None,
    debug=None,
    check_now=True,
):
    """Shared temporary-item execution path used by plugins.

    It centralizes selected-host reuse, timeout forwarding, per-item timeout,
    Execute-now behavior, and executor debug selection.
    """
    executor = executor or getattr(session, "executor", None)
    if executor is None:
        raise RuntimeError("Executor is unavailable.")

    if host is None:
        host = getattr(session, "current_host", None)

    if hostid is None:
        selected_host = getattr(session, "current_host", None)
        selected_hostid = getattr(session, "current_hostid", None)
        if selected_hostid and (host is None or str(host) == str(selected_host)):
            hostid = selected_hostid

    kwargs = {
        "key": key,
        "host": host,
        "hostid": hostid,
        "interfaceid": interfaceid,
        "interval": interval,
        "timeout": timeout,
        "item_timeout": item_timeout,
        "debug": executor_debug(session, debug),
        "check_now": check_now,
    }

    # Older Executor revisions may not yet understand the newer optional
    # arguments.  Keep one compatibility fallback so mixed deployments do not
    # fail merely because one helper was updated first.
    while True:
        try:
            return executor.execute(**kwargs)
        except TypeError as error:
            text = str(error)
            removed = False
            for optional in ("check_now", "debug", "item_timeout"):
                if optional in text and optional in kwargs:
                    kwargs.pop(optional, None)
                    removed = True
            if not removed:
                raise


def format_execution_error(error):
    """Return a concise user-facing label for Executor failures."""
    category = getattr(error, "category", "")
    labels = {
        "agent": "agent check failed",
        "agent-timeout": "agent/server check timeout",
        "unsupported-item": "unsupported item",
        "api-timeout": "Zabbix API HTTP timeout",
        "configuration-delay": "configuration/cache delay",
        "wait-timeout": "execution wait timeout",
        "executor": "executor error",
    }
    label = labels.get(category)
    text = str(error).strip() or error.__class__.__name__
    return f"{label}: {text}" if label else text
