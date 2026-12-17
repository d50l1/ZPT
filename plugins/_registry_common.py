# plugins/_registry_common.py
"""Shared helpers for registry-based plugins (regdump).

Not a plugin: the underscore prefix keeps the loader from registering it.
Contains the registry.* item-key builders/parsers, error classifiers and
host-targeting helpers formerly living in the removed regsearch plugin.
"""
from __future__ import annotations

import json
import re
from typing import List


def quote(s: str) -> str:
    return '"' + str(s).replace('"', r'\"') + '"'


_HIVE_ONLY_RE = re.compile(
    r"^(?:HKCR|HKCC|HKCU|HKCULS|HKLM|HKPD|HKPN|HKPT|HKU|"
    r"HKEY_CLASSES_ROOT|HKEY_CURRENT_CONFIG|HKEY_CURRENT_USER|"
    r"HKEY_CURRENT_USER_LOCAL_SETTINGS|HKEY_LOCAL_MACHINE|"
    r"HKEY_PERFORMANCE_DATA|HKEY_PERFORMANCE_NLSTEXT|"
    r"HKEY_PERFORMANCE_TEXT|HKEY_USERS)$",
    re.IGNORECASE,
)


def _registry_path_arg(path: str) -> str:
    """Return a registry path parameter suitable for Zabbix registry.* keys.

    Zabbix splits a registry key at the first backslash. A bare hive such as
    HKU/HKLM therefore has to be represented as HKU\\ / HKLM\\.
    """
    path = str(path).strip()
    if _HIVE_ONLY_RE.fullmatch(path):
        # Keep hive-only roots unquoted; otherwise the trailing backslash can
        # interfere with the closing quote in the item-key parser.
        return path + "\\"
    return quote(path)


def build_registry_key(root: str) -> str:
    return f"registry.get[{_registry_path_arg(root)},values]"


def build_registry_keys_key(root: str) -> str:
    return f"registry.get[{_registry_path_arg(root)},keys]"


def build_data_key(path: str, name: str) -> str:
    if name == "(Default)":
        name = ""
    return f"registry.data[{_registry_path_arg(path)},{quote(name)}]"


def parse_keys_result(raw: object, debug: bool = False) -> List[str]:
    """Parse registry.get[...,keys] JSON and return full registry paths.

    Zabbix key-discovery rows use ``fullkey`` and ``lastsubkey``.  Older or
    custom shapes using ``key``/``name`` are accepted as fallbacks.
    """
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            if debug:
                print("  [DEBUG] parse_keys_result: empty string")
            return []
        try:
            rows = json.loads(raw)
        except json.JSONDecodeError as e:
            if debug:
                print(f"  [DEBUG] parse_keys_result: JSON decode error: {e}")
                print(f"  [DEBUG] Raw response: {raw[:200]}...")
            return []
    else:
        rows = raw

    if not isinstance(rows, list):
        if debug:
            print(f"  [DEBUG] parse_keys_result: not a list: {type(rows)}")
        return []

    keys: List[str] = []
    seen = set()
    for item in rows:
        value = None
        if isinstance(item, str):
            value = item
        elif isinstance(item, dict):
            value = item.get("fullkey") or item.get("key") or item.get("name")
            if value is None:
                value = item.get("lastsubkey")

        if value is None:
            continue
        value = str(value).strip().rstrip("\\")
        if not value:
            continue
        folded = value.casefold()
        if folded in seen:
            continue
        seen.add(folded)
        keys.append(value)

    return keys


def is_not_found_error(error: Exception) -> bool:
    msg = str(error).lower()
    return (
        "cannot find the file" in msg or
        "не удается найти указанный файл" in msg or
        "not found" in msg or
        "no such file" in msg or
        "не найден" in msg
    )


def is_unsupported_error(error: Exception) -> bool:
    msg = str(error).lower()
    return "unsupported item key" in msg or "unknown metric" in msg


def resolve_targets(session, host_names, debug=False):
    """Resolve host names (or the selected host) into target host dicts."""
    if not host_names:
        sel = getattr(session, "selected_host", None)
        if sel is None:
            return [], []
        try:
            host_data = session.client.call("host.get", {
                "hostids": [sel.hostid],
                "output": ["hostid", "host", "name", "status"],
                "selectInterfaces": ["interfaceid", "type", "main"],
            })
            if debug:
                print(f"  [DEBUG] Selected host data: {host_data}")
            if host_data and isinstance(host_data, list) and len(host_data) > 0:
                return [host_data[0]], []
        except Exception as e:
            if debug:
                print(f"  [DEBUG] Error getting selected host: {e}")
        # fallback
        host_dict = {
            "hostid": sel.hostid,
            "host": sel.technical_name,
            "name": sel.visible_name,
            "status": sel.status,
            "interfaces": list(sel.interfaces),
        }
        return [host_dict], []

    if "all" in [h.lower() for h in host_names]:
        try:
            hosts = session.client.call("host.get", {
                "output": ["hostid", "host", "name", "status"],
                "filter": {"status": 0},
                "selectInterfaces": ["interfaceid", "type", "main"],
            })
            if debug:
                print(f"  [DEBUG] All hosts with interfaces: {[h.get('host') for h in (hosts or [])]}")
            return hosts or [], []
        except Exception as e:
            if debug:
                print(f"  [DEBUG] Error getting all hosts: {e}")
            return [], []

    targets = []
    skipped = []
    seen = set()
    for name in host_names:
        normalized = name.strip()
        if not normalized:
            continue
        try:
            hosts = session.client.call("host.get", {
                "output": ["hostid", "host", "name", "status"],
                "search": {"host": normalized},
                "searchByAny": True,
                "selectInterfaces": ["interfaceid", "type", "main"],
            })
            if debug:
                print(f"  [DEBUG] Search '{normalized}' result: {[h.get('host') for h in (hosts or [])]}")
            for h in (hosts or []):
                hname = h.get("host", h.get("name", ""))
                if hname.lower() != normalized.lower() and not normalized.lower() in hname.lower():
                    continue
                if h.get("hostid") in seen:
                    continue
                seen.add(h.get("hostid"))
                if str(h.get("status", "0")) != "0":
                    skipped.append({"host": hname, "reason": "disabled"})
                    continue
                targets.append(h)
        except Exception as e:
            if debug:
                print(f"  [DEBUG] Error searching '{normalized}': {e}")
            skipped.append({"host": normalized, "reason": f"error: {e}"})
    return targets, skipped


def get_agent_interface(session, host, debug=False):
    """Return the first agent interface id for a host dict (or None)."""
    hostid = host.get("hostid")
    if not hostid:
        return None
    try:
        result = session.client.call("hostinterface.get", {
            "hostids": [hostid],
            "filter": {"type": 1},
            "output": ["interfaceid", "type", "main"],
        })
        if debug:
            print(f"  [DEBUG] Interfaces for {host.get('host')}: {result}")
        if result and isinstance(result, list) and len(result) > 0:
            return result[0].get("interfaceid")
    except Exception as e:
        if debug:
            print(f"  [DEBUG] Error getting interface for {host.get('host')}: {e}")
    return None
