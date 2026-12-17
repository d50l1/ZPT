"""
Core package for Zabbix CLI.

Contains:
- Zabbix API client
- Session state
- Interactive shell
- Plugin loader
"""

from .client import ZabbixClient
from .session import Session
from .plugin_loader import PluginLoader

__all__ = [
    "ZabbixClient",
    "Session",
    "PluginLoader",
]
