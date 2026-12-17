from __future__ import annotations

import time
from typing import Iterable

from core.models import SelectedHost

class HostService:
    """Version-neutral host lookup and short-lived host list cache."""

    CACHE_TTL = 30.0

    def __init__(self, client):
        self.client = client
        self._hosts: list[SelectedHost] = []
        self._loaded_at = 0.0

    def invalidate(self) -> None:
        self._hosts = []
        self._loaded_at = 0.0

    def list(self, refresh: bool = False) -> list[SelectedHost]:
        if (
            not refresh
            and self._hosts
            and time.monotonic() - self._loaded_at < self.CACHE_TTL
        ):
            return list(self._hosts)

        rows = self.client.host_get({
            "output": ["hostid", "host", "name", "status", "proxyid"],
            "selectInterfaces": [
                "interfaceid", "type", "main", "available", "error",
                "ip", "dns", "useip", "port",
            ],
            "sortfield": "host",
            "sortorder": "ASC",
        }) or []
        self._hosts = [SelectedHost.from_api(row) for row in rows]
        self._loaded_at = time.monotonic()
        return list(self._hosts)

    def get_by_id(self, hostid: str, refresh: bool = False) -> SelectedHost | None:
        hostid = str(hostid)
        for host in self.list(refresh=refresh):
            if host.hostid == hostid:
                return host
        return None

    def exact(self, name: str) -> list[SelectedHost]:
        needle = str(name).casefold()
        return [
            host for host in self.list()
            if host.technical_name.casefold() == needle
            or host.visible_name.casefold() == needle
        ]

    def partial(self, name: str) -> list[SelectedHost]:
        needle = str(name).casefold()
        return [
            host for host in self.list()
            if needle in host.technical_name.casefold()
            or needle in host.visible_name.casefold()
        ]

    @staticmethod
    def agent_interface(host: SelectedHost) -> dict | None:
        candidates = [
            item for item in host.interfaces
            if str(item.get("type")) == "1"
        ]
        if not candidates:
            return None
        candidates.sort(
            key=lambda item: (str(item.get("main", "0")), str(item.get("available", "0"))),
            reverse=True,
        )
        return candidates[0]

    @staticmethod
    def to_api_dict(host: SelectedHost) -> dict:
        return {
            "hostid": host.hostid,
            "host": host.technical_name,
            "name": host.visible_name,
            "status": host.status,
            "proxyid": host.proxyid,
            "interfaces": list(host.interfaces),
        }
