from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True)
class SelectedHost:
    hostid: str
    technical_name: str
    visible_name: str
    status: str = "0"
    interfaces: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    proxyid: str | None = None

    @classmethod
    def from_api(cls, host: dict[str, Any]) -> "SelectedHost":
        technical = str(host.get("host") or "").strip()
        visible = str(host.get("name") or technical).strip()
        return cls(
            hostid=str(host.get("hostid") or ""),
            technical_name=technical,
            visible_name=visible,
            status=str(host.get("status", "0")),
            interfaces=tuple(host.get("interfaces") or ()),
            proxyid=(str(host.get("proxyid")) if host.get("proxyid") else None),
        )

    def __str__(self) -> str:
        return self.technical_name

    @property
    def display_name(self) -> str:
        if self.visible_name and self.visible_name != self.technical_name:
            return f"{self.technical_name} ({self.visible_name})"
        return self.technical_name
