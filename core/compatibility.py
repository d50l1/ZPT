from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

MIN_SUPPORTED_API = (4, 0)
LONG_ITEM_KEY_VERSION = (5, 0)
AGENT_ITEM_TIMEOUT_VERSION = (7, 0)
# Zabbix 8.0 LTS: API access is disabled for all user roles by default
# (ZBXNEXT-10469). Capability-wise 8.x behaves like 7.x for ZPT purposes.
API_ACCESS_OFF_VERSION = (8, 0)

@dataclass(frozen=True)
class APICompatibility:
    """Capabilities derived from the detected Zabbix API version."""

    raw_version: str
    version_tuple: Tuple[int, int, int]
    profile: str
    max_item_key_length: int
    supports_agent_item_timeout: bool
    supports_long_item_keys: bool
    supports_vfs_dir_get: bool
    supports_registry_items: bool
    supports_smb_transfer: bool
    supports_full_enum: bool
    notes: Tuple[str, ...] = ()

    @classmethod
    def from_version(cls, version) -> "APICompatibility":
        major = int(getattr(version, "major", 0))
        minor = int(getattr(version, "minor", 0))
        patch = int(getattr(version, "patch", 0))
        raw = str(getattr(version, "raw", f"{major}.{minor}.{patch}"))
        current = (major, minor)

        if current < MIN_SUPPORTED_API:
            raise RuntimeError(
                f"Zabbix API {raw} is not supported. "
                "The minimum supported API version is 4.0."
            )

        if current < LONG_ITEM_KEY_VERSION:
            return cls(
                raw_version=raw,
                version_tuple=(major, minor, patch),
                profile="Zabbix 4.x limited",
                max_item_key_length=256,
                supports_agent_item_timeout=False,
                supports_long_item_keys=False,
                supports_vfs_dir_get=False,
                supports_registry_items=False,
                supports_smb_transfer=False,
                supports_full_enum=False,
                notes=(
                    "Temporary item keys are limited to 256 characters.",
                    "vfs.dir.get is unavailable before Zabbix 6.0; ls/find use a short system.run fallback.",
                    "SMB upload/download is disabled because generated system.run keys exceed the limit.",
                    "enum is forced to limited mode; short system.run commands remain available.",
                    "Agent checks use the server/proxy global timeout.",
                ),
            )

        if current < (6, 0):
            return cls(
                raw_version=raw,
                version_tuple=(major, minor, patch),
                profile="Zabbix 5.x legacy-agent-keys",
                max_item_key_length=2048,
                supports_agent_item_timeout=False,
                supports_long_item_keys=True,
                supports_vfs_dir_get=False,
                supports_registry_items=False,
                supports_smb_transfer=True,
                supports_full_enum=True,
                notes=(
                    "vfs.dir.get is unavailable before Zabbix 6.0; ls/find use system.run fallback.",
                    "find host=all uses the system.run compatibility fallback on each host.",
                    "Agent checks use the server/proxy global timeout; item-level timeout is omitted.",
                ),
            )

        if current < AGENT_ITEM_TIMEOUT_VERSION:
            return cls(
                raw_version=raw,
                version_tuple=(major, minor, patch),
                profile="Zabbix 6.x standard",
                max_item_key_length=2048,
                supports_agent_item_timeout=False,
                supports_long_item_keys=True,
                supports_vfs_dir_get=True,
                supports_registry_items=current >= (6, 2),
                supports_smb_transfer=True,
                supports_full_enum=True,
                notes=(
                    "Agent checks use the server/proxy global timeout; item-level timeout is omitted.",
                ),
            )

        if current >= API_ACCESS_OFF_VERSION:
            return cls(
                raw_version=raw,
                version_tuple=(major, minor, patch),
                profile="Zabbix 8.x+ full",
                max_item_key_length=2048,
                supports_agent_item_timeout=True,
                supports_long_item_keys=True,
                supports_vfs_dir_get=True,
                supports_registry_items=True,
                supports_smb_transfer=True,
                supports_full_enum=True,
                notes=(
                    "Zabbix 8.0 disables API access for all user roles by "
                    "default (ZBXNEXT-10469); enable 'Access to API' for the "
                    "user's role (Users -> User roles -> Permissions).",
                ),
            )

        return cls(
            raw_version=raw,
            version_tuple=(major, minor, patch),
            profile="Zabbix 7.x full",
            max_item_key_length=2048,
            supports_agent_item_timeout=True,
            supports_long_item_keys=True,
            supports_vfs_dir_get=True,
            supports_registry_items=True,
            supports_smb_transfer=True,
            supports_full_enum=True,
            notes=(),
        )

    @property
    def limited(self) -> bool:
        return not self.supports_full_enum

    def supports(self, feature: str) -> bool:
        mapping = {
            "agent_item_timeout": self.supports_agent_item_timeout,
            "long_item_keys": self.supports_long_item_keys,
            "vfs_dir_get": self.supports_vfs_dir_get,
            "registry_items": self.supports_registry_items,
            "smb_transfer": self.supports_smb_transfer,
            "full_enum": self.supports_full_enum,
        }
        if feature not in mapping:
            raise KeyError(f"Unknown compatibility feature: {feature}")
        return mapping[feature]

    def summary(self) -> str:
        timeout = "per-item" if self.supports_agent_item_timeout else "server/proxy global"
        return (
            f"{self.profile}; item key <= {self.max_item_key_length}; "
            f"agent timeout: {timeout}"
        )
