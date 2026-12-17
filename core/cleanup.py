from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from core.paths import ORPHAN_ITEMS_FILE, ensure_directories
from typing import Any

class CleanupJournal:
    """Persistent journal for temporary items that could not be deleted."""

    def __init__(self, path: str | Path | None = None):
        ensure_directories()
        self.path = Path(path) if path else ORPHAN_ITEMS_FILE

    def record(self, **entry: Any) -> None:
        payload = {
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            **entry,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                entries.append(value)
        return entries

    def rewrite(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            self.path.unlink(missing_ok=True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def cleanup(self, client) -> tuple[int, list[dict[str, Any]]]:
        remaining: list[dict[str, Any]] = []
        removed = 0
        seen: set[str] = set()
        for entry in self.read():
            itemid = str(entry.get("itemid") or "")
            if not itemid or itemid in seen:
                continue
            seen.add(itemid)
            try:
                client.call("item.delete", [itemid])
                removed += 1
            except Exception as error:
                entry["last_cleanup_error"] = str(error)
                remaining.append(entry)
        self.rewrite(remaining)
        return removed, remaining
