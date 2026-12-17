from __future__ import annotations

import getpass
import os
import tempfile
from pathlib import Path

APP_NAME = "zpt"
HOME = Path.home()


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(value).expanduser() if value else default


DATA_HOME = _env_path("XDG_DATA_HOME", HOME / ".local" / "share")
STATE_HOME = _env_path("XDG_STATE_HOME", HOME / ".local" / "state")
CACHE_HOME = _env_path("XDG_CACHE_HOME", HOME / ".cache")

_runtime_env = os.environ.get("XDG_RUNTIME_DIR")
if _runtime_env:
    RUNTIME_BASE = Path(_runtime_env).expanduser()
else:
    identity = str(getattr(os, "getuid", lambda: getpass.getuser())())
    RUNTIME_BASE = Path(tempfile.gettempdir()) / f"{APP_NAME}-{identity}"

DATA_DIR = DATA_HOME / APP_NAME
STATE_DIR = STATE_HOME / APP_NAME
CACHE_DIR = CACHE_HOME / APP_NAME
RUNTIME_DIR = RUNTIME_BASE / APP_NAME if _runtime_env else RUNTIME_BASE

DOWNLOADS_DIR = DATA_DIR / "downloads"
REPORTS_DIR = DATA_DIR / "reports"
LOGS_DIR = STATE_DIR / "logs"
HISTORY_FILE = STATE_DIR / "history"
ORPHAN_ITEMS_FILE = STATE_DIR / "orphan_items.jsonl"
SMB_AUDIT_LOG = LOGS_DIR / "smb_transfer.log"
SMB_STAGE_DIR = RUNTIME_DIR / "smb_stage"


def ensure_directories() -> None:
    """Create writable user directories outside the installed package."""
    directories = (
        DATA_DIR,
        STATE_DIR,
        CACHE_DIR,
        RUNTIME_DIR,
        DOWNLOADS_DIR,
        REPORTS_DIR,
        LOGS_DIR,
        SMB_STAGE_DIR,
    )
    for directory in directories:
        directory.mkdir(parents=True, exist_ok=True)
        try:
            directory.chmod(0o700)
        except OSError:
            pass
