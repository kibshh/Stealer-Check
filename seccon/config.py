"""Local configuration and data locations.

Everything personal (emails, scan results, account tracker) lives in the OS
user-data directory, never inside the git repository:

  Linux:   ~/.local/share/seccon
  Windows: %LOCALAPPDATA%\\seccon
  macOS:   ~/Library/Application Support/seccon

Set SECCON_DATA_DIR to override.
"""
from __future__ import annotations

import copy
import json
import os
import threading
from pathlib import Path

import platformdirs

APP_NAME = "seccon"

DEFAULTS: dict = {
    "emails": [],
    # extra folders to include in the quick antivirus scan
    "extra_scan_paths": [],
    # email -> ISO timestamp of the last successful HIBP lookup
    "hibp_checked_at": {},
}


def data_dir() -> Path:
    override = os.environ.get("SECCON_DATA_DIR")
    path = Path(override) if override else Path(platformdirs.user_data_dir(APP_NAME, appauthor=False))
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


class Config:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "config.json")
        self._lock = threading.Lock()
        self._data = copy.deepcopy(DEFAULTS)
        if self.path.exists():
            try:
                self._data.update(json.loads(self.path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass

    def get(self, key: str):
        with self._lock:
            return copy.deepcopy(self._data.get(key, DEFAULTS.get(key)))

    def set(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self._save()

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    @property
    def emails(self) -> list[str]:
        return [e for e in self.get("emails") if e]
