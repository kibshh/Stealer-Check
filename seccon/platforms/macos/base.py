"""macOS: browser locations come from knowledge/configs/browsers/; every system check
falls back to the "unknown" defaults in platforms/base.py."""
from __future__ import annotations

from ..base import Platform


class MacOSPlatform(Platform):
    family = "macos"
    has_unix_permissions = True

    @property
    def name(self) -> str:
        return "macOS"
