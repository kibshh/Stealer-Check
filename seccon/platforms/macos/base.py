"""macOS: only browser locations so far. Every system check falls back to the
"unknown" defaults in platforms/base.py."""
from __future__ import annotations

from pathlib import Path

from ...util import HOME
from ..base import Platform


class MacOSPlatform(Platform):
    family = "macos"
    has_unix_permissions = True

    @property
    def name(self) -> str:
        return "macOS"

    def chromium_roots(self) -> list[tuple[str, Path]]:
        sup = HOME / "Library" / "Application Support"
        return [
            ("Chrome", sup / "Google" / "Chrome"),
            ("Edge", sup / "Microsoft Edge"),
            ("Brave", sup / "BraveSoftware" / "Brave-Browser"),
            ("Chromium", sup / "Chromium"),
        ]

    def firefox_roots(self) -> list[Path]:
        return [HOME / "Library" / "Application Support" / "Firefox"]
