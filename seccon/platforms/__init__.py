"""Platform adapters: everything that depends on the OS or Linux distribution.

`current()` detects the system once and returns the matching adapter. Checks get
it as `ctx.platform` and never branch on the OS themselves.

Linux adapters are chosen from /etc/os-release: first by ID, then by each entry
of ID_LIKE, so derivatives (Mint -> ubuntu debian, Rocky -> rhel fedora,
Manjaro -> arch) use their parent's adapter. Unknown distributions get the
generic LinuxPlatform, whose package-manager features report "unknown"."""
from __future__ import annotations

from functools import lru_cache

from ..util import PLATFORM
from .base import AntivirusReport, Firewall, Issue, Platform, Updates
from .linux import DISTROS, LinuxPlatform
from .macos import MacOSPlatform
from .windows import WindowsPlatform

__all__ = ["current", "select", "read_os_release", "Platform", "Issue", "Updates", "Firewall", "AntivirusReport"]


def read_os_release() -> dict:
    try:
        import platform
        return platform.freedesktop_os_release()
    except (OSError, AttributeError):
        return {}


def select(family: str, os_release: dict | None = None) -> Platform:
    """Pick the adapter for an OS family and (on Linux) an os-release mapping."""
    if family == "windows":
        return WindowsPlatform()
    if family == "macos":
        return MacOSPlatform()
    os_release = os_release or {}
    candidates = [os_release.get("ID", "")] + os_release.get("ID_LIKE", "").split()
    for distro_id in candidates:
        for cls in DISTROS:
            if distro_id in cls.distro_ids():
                return cls(os_release)
    return LinuxPlatform(os_release)


@lru_cache(maxsize=1)
def current() -> Platform:
    return select(PLATFORM, read_os_release() if PLATFORM == "linux" else None)
