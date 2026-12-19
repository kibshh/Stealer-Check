"""Debian and its derivatives (Ubuntu, Mint, Pop!_OS, elementary, Zorin, Kali, ...):
apt, dpkg, unattended-upgrades."""
from __future__ import annotations

import re
from pathlib import Path

from ...util import run, which
from ..base import Updates
from .base import LinuxPlatform


def parse_apt_upgradable(out: str) -> tuple[list[str], list[str]]:
    """`apt list --upgradable` -> (all package names, security package names)."""
    lines = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
    return [l.split("/")[0] for l in lines], [l.split("/")[0] for l in lines if "-security" in l]


def dpkg_owned(prefixes: tuple[str, ...]) -> set[str]:
    """Every dpkg-installed path under `prefixes`. Reading the .list files once is much
    faster than running `dpkg -S` per file."""
    owned: set[str] = set()
    info = Path("/var/lib/dpkg/info")
    if not info.is_dir():
        return owned
    for lst in info.glob("*.list"):
        try:
            for line in lst.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith(prefixes):
                    owned.add(line)
        except OSError:
            pass
    return owned


class DebianPlatform(LinuxPlatform):
    ids = {"debian", "ubuntu", "linuxmint", "pop", "elementary", "zorin", "kali", "raspbian", "neon", "deepin"}
    install_prefix = "sudo apt install"
    auto_updates_hint = "Run: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
    ssh_unit = "ssh"

    @property
    def upgrade_command(self) -> str:
        cmd = "sudo apt update && sudo apt upgrade"
        return cmd + ("   (also: sudo snap refresh, if you use snaps)" if which("snap") else "")

    def pending_updates(self) -> Updates | None:
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=60)  # reads apt's cache, no network
        if rc != 0:
            return None
        names, security = parse_apt_upgradable(out)
        return Updates(names, security)

    def auto_updates(self) -> bool:
        auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
        return bool(auto.exists() and re.search(r'Unattended-Upgrade\s+"1"', auto.read_text(errors="replace")))

    def reboot_needed(self) -> bool:
        return Path("/var/run/reboot-required").exists() or super().reboot_needed()

    def unowned(self, files: list[str]) -> set[str]:
        prefixes = tuple(sorted({str(Path(f).parent) + "/" for f in files}))
        owned = dpkg_owned(prefixes)
        return {f for f in files if f not in owned}
