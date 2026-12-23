"""Arch Linux and derivatives (Manjaro, EndeavourOS, Garuda, Artix): pacman.
Not yet tested on a real system."""
from __future__ import annotations

from ...util import run
from ..base import Updates
from .base import LinuxPlatform, query_unowned


def parse_pacman_qu(out: str) -> list[str]:
    """`pacman -Qu` lines: `name old -> new`."""
    return [l.split()[0] for l in out.splitlines() if "->" in l]


class ArchPlatform(LinuxPlatform):
    data_key = "arch"  # commands, IDs and advice: knowledge/configs/linux/arch.toml

    # auto_updates stays None: rolling distributions deliberately don't upgrade unattended

    def pending_updates(self) -> Updates | None:
        # -Qu compares with the package lists from the last `pacman -Sy`/`-Syu` (no network, no root)
        rc, out, err = run(["pacman", "-Qu"], timeout=60)
        if rc == 1 and not err.strip():  # nothing to upgrade
            return Updates([], None)
        return Updates(parse_pacman_qu(out), None) if rc == 0 else None

    def unowned(self, files: list[str]) -> set[str] | None:
        return query_unowned(["pacman", "-Qo"], files)
