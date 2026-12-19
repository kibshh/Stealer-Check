"""openSUSE Leap / Tumbleweed and SUSE Linux Enterprise: zypper, rpm.
Not yet tested on a real system."""
from __future__ import annotations

from ...util import run
from ..base import Updates
from .base import LinuxPlatform, query_unowned


def parse_zypper_list_updates(out: str) -> list[str]:
    """`zypper list-updates` table rows: `v | repo | name | current | available | arch`."""
    names = []
    for line in out.splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 6 and cols[0] == "v":
            names.append(cols[2])
    return names


class OpenSUSEPlatform(LinuxPlatform):
    ids = {"opensuse", "opensuse-leap", "opensuse-tumbleweed", "suse", "sles", "sled"}
    install_prefix = "sudo zypper install"
    ssh_unit = "sshd"

    @property
    def upgrade_command(self) -> str:
        # Tumbleweed is rolling and is upgraded with `dup`; Leap and SLE with `update`
        return "sudo zypper dup" if "tumbleweed" in self.id else "sudo zypper update"

    def pending_updates(self) -> Updates | None:
        # --no-refresh: use the cached repository data (no network, no root)
        rc, out, _ = run(["zypper", "--non-interactive", "--no-refresh", "list-updates"], timeout=120)
        return Updates(parse_zypper_list_updates(out), None) if rc == 0 else None

    def reboot_needed(self) -> bool:
        if run(["zypper", "needs-rebooting"], timeout=30)[0] == 102:  # 102 = reboot needed
            return True
        return super().reboot_needed()

    def unowned(self, files: list[str]) -> set[str] | None:
        return query_unowned(["rpm", "-qf"], files)
