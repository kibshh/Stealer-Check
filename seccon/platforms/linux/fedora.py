"""Fedora and the Red Hat family (RHEL, CentOS Stream, Rocky, AlmaLinux, Oracle Linux):
dnf, rpm, dnf-automatic. Not yet tested on a real system."""
from __future__ import annotations

import re

from ...util import run, which
from ..base import Updates
from .base import LinuxPlatform, query_unowned

_NEVRA = re.compile(r"^\S+-[^-\s]+-[^-\s]+\.[A-Za-z0-9_]+$")  # name-version-release.arch


def parse_dnf_check_update(out: str) -> list[str]:
    """`dnf -q check-update` lines look like `name.arch  version  repo`."""
    names = []
    for line in out.splitlines():
        parts = line.split()
        if line[:1].isspace() or len(parts) != 3 or "." not in parts[0]:
            continue
        if line.lower().startswith(("obsoleting", "security:", "last metadata")):
            continue
        names.append(parts[0].rsplit(".", 1)[0])
    return names


def parse_dnf_security(out: str) -> list[str]:
    """Security advisories -> package NEVRAs. dnf4 prints `ID  Important/Sec.  nevra`,
    dnf5 prints `ID  security  Important  nevra  date`, so match by token, not column."""
    names = []
    for line in out.splitlines():
        toks = line.split()
        if len(toks) < 3 or not any(t.lower() == "security" or t.lower().endswith("/sec.") for t in toks[1:]):
            continue
        pkg = next((t for t in toks[1:] if _NEVRA.match(t)), None)
        if pkg:
            names.append(pkg)
    return names


class FedoraPlatform(LinuxPlatform):
    ids = {"fedora", "rhel", "centos", "rocky", "almalinux", "ol"}
    install_prefix = "sudo dnf install"
    package_renames = {"clamav": ["clamav", "clamav-update"]}  # freshclam is in clamav-update
    upgrade_command = "sudo dnf upgrade"
    auto_updates_hint = ("Turn on automatic updates in your software center, or install and enable dnf-automatic "
                         "(sudo dnf install dnf-automatic, then sudo systemctl enable --now dnf-automatic-install.timer)")
    ssh_unit = "sshd"

    def pending_updates(self) -> Updates | None:
        # -C: cache only. The console makes no network requests besides the breach lookup.
        rc, out, _ = run(["dnf", "-q", "-C", "check-update"], timeout=120)
        if rc not in (0, 100):  # 100 = updates available
            return None
        names = parse_dnf_check_update(out) if rc == 100 else []
        rc2, out2, _ = run(["dnf", "-q", "-C", "updateinfo", "list", "--security"], timeout=120)
        return Updates(names, parse_dnf_security(out2) if rc2 == 0 else None)

    def auto_updates(self) -> bool | None:
        for unit in ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"):
            if run(["systemctl", "is-enabled", "--quiet", unit], timeout=10)[0] == 0:
                return True
        rc, out, _ = run(["gsettings", "get", "org.gnome.software", "download-updates"], timeout=10)
        return out.strip() == "true" if rc == 0 else None  # other desktops: can't tell

    def reboot_needed(self) -> bool:
        if which("needs-restarting") and run(["needs-restarting", "-r"], timeout=30)[0] == 1:
            return True
        return super().reboot_needed()

    def unowned(self, files: list[str]) -> set[str] | None:
        return query_unowned(["rpm", "-qf"], files)
