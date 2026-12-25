"""The platform interface. Checks talk only to these methods; everything that
depends on the operating system or Linux distribution lives in a subclass
(seccon/platforms/linux/*, windows/*, macos/*).

Every method has a safe default meaning "unknown / not supported here", so a
check on an unrecognised system degrades to "skipped" or an info finding
instead of guessing or crashing.

Plain facts (folders, file names, commands) come from seccon/knowledge/configs/<topic>/*.toml; the
adapter only knows how to read them for its OS (os_paths, expand_path)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .. import datafiles
from ..util import HOME


@dataclass
class Issue:
    """A platform-specific problem the adapter found; the check turns it into a finding."""
    severity: str
    title: str
    detail: str = ""
    recommendation: str = ""


@dataclass
class Updates:
    names: list[str] = field(default_factory=list)   # packages with an update waiting
    security: list[str] | None = None                # None = this system can't tell which are security fixes
    last_update_days: int | None = None              # systems that report "days since last update" instead (Windows)


@dataclass
class Firewall:
    on: bool | None        # None = can't tell (e.g. raw nftables rules need root to read)
    tool: str = ""         # "ufw", "firewalld", "Windows Firewall", ...; "" = no firewall found
    detail: str = ""
    enable_hint: str = ""  # exact steps to turn it on
    off_severity: str | None = None  # fixed severity when off; None = medium if something listens, else low


@dataclass
class AntivirusReport:
    status: str = "ok"                                  # ok | skipped | error
    message: str = ""
    issues: list[Issue] = field(default_factory=list)   # scanner missing, protection off, old signatures, ...
    infected: list[dict] = field(default_factory=list)  # {file, signature, pua: bool, removed: bool | None}
    clean_detail: str = ""                              # shown as "No malware found" detail
    data: dict = field(default_factory=dict)            # engine-specific details for the page


class Platform:
    family = "unknown"          # linux | windows | macos
    ids: set[str] = set()       # os-release IDs this adapter handles (Linux distros)
    has_unix_permissions = False

    def __init__(self, os_release: dict | None = None):
        self.os_release = os_release or {}

    # ---- identity -------------------------------------------------------------
    @property
    def id(self) -> str:
        return self.os_release.get("ID", self.family)

    @property
    def name(self) -> str:
        """Readable name for page text, e.g. 'Fedora Linux 41'."""
        return self.os_release.get("PRETTY_NAME") or self.os_release.get("NAME") or self.family.capitalize()

    # ---- packages -------------------------------------------------------------
    install_prefix: str | None = None              # "sudo apt install"
    package_renames: dict[str, list[str]] = {}     # Debian name -> this system's package names
    not_packaged: set[str] = set()                 # not in the official repositories
    upgrade_command: str | None = None

    def install_command(self, *pkgs: str) -> str | None:
        """Exact install command, or None if unknown."""
        if not self.install_prefix:
            return None
        names = [n for p in pkgs if p not in self.not_packaged for n in self.package_renames.get(p, [p])]
        return f"{self.install_prefix} {' '.join(names)}" if names else None

    def install_hint(self, *pkgs: str) -> str:
        """Install advice as a sentence."""
        cmd = self.install_command(*pkgs)
        missing = [p for p in pkgs if p in self.not_packaged]
        if cmd is None and not missing:
            return f"Install {', '.join(pkgs)} with your system's package manager or software center."
        text = f"Run: {cmd}" if cmd else ""
        if missing:
            text += (" " if text else "") + (f"({', '.join(missing)} is not in the official repositories; "
                                             "install it from the community repository or skip it.)")
        return text

    def upgrade_hint(self) -> str:
        return f"Run: {self.upgrade_command}" if self.upgrade_command else "Install the updates with your system's software updater."

    def pending_updates(self) -> Updates | None:
        return None

    def auto_updates(self) -> bool | None:
        return None

    auto_updates_hint = "Turn on automatic security updates in your system settings."

    def reboot_needed(self) -> bool:
        return False

    # ---- hardening ------------------------------------------------------------
    def firewall(self) -> Firewall:
        return Firewall(on=None)

    def disk_encrypted(self) -> bool | None:
        return None

    disk_encryption_hint = "Turn on full-disk encryption in your system settings."

    def os_specific_hardening(self, listening: list[dict]) -> list[Issue]:
        """Items that only exist on this OS (SSH server config, UAC, ...)."""
        return []

    # ---- autostart / persistence ----------------------------------------------
    def autostart_entries(self) -> list[dict]:
        """[{where, name, command, path, base(severity), reason?}]"""
        return []

    # ---- antivirus --------------------------------------------------------------
    def antivirus_scan(self, full: bool, extra_paths: list[str]) -> AntivirusReport | None:
        return None

    def clamd_setup_steps(self) -> list[dict]:
        """Steps ({"text", optional "command"}) to set up the ClamAV daemon for faster scans and keep
        its signatures updated; [] = no such option on this OS."""
        return []

    # ---- processes ----------------------------------------------------------------
    def process_exe(self, pid: int, exe: str) -> str:
        """The executable path, keeping markers like Linux's ' (deleted)'."""
        return exe

    def classify_exe(self, exe: str) -> tuple[str, str] | None:
        """(severity, reason) if the program's location looks like malware staging."""
        return None

    def is_fake_kernel_thread(self, exe: str, cmd: str) -> bool:
        return False

    def review_unsigned(self, flagged: list[dict]) -> None:
        """Resolve 'unsigned?' entries (Windows: Authenticode). Default: nothing to do."""

    # ---- paths from the data files ----------------------------------------------------
    def path_variables(self) -> dict[str, Path]:
        """%NAME% placeholders this OS understands in data-file paths (Windows: APPDATA, ...)."""
        return {}

    def expand_path(self, text: str) -> Path:
        """'~/x' -> home/x; '%APPDATA%/x' -> the folder that variable names on this OS."""
        for var, folder in self.path_variables().items():
            text = text.replace(f"%{var}%", str(folder))
        if text == "~" or text.startswith("~/"):
            text = str(HOME) + text[1:]
        return Path(text)

    def os_paths(self, entry: dict, every_os_key: str = "path") -> list[Path]:
        """Paths of a data-file entry for this OS: its "linux"/"windows"/"macos" value,
        or the value valid on every OS (`every_os_key`). A value can be text or a list."""
        value = entry.get(self.family, entry.get(every_os_key, []))
        return [self.expand_path(v) for v in ([value] if isinstance(value, str) else value)]

    # ---- browsers -------------------------------------------------------------------
    def chromium_roots(self) -> list[tuple[str, Path]]:
        """(browser, "User Data" folder) from knowledge/configs/browsers/chromium.toml."""
        return [(b["name"], p) for b in datafiles.load("browsers/chromium")["browser"] for p in self.os_paths(b)]

    def firefox_roots(self) -> list[Path]:
        return self.os_paths(datafiles.load("browsers/firefox"))

    def forced_extension_policies(self) -> list[str]:
        """'location: extension' strings for policy-forced extension installs."""
        return []
