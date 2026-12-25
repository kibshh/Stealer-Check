"""macOS: browser locations come from knowledge/configs/browsers/; the antivirus scan uses
ClamAV when it is installed (Homebrew), with the scan logic shared with Linux in
platforms/clamav.py. Every other system check falls back to the "unknown" defaults in
platforms/base.py. Not yet run on a real Mac."""
from __future__ import annotations

from ..base import Platform
from ..clamav import ClamAVScanner


class MacOSPlatform(ClamAVScanner, Platform):
    family = "macos"
    has_unix_permissions = True

    @property
    def name(self) -> str:
        return "macOS"

    # ---- antivirus: ClamAV from Homebrew (XProtect can't be asked to scan folders) ----------
    def clam_install_advice(self) -> str:
        return ("Install it with Homebrew: brew install clamav. Before the first scan, set up the signature "
                "updater once: in the folder $(brew --prefix)/etc/clamav copy freshclam.conf.sample to "
                "freshclam.conf and delete the line that says Example. Then run: freshclam")

    def clam_update_advice(self) -> str:
        return "Run: freshclam  (in a terminal; ClamAV from Homebrew doesn't update itself)"

    def clamd_setup_steps(self) -> list[dict]:
        conf = '"$(brew --prefix)/etc/clamav/clamd.conf'
        return [
            {"text": "The daemon comes with Homebrew's clamav. Create its config file, then open it, delete the line "
                     "that says Example and remove the # in front of the line LocalSocket /tmp/clamd.sock:",
             "command": f'cp {conf}.sample" {conf}"'},
            {"text": "Start the daemon (again after every restart):", "command": "clamd"},
            {"text": "Keep the virus signatures up to date: run this now and then (the daemon picks up new ones "
                     "by itself):", "command": "freshclam"},
        ]
