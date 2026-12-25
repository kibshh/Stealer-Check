"""ClamAV scan shared by the Linux and macOS adapters (Windows uses Defender).

Two ways to scan, picked at the start of every scan:
- The ClamAV daemon (clamd), if the user has set it up (`clamdscan --ping` answers).
  It keeps the signatures loaded and checks several files at once, so it is several
  times faster. --fdpass: clamdscan opens each file itself and hands it to the daemon,
  which runs as another user and couldn't read the home folder. --multiscan: the daemon
  checks several files in parallel.
- Otherwise clamscan, which loads all signatures and then checks one file at a time
  (a full home-folder scan can take hours). It runs with lower priority (nice), so the
  computer stays usable.
Both run with -i and work the same way from here on: they print one "path: <signature> FOUND"
line per detection plus error lines, and a short summary at the end. Neither says how far it
got, so a scan stopped at the time limit reports what it found and a command for the rest."""
from __future__ import annotations

import re
import shlex
import time
from pathlib import Path

from .. import datafiles
from ..util import run, run_lines, which
from .base import AntivirusReport, Issue

CLAM_QUICK_TIMEOUT = 3600           # 1 h
CLAM_FULL_TIMEOUT = 24 * 3600       # 24 h: a full home-folder scan with clamscan can take well over 6 h
CLAMSCAN_OPTIONS = ["-r", "-i", "--max-filesize=200M", "--max-scansize=400M", "--cross-fs=no"]
CLAMDSCAN_OPTIONS = ["-i", "--fdpass", "--multiscan"]   # size limits come from the daemon's own clamd.conf
MAX_NAME_LINES = 5                  # a file name with line breaks is printed over several lines

_FOUND = re.compile(r"^(/.*): (.+) FOUND$", re.S)
_SUMMARY = re.compile(r"^(Infected files|Total errors|Time): (.+)$")   # lines both scanners print


def without_nested(paths: list[str]) -> list[str]:
    """Drop folders inside another folder of the list, so nothing is scanned twice."""
    norm = sorted({p.rstrip("/") or "/" for p in paths}, key=len)
    out: list[str] = []
    for p in norm:
        if not any(p == o or p.startswith(o.rstrip("/") + "/") for o in out):
            out.append(p)
    return out


def terminal_command(daemon: bool, targets: list[str]) -> str:
    """The same scan, to run by hand in a terminal."""
    base = "clamdscan --fdpass --multiscan -i " if daemon else "clamscan -r -i "
    return base + " ".join(shlex.quote(t) for t in targets)


def timeout_report(command: str, limit_s: int) -> Issue:
    return Issue("medium", "Antivirus scan stopped at the time limit before finishing",
                 f"The scan didn't finish within {limit_s // 3600} h. Detections found until then are listed; "
                 "the files it hadn't reached yet weren't checked.",
                 f"Run the scan in a terminal and leave it running until it finishes: {command}")


class ClamOutput:
    """Reads clamscan / clamdscan -i output line by line: detections, error lines and the summary."""

    def __init__(self):
        self.infected: list[dict] = []
        self.summary: dict[str, str] = {}
        self.last_error = ""                # e.g. "/path: Failed to open file" (clamdscan prints errors here)
        self._pending: list[str] = []       # start of a detection whose file name contains line breaks

    def _found(self, text: str) -> bool:
        m = _FOUND.match(text)
        if not m:
            return False
        path, sig = m.groups()
        self.infected.append({"file": path, "signature": sig,
                              "pua": sig.startswith(("PUA.", "Heuristics.Phishing")), "removed": None})
        return True

    def feed(self, line: str) -> None:
        m = _SUMMARY.match(line)
        if m:
            self.summary[m.group(1)] = m.group(2)
            self._pending = []
            return
        if self._found(line):
            self._pending = []
            return
        # A file name with a line break arrives as "/path/first part" + "rest: <signature> FOUND".
        if self._pending and self._found("\n".join(self._pending + [line])):
            self._pending = []
            return
        if line.startswith("/"):
            self._pending = [line]
            if ": " in line:
                self.last_error = line
        elif self._pending and len(self._pending) < MAX_NAME_LINES:
            self._pending.append(line)
        else:
            self._pending = []


class ClamAVScanner:
    """Mixin for adapters that scan with ClamAV. The adapter provides the advice texts;
    folders come from knowledge/configs/malware/clamav_folders.toml under the adapter's
    family key (linux / macos)."""

    def clam_install_advice(self) -> str:
        return "Install ClamAV, then download the virus signatures once with: freshclam"

    def clam_update_advice(self) -> str:
        return "Run: freshclam"

    def clamd_setup_steps(self) -> list[dict]:
        return [{"text": "Install and start the ClamAV daemon (clamd) for your system."},
                {"text": "Keep the virus signatures up to date:", "command": "freshclam"}]

    def _clam_conf(self) -> dict:
        return datafiles.load("malware/clamav_folders").get(self.family, {})

    def _clam_paths(self, full: bool, extra: list[str]) -> list[str]:
        """Scan folders for this OS; the quick scan adds the user's extra folders (Settings page)."""
        conf = self._clam_conf()
        paths = [self.expand_path(p) for p in conf.get("full_scan" if full else "quick_scan", [])]
        if not full:
            paths += [Path(p).expanduser() for p in extra]
        return without_nested([str(p) for p in paths if p.exists()])

    def _clam_db_age_days(self) -> float | None:
        newest = 0.0
        for folder in self._clam_conf().get("signature_folders", []):
            for name in ("daily.cld", "daily.cvd", "main.cvd", "main.cld"):
                p = self.expand_path(folder) / name
                if p.exists():
                    newest = max(newest, p.stat().st_mtime)
        return (time.time() - newest) / 86400 if newest else None

    @staticmethod
    def _clamd() -> str | None:
        """clamdscan's path if the ClamAV daemon is running and answers, else None."""
        exe = which("clamdscan")
        if exe and run([exe, "--ping", "1"], timeout=15)[0] == 0:
            return exe
        return None

    def antivirus_scan(self, full: bool, extra_paths: list[str]) -> AntivirusReport:
        rep = AntivirusReport()
        exe = which("clamscan")
        daemon = self._clamd()
        if not exe and not daemon:
            rep.status, rep.message = "skipped", "ClamAV is not installed."
            rep.issues.append(Issue("medium", "No virus scanner installed",
                                    "ClamAV is the standard open-source virus scanner.", self.clam_install_advice()
                                    + "  Then run this scan again."))
            return rep
        age = self._clam_db_age_days()
        rep.data["signature_age_days"] = round(age, 1) if age is not None else None
        if age is None and not daemon:
            rep.status, rep.message = "skipped", "ClamAV has no virus signatures yet."
            rep.issues.append(Issue("medium", "ClamAV signatures missing", "",
                                    self.clam_update_advice() + "  (downloads them, takes a few minutes), then scan again."))
            return rep
        if age is not None and age > 3:
            rep.issues.append(Issue("medium", f"ClamAV signatures are {age:.0f} days old",
                                    "Old signatures miss new malware.", self.clam_update_advice()))
        targets = self._clam_paths(full, extra_paths)
        rep.data["scanned_paths"] = targets
        rep.data["engine"] = "clamd" if daemon else "clamscan"
        if daemon:
            cmd = [daemon, *CLAMDSCAN_OPTIONS, *targets]
        else:
            nice = ["nice", "-n", "10"] if which("nice") else []   # lower priority: the computer stays usable
            cmd = nice + [exe, *CLAMSCAN_OPTIONS, *targets]
        limit = CLAM_FULL_TIMEOUT if full else CLAM_QUICK_TIMEOUT
        out = ClamOutput()
        rc, err = run_lines(cmd, limit, out.feed)
        if rc == -1:
            rep.status, rep.message = "error", err
            return rep
        rep.infected = out.infected
        if rc == 1 and not rep.infected:    # ClamAV found something but its output line wasn't understood
            rep.infected.append({"file": "(file name not understood, see below)", "signature": "unknown",
                                 "pua": False, "removed": None})
            rep.issues.append(Issue("info", "How to see the file ClamAV found",
                                    "ClamAV's exit code says it found something, but its output line wasn't understood.",
                                    "Run the scan in a terminal to see the file: "
                                    + terminal_command(bool(daemon), targets)))
        rep.data["summary"] = dict(out.summary)
        if rc == -2:
            rep.issues.append(timeout_report(terminal_command(bool(daemon), targets), limit))
            rep.message = f"Stopped after {limit // 3600} h; results cover only what was scanned so far."
            rep.clean_detail = "No malware in the part scanned before the time limit."
            return rep
        if rc == 2 and not rep.infected:
            lines = [x for x in err.splitlines() if x.strip() and not x.startswith("LibClamAV Warning")]
            last = (lines or [out.last_error])[-1]
            rep.message = "ClamAV reported errors (usually unreadable files): " + last[:200]
        how = " through the ClamAV daemon" if daemon else ""
        rep.clean_detail = f"Scanned {', '.join(targets)}{how}."
        return rep
