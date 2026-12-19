"""Linux behaviour shared by every distribution. Also the fallback adapter for
distributions without their own module: package-manager features then report
"unknown" instead of guessing."""
from __future__ import annotations

import json
import os
import re
import shlex
import time
from pathlib import Path

from ...util import HOME, read_json, run, run_lines, which
from ..base import AntivirusReport, Firewall, Issue, Platform

PROFILE_FILES = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".bash_login", ".bash_logout"]
SYSTEM_AUTOSTART = ("/etc/xdg/autostart/", "/etc/systemd/system/", "/etc/cron.d/", "/etc/cron.daily/",
                    "/etc/cron.hourly/", "/etc/profile.d/")


def parse_unowned(output: str) -> set[str]:
    """Files an rpm or pacman ownership query reports as not owned by any package.
    rpm -qf:     "file /etc/x is not owned by any package"
    pacman -Qo:  "error: No package owns /etc/x"
    """
    out = set()
    for line in output.splitlines():
        line = line.strip()
        m = re.match(r"file (/.+) is not owned by any package$", line) or re.match(r"error: No package owns (/.+)$", line)
        if m:
            out.add(m.group(1))
    return out


def query_unowned(cmd: list[str], files: list[str]) -> set[str] | None:
    """Run one ownership query (rpm -qf / pacman -Qo) for all files at once."""
    rc, out, err = run([*cmd, *files], timeout=60)
    return parse_unowned(out + "\n" + err) if rc >= 0 else None


def _desktop_exec(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r"^Exec=(.*)$", text, re.M)
    if re.search(r"^Hidden=true", text, re.M | re.I):
        return ""
    return m.group(1).strip() if m else ""


def _unit_exec(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return " ; ".join(m.group(1).strip() for m in re.finditer(r"^Exec\w*=(.*)$", text, re.M))


def _file_command(f: Path) -> str:
    cmd = _desktop_exec(f) if f.suffix == ".desktop" else _unit_exec(f) if f.suffix in (".service", ".timer") else ""
    if not cmd:
        try:
            cmd = " ".join(l.strip() for l in f.read_text(errors="replace").splitlines() if l.strip() and not l.startswith("#"))[:300]
        except OSError:
            cmd = ""
    return cmd


def _sshd_config() -> dict:
    conf = {}
    files = [Path("/etc/ssh/sshd_config")] + sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))
    for f in files:
        try:
            for line in f.read_text(errors="replace").splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and not parts[0].startswith("#"):
                    conf.setdefault(parts[0].lower(), parts[1].strip().lower())  # first value wins, like sshd
        except OSError:
            pass
    return conf


def _json_policy_entries(files: list[Path], firefox: bool) -> list[str]:
    forced = []
    for f in files:
        pol = read_json(f)
        if firefox:
            pol = pol.get("policies", {})
            for url in (pol.get("Extensions") or {}).get("Install", []):
                forced.append(f"{f}: {url}")
        else:
            for item in pol.get("ExtensionInstallForcelist", []):
                forced.append(f"{f}: {item}")
        for ext_id, s in (pol.get("ExtensionSettings") or {}).items():
            if isinstance(s, dict) and s.get("installation_mode") in ("force_installed", "normal_installed"):
                forced.append(f"{f}: {ext_id}")
    return forced


CLAM_QUICK_TIMEOUT = 3600           # 1 h
CLAM_FULL_TIMEOUT = 24 * 3600       # 24 h: a full home-folder scan can take well over 6 h


class ClamProgress:
    """Follows clamscan output (without -i: one "path: RESULT" line per file) so a scan that hits
    the time limit can still say what it covered: files scanned, top-level folders seen, last file."""

    def __init__(self, targets: list[str]):
        self.targets = sorted((t.rstrip("/") or "/" for t in targets), key=len, reverse=True)
        self.files = 0
        self.folders: dict[str, int] = {}   # top-level folder -> files scanned, in scan order
        self.last_file = ""
        self.infected: list[dict] = []
        self.summary: dict[str, str] = {}

    def _top(self, path: str) -> str:
        for t in self.targets:
            if path.startswith(t + "/"):
                first, sep, _ = path[len(t) + 1:].partition("/")
                return f"{t}/{first}" if sep else t
        return path

    def feed(self, line: str) -> None:
        m = re.match(r"^(Scanned files|Infected files|Time|Data scanned): (.+)$", line)
        if m:
            self.summary[m.group(1)] = m.group(2)
            return
        m = re.match(r"^(/.*): (OK|Empty file|.+ FOUND)$", line)
        if not m:
            return
        path, result = m.groups()
        self.files += 1
        self.last_file = path
        top = self._top(path)
        self.folders[top] = self.folders.get(top, 0) + 1
        if result.endswith(" FOUND"):
            sig = result[:-len(" FOUND")]
            self.infected.append({"file": path, "signature": sig,
                                  "pua": sig.startswith(("PUA.", "Heuristics.Phishing")), "removed": None})

    def not_reached(self) -> list[str]:
        """Top-level folders of the targets with no scanned file (not reached, or nothing to scan)."""
        out = []
        for t in sorted(self.targets):
            try:
                subdirs = sorted(e.path for e in os.scandir(t) if e.is_dir(follow_symlinks=False))
            except OSError:
                continue
            out += [d for d in subdirs if d not in self.folders]
        return out

    def timeout_report(self, limit_s: int) -> Issue:
        done = list(self.folders)
        current = done.pop() if done else ""
        missing = self.not_reached()
        lines = [f"Scanned {self.files} files before the {limit_s // 3600} h limit."]
        if done:
            lines.append(f"Finished ({len(done)}): " + ", ".join(done[:30]) + (" …" if len(done) > 30 else ""))
        if current:
            lines.append(f"Stopped inside: {current} (last file: {self.last_file})")
        if missing:
            lines.append(f"Not reached ({len(missing)}): " + ", ".join(missing[:30]) + (" …" if len(missing) > 30 else ""))
        todo = ([current] if current else []) + missing
        cmd = "clamscan -r -i " + " ".join(shlex.quote(x) for x in todo[:10]) if todo else ""
        return Issue("medium", "Antivirus scan stopped at the time limit before finishing", "\n".join(lines),
                     "Malware in the folders that weren't scanned would be missed. Scan them directly in a terminal"
                     + (f", for example: {cmd}" if cmd else "") + "  (leave it running; it can take hours).")


class LinuxPlatform(Platform):
    family = "linux"
    has_unix_permissions = True

    # ---- packages (subclasses add the package manager) -------------------------
    def reboot_needed(self) -> bool:
        # works on any distro: the running kernel's modules were removed by an upgrade
        release = os.uname().release
        if "microsoft" in release.lower():  # WSL runs a kernel that isn't installed in the distro
            return False
        mods = Path("/usr/lib/modules")
        return mods.is_dir() and any(mods.iterdir()) and not (mods / release).exists()

    def unowned(self, files: list[str]) -> set[str] | None:
        """Which files no installed package owns. None = no known package database."""
        return None

    # ---- hardening ----------------------------------------------------------------
    def firewall(self) -> Firewall:
        ufw = Path("/etc/ufw/ufw.conf")
        if ufw.exists() and re.search(r"^ENABLED=yes", ufw.read_text(errors="replace"), re.M):
            return Firewall(True, "ufw")
        for unit in ("firewalld", "nftables", "iptables"):
            if run(["systemctl", "is-active", "--quiet", unit], timeout=10)[0] == 0:
                return Firewall(True, unit)
        if ufw.exists() or which("ufw"):
            return Firewall(False, "ufw", enable_hint="Run: sudo ufw enable   (blocks incoming connections, outgoing keeps working)")
        if which("firewall-cmd"):
            return Firewall(False, "firewalld", enable_hint="Run: sudo systemctl enable --now firewalld")
        cmd = self.install_command("ufw")
        return Firewall(None, "", detail="Rules loaded without ufw or firewalld can't be read without root.",
                        enable_hint=(f"If you don't run a firewall: {cmd} && sudo ufw enable" if cmd else
                                     "If you don't run a firewall, install ufw or firewalld with your package manager and enable it."))

    def disk_encrypted(self) -> bool | None:
        """Is / on a LUKS (crypt) device? Walks `lsblk` from the disk down to the / mount."""
        rc, out, _ = run(["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"], timeout=10)
        if rc != 0:
            return None
        try:
            devices = json.loads(out).get("blockdevices", [])
        except ValueError:
            return None

        def walk(node, crypt_above=False):
            crypt = crypt_above or node.get("type") == "crypt"
            if node.get("mountpoint") == "/":
                return crypt
            for ch in node.get("children", []):
                r = walk(ch, crypt)
                if r is not None:
                    return r
            return None

        for d in devices:
            r = walk(d)
            if r is not None:
                return r
        return None

    disk_encryption_hint = ("Full-disk encryption (LUKS) is normally chosen in the installer (look for an 'encrypt' option during "
                            "disk setup). Plan it for your next reinstall — a good moment would be if the scans find an infection.")

    @property
    def ssh_unit(self) -> str:
        for d in ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"):
            if Path(d, "ssh.service").exists():
                return "ssh"
        return "sshd"

    def os_specific_hardening(self, listening: list[dict]) -> list[Issue]:
        issues = []
        # ssh server
        running = any(l["port"] == 22 for l in listening)
        if running:
            conf = _sshd_config()
            if conf.get("passwordauthentication", "yes") != "no":
                issues.append(Issue("medium", "SSH server accepts passwords",
                                    "Anyone on your network (or internet, if forwarded) can try to guess your password.",
                                    f"If you don't need SSH into this PC: sudo systemctl disable --now {self.ssh_unit}. "
                                    "Otherwise set 'PasswordAuthentication no' and use keys."))
            if conf.get("permitrootlogin", "prohibit-password") == "yes":
                issues.append(Issue("high", "SSH allows root login with password", "", "Set 'PermitRootLogin no' in /etc/ssh/sshd_config."))
        # screen lock (GNOME; other desktops aren't checked)
        if which("gsettings"):
            rc, out, _ = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"], timeout=10)
            if rc == 0 and out.strip() == "false":
                issues.append(Issue("medium", "Screen lock is disabled", "", "GNOME Settings → Privacy & Security → Screen Lock → Automatic Screen Lock: on"))
            rc, out, _ = run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"], timeout=10)
            m = re.search(r"(\d+)", out or "")
            if rc == 0 and m and (int(m.group(1)) == 0 or int(m.group(1)) > 900):
                issues.append(Issue("low", "Screen turns off late or never", f"idle-delay = {m.group(1)}s", "GNOME Settings → Power → Screen Blank: 5 minutes"))
        # secure boot
        if which("mokutil"):
            rc, out, err = run(["mokutil", "--sb-state"], timeout=10)
            if "disabled" in (out + err).lower():
                issues.append(Issue("low", "Secure Boot is disabled", "Secure Boot helps stop boot-level rootkits.",
                                    "Enable it in the BIOS/UEFI settings if your setup allows."))
        # home dir permissions
        mode = HOME.stat().st_mode & 0o777
        if mode & 0o007:
            issues.append(Issue("low", "Your home folder is readable by other users", f"Permissions: {oct(mode)}", f"Run: chmod 750 {HOME}"))
        return issues

    # ---- autostart ------------------------------------------------------------------
    def autostart_entries(self) -> list[dict]:
        items: list[dict] = []
        for f in sorted((HOME / ".config" / "autostart").glob("*.desktop")):
            items.append({"where": "Your login autostart", "name": f.name, "command": _desktop_exec(f), "path": str(f), "base": "low"})
        user_units = HOME / ".config" / "systemd" / "user"
        for f in sorted(user_units.glob("*.service")) + sorted(user_units.glob("*.timer")):
            if f.is_file():
                items.append({"where": "Your systemd user service", "name": f.name, "command": _unit_exec(f), "path": str(f), "base": "medium"})
        rc, out, _ = run(["crontab", "-l"], timeout=10)
        if rc == 0:
            for line in out.splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    items.append({"where": "Your crontab", "name": line.split()[5] if len(line.split()) > 5 else "cron",
                                  "command": line.strip(), "path": "crontab -l", "base": "low"})
        self._shell_startup(items)
        self._system_autostart(items)
        pre = Path("/etc/ld.so.preload")
        if pre.exists() and pre.read_text(errors="replace").strip():
            items.append({"where": "/etc/ld.so.preload", "name": "ld.so.preload", "command": pre.read_text(errors="replace").strip()[:300],
                          "path": str(pre), "base": "critical", "reason": "forces a library into every program — a common rootkit technique"})
        ak = HOME / ".ssh" / "authorized_keys"
        if ak.exists():
            keys = [l for l in ak.read_text(errors="replace").splitlines() if l.strip() and not l.startswith("#")]
            if keys:
                items.append({"where": "~/.ssh/authorized_keys", "name": f"{len(keys)} key(s)",
                              "command": "\n".join(k.split()[-1] if len(k.split()) > 2 else k[:40] for k in keys),
                              "path": str(ak), "base": "medium",
                              "reason": "these keys can log in to this computer over SSH — make sure every one is yours"})
        return items

    def _shell_startup(self, items: list[dict]) -> None:
        from ...util import suspicious_reasons

        for name in PROFILE_FILES:
            f = HOME / name
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                if line.strip().startswith("#"):
                    continue
                if suspicious_reasons(line):
                    items.append({"where": f"Shell startup file ~/{name}", "name": f"line {n}", "command": line.strip()[:300], "path": str(f), "base": "info"})
                elif re.search(r"\balias\s+(sudo|su|ssh|passwd)=", line):
                    items.append({"where": f"Shell startup file ~/{name}", "name": f"line {n}", "command": line.strip()[:300], "path": str(f), "base": "high",
                                  "reason": "redefines a security-sensitive command (password-stealing trick)"})

    def _system_autostart(self, items: list[dict]) -> None:
        """System-wide locations: only files no installed package owns are worth a look."""
        candidates = []
        for d in SYSTEM_AUTOSTART:
            p = Path(d)
            if p.is_dir():
                candidates += [str(f) for f in sorted(p.iterdir())
                               if f.is_file() and not f.is_symlink() and not f.name.startswith(".placeholder") and f.name != "README"]
        unowned = self.unowned(candidates) if candidates else set()
        for path in candidates:
            if unowned is not None and path not in unowned:
                continue
            f = Path(path)
            if unowned is None:  # can't tell package files from added ones: list them as context only
                items.append({"where": f"System {f.parent}/ (package ownership unknown)", "name": f.name,
                              "command": _file_command(f), "path": path, "base": "info"})
            else:
                items.append({"where": f"System {f.parent}/ (not from a package)", "name": f.name,
                              "command": _file_command(f), "path": path, "base": "low"})

    # ---- antivirus: ClamAV ------------------------------------------------------------
    def _clam_quick_paths(self, extra: list[str]) -> list[str]:
        paths = [HOME / "Downloads", HOME / "Desktop", HOME / ".config" / "autostart", HOME / ".local" / "bin",
                 HOME / ".local" / "share" / "applications", Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]
        paths += [Path(p).expanduser() for p in extra]
        return [str(p) for p in paths if p.exists()]

    @staticmethod
    def _clam_db_age_days() -> float | None:
        newest = 0.0
        for name in ("daily.cld", "daily.cvd", "main.cvd", "main.cld"):
            p = Path("/var/lib/clamav") / name
            if p.exists():
                newest = max(newest, p.stat().st_mtime)
        return (time.time() - newest) / 86400 if newest else None

    def antivirus_scan(self, full: bool, extra_paths: list[str]) -> AntivirusReport:
        rep = AntivirusReport()
        exe = which("clamscan")
        if not exe:
            rep.status, rep.message = "skipped", "ClamAV is not installed."
            rep.issues.append(Issue("medium", "No virus scanner installed", "ClamAV is the standard open-source scanner for Linux.",
                                    self.install_hint("clamav") + "  Then download the virus signatures once with: sudo freshclam "
                                    "(some distributions also start a service that keeps them updated). Then run this scan again."))
            return rep
        age = self._clam_db_age_days()
        rep.data["signature_age_days"] = round(age, 1) if age is not None else None
        if age is None:
            rep.status, rep.message = "skipped", "ClamAV has no virus signatures yet."
            rep.issues.append(Issue("medium", "ClamAV signatures missing", "", "Run: sudo freshclam  (downloads them, takes a few minutes), then scan again."))
            return rep
        if age > 3:
            rep.issues.append(Issue("medium", f"ClamAV signatures are {age:.0f} days old", "Old signatures miss new malware.",
                                    "Run: sudo freshclam. To keep them updated, enable the update service: "
                                    "sudo systemctl enable --now clamav-freshclam  (the service name can differ on some distributions)"))
        targets = [str(HOME), "/tmp", "/var/tmp", "/dev/shm"] if full else self._clam_quick_paths(extra_paths)
        rep.data["scanned_paths"] = targets
        # no -i: clamscan prints a line per file, so a timed-out scan can still report what it covered
        cmd = [exe, "-r", "--max-filesize=200M", "--max-scansize=400M", "--cross-fs=no", *targets]
        limit = CLAM_FULL_TIMEOUT if full else CLAM_QUICK_TIMEOUT
        prog = ClamProgress(targets)
        rc, err = run_lines(cmd, limit, prog.feed)
        if rc == -1:
            rep.status, rep.message = "error", err
            return rep
        rep.infected = prog.infected
        rep.data["summary"] = prog.summary
        if rc == -2:
            rep.data["progress"] = {"files": prog.files, "folders": prog.folders, "last_file": prog.last_file,
                                    "not_reached": prog.not_reached()}
            rep.message = f"Stopped after {limit // 3600} h; results cover the {prog.files} files scanned so far."
            rep.issues.append(prog.timeout_report(limit))
            rep.clean_detail = f"No malware in the {prog.files} files scanned before the time limit."
            return rep
        if rc == 2 and not rep.infected:
            rep.message = "ClamAV reported errors (usually unreadable files): " + (err.strip().splitlines() or [""])[-1][:200]
        rep.clean_detail = f"Scanned {prog.summary.get('Scanned files', prog.files)} files in {', '.join(targets)}."
        return rep

    # ---- processes ---------------------------------------------------------------------
    def process_exe(self, pid: int, exe: str) -> str:
        try:
            return os.readlink(f"/proc/{pid}/exe")  # keeps the " (deleted)" marker
        except OSError:
            return exe

    def classify_exe(self, exe: str) -> tuple[str, str] | None:
        if not exe:
            return None
        low = exe.lower()
        deleted = low.endswith(" (deleted)")
        if low.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            return ("critical" if deleted else "high",
                    "runs from a temporary folder" + (" and deleted its own file (malware trick)" if deleted else ""))
        if low.startswith(str(HOME / "Downloads").lower() + "/"):
            return ("medium", "runs directly from Downloads")
        if deleted and low.startswith(("/usr/", "/opt/", "/snap/", "/lib/", "/bin/", "/sbin/")):
            return ("outdated", "is still running an old version replaced by an update")
        if deleted:
            return ("high", "deleted its own program file while running")
        return None

    def is_fake_kernel_thread(self, exe: str, cmd: str) -> bool:
        # "[kworker/0:1]"-style name but backed by a real file
        return bool(exe) and cmd.startswith("[") and cmd.rstrip().endswith("]")

    # ---- browsers ------------------------------------------------------------------------
    def chromium_roots(self) -> list[tuple[str, Path]]:
        cfg = HOME / ".config"
        return [
            ("Chrome", cfg / "google-chrome"),
            ("Edge", cfg / "microsoft-edge"),
            ("Brave", cfg / "BraveSoftware" / "Brave-Browser"),
            ("Chromium", cfg / "chromium"),
            ("Chromium", HOME / "snap" / "chromium" / "common" / "chromium"),  # snap
            ("Chrome", HOME / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),  # flatpak
            ("Edge", HOME / ".var" / "app" / "com.microsoft.Edge" / "config" / "microsoft-edge"),  # flatpak
        ]

    def firefox_roots(self) -> list[Path]:
        return [
            HOME / ".mozilla" / "firefox",
            HOME / "snap" / "firefox" / "common" / ".mozilla" / "firefox",  # snap (Ubuntu's default Firefox)
            HOME / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",  # flatpak
        ]

    def forced_extension_policies(self) -> list[str]:
        chromium_dirs = ["/etc/opt/chrome/policies/managed", "/etc/chromium/policies/managed",
                         "/etc/chromium-browser/policies/managed", "/etc/opt/edge/policies/managed",
                         "/etc/brave/policies/managed"]
        files = [f for d in map(Path, chromium_dirs) if d.is_dir() for f in d.glob("*.json")]
        firefox = [f for f in map(Path, ["/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json"]) if f.exists()]
        return _json_policy_entries(files, firefox=False) + _json_policy_entries(firefox, firefox=True)

    # ---- credential files -------------------------------------------------------------------
    def app_credential_paths(self) -> list[tuple[str, Path]]:
        return [
            ("FileZilla saved servers (plaintext passwords)", HOME / ".config" / "filezilla" / "sitemanager.xml"),
            ("Exodus wallet", HOME / ".config" / "Exodus"),
            ("Electrum wallet", HOME / ".electrum" / "wallets"),
            ("Telegram Desktop session", HOME / ".local" / "share" / "TelegramDesktop" / "tdata"),
            ("Discord desktop session", HOME / ".config" / "discord" / "Local Storage"),
            ("Steam session", HOME / ".steam" / "steam" / "config" / "loginusers.vdf"),
        ]
