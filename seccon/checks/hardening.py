"""Basic system hygiene: updates, firewall, exposed services, disk encryption,
screen lock (Linux) / Defender-independent Windows settings."""
from __future__ import annotations

import json
import re
from pathlib import Path

import psutil

from ..models import CheckResult
from ..util import HOME, PLATFORM, powershell, run, which
from . import register


def _listening() -> list[dict]:
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return out
    seen = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        ip = c.laddr.ip
        if ip.startswith("127.") or ip in ("::1", "localhost"):
            continue
        key = (ip, c.laddr.port)
        if key in seen:
            continue
        seen.add(key)
        name = ""
        if c.pid:
            try:
                name = psutil.Process(c.pid).name()
            except psutil.Error:
                pass
        out.append({"address": ip, "port": c.laddr.port, "process": name or "(other user / system)"})
    return sorted(out, key=lambda x: x["port"])


def _lsblk_has_crypt(node) -> bool:
    if node.get("type") == "crypt":
        return True
    return any(_lsblk_has_crypt(ch) for ch in node.get("children", []))


def _root_encrypted() -> bool | None:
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


def _linux(res: CheckResult) -> None:
    # updates
    rc, out, _ = run(["apt", "list", "--upgradable"], timeout=60)
    if rc == 0:
        lines = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
        security = [l.split("/")[0] for l in lines if "-security" in l]
        res.data["updates"] = {"total": len(lines), "security": len(security)}
        if security:
            res.add("high", f"{len(security)} security update(s) waiting", ", ".join(security[:15]),
                    "Run: sudo apt update && sudo apt upgrade   (also: snap refresh)")
        elif lines:
            res.add("low", f"{len(lines)} update(s) waiting", "", "Run: sudo apt update && sudo apt upgrade")
    if Path("/var/run/reboot-required").exists():
        res.add("medium", "Restart needed to finish updates", "Security fixes (often the kernel) are installed but not active yet.", "Restart the computer.")
    auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    if not (auto.exists() and re.search(r'Unattended-Upgrade\s+"1"', auto.read_text(errors="replace"))):
        res.add("medium", "Automatic security updates are off", "",
                "Run: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades")
    # firewall
    ufw = Path("/etc/ufw/ufw.conf")
    fw_on = ufw.exists() and re.search(r"^ENABLED=yes", ufw.read_text(errors="replace"), re.M) is not None
    res.data["firewall"] = fw_on
    listening = _listening()
    res.data["listening"] = listening
    if not fw_on:
        res.add("medium" if listening else "low", "Firewall (ufw) is off",
                "Services reachable from your network: " + (", ".join(f"{l['process']}:{l['port']}" for l in listening) or "none right now"),
                "Run: sudo ufw enable   (blocks incoming connections, outgoing keeps working)")
    elif listening:
        res.add("info", f"{len(listening)} service(s) listen on the network (firewall is on)",
                ", ".join(f"{l['process']}:{l['port']}" for l in listening))
    # ssh server
    if any(l["port"] == 22 for l in listening) or which("sshd"):
        conf = _sshd_config()
        running = any(l["port"] == 22 for l in listening)
        res.data["sshd"] = {"running": running, "password_auth": conf.get("passwordauthentication", "yes")}
        if running and conf.get("passwordauthentication", "yes") != "no":
            res.add("medium", "SSH server accepts passwords",
                    "Anyone on your network (or internet, if forwarded) can try to guess your password.",
                    "If you don't need SSH into this PC: sudo systemctl disable --now ssh. Otherwise set 'PasswordAuthentication no' and use keys.")
        if running and conf.get("permitrootlogin", "prohibit-password") == "yes":
            res.add("high", "SSH allows root login with password", "", "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.")
    # disk encryption
    enc = _root_encrypted()
    res.data["disk_encrypted"] = enc
    if enc is False:
        res.add("medium", "Disk is not encrypted",
                "If the laptop is lost or stolen, all files and browser sessions can be read by plugging in the disk.",
                "Encryption (LUKS) can only be chosen when installing Ubuntu ('Advanced features → Use LVM and encryption'). "
                "Plan it for your next reinstall — a good moment would be if the scans find an infection.")
    # screen lock
    if which("gsettings"):
        rc, out, _ = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"], timeout=10)
        if rc == 0 and out.strip() == "false":
            res.add("medium", "Screen lock is disabled", "", "Settings → Privacy & Security → Screen Lock → Automatic Screen Lock: on")
        rc, out, _ = run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"], timeout=10)
        m = re.search(r"(\d+)", out or "")
        if rc == 0 and m and (int(m.group(1)) == 0 or int(m.group(1)) > 900):
            res.add("low", "Screen turns off late or never", f"idle-delay = {m.group(1)}s", "Settings → Power → Screen Blank: 5 minutes")
    # secure boot
    if which("mokutil"):
        rc, out, _ = run(["mokutil", "--sb-state"], timeout=10)
        if "disabled" in (out + _).lower():
            res.add("low", "Secure Boot is disabled", "Secure Boot helps stop boot-level rootkits.", "Enable it in the BIOS/UEFI settings if your setup allows.")
    # home dir permissions
    mode = HOME.stat().st_mode & 0o777
    if mode & 0o007:
        res.add("low", "Your home folder is readable by other users", f"Permissions: {oct(mode)}", f"Run: chmod 750 {HOME}")


def _windows(res: CheckResult) -> None:
    import winreg

    rc, out, _ = powershell("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress", timeout=60)
    try:
        profiles = json.loads(out) if rc == 0 and out.strip() else []
        profiles = profiles if isinstance(profiles, list) else [profiles]
    except ValueError:
        profiles = []
    off = [p["Name"] for p in profiles if not p.get("Enabled")]
    res.data["firewall_off"] = off
    if off:
        res.add("high", "Windows Firewall is off for: " + ", ".join(off), "", "Windows Security → Firewall & network protection → turn on for all networks.")
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\System") as k:
            lua, _ = winreg.QueryValueEx(k, "EnableLUA")
            consent, _ = winreg.QueryValueEx(k, "ConsentPromptBehaviorAdmin")
        if not lua or consent == 0:
            res.add("high", "User Account Control (UAC) is disabled or silent", "Programs can get admin rights without asking.",
                    "Search 'UAC' in Start → Change User Account Control settings → set to the default (second from top).")
    except OSError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"System\CurrentControlSet\Control\Terminal Server") as k:
            deny, _ = winreg.QueryValueEx(k, "fDenyTSConnections")
        if deny == 0:
            res.add("medium", "Remote Desktop is enabled", "", "Settings → System → Remote Desktop → Off (unless you use it).")
    except OSError:
        pass
    rc, out, _ = powershell("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToString('s')", timeout=90)
    if rc == 0 and out.strip():
        from datetime import datetime

        try:
            last = datetime.fromisoformat(out.strip())
            days = (datetime.now() - last).days
            res.data["last_update_days"] = days
            if days > 40:
                res.add("high", f"No Windows update installed for {days} days", "", "Settings → Windows Update → Check for updates.")
        except ValueError:
            pass
    rc, out, _ = powershell("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString()", timeout=60)
    if rc == 0 and out.strip():
        res.data["bitlocker"] = out.strip()
        if out.strip() != "On":
            res.add("medium", "Drive encryption (BitLocker/Device Encryption) is off", "",
                    "Settings → Privacy & security → Device encryption (or BitLocker) → On. Save the recovery key in your password manager.")
    res.data["listening"] = _listening()


@register("hardening", "System hardening", "device",
          "Updates, firewall, network-exposed services, SSH server, disk encryption, screen lock (Linux) or firewall/UAC/RDP/updates/BitLocker (Windows).",
          platforms={"linux", "windows"})
def check(ctx) -> CheckResult:
    res = CheckResult()
    _linux(res) if PLATFORM == "linux" else _windows(res)
    if not res.findings:
        res.add("info", "No hardening problems found", "")
    return res
