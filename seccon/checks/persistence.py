"""Things that start automatically — where malware hides to survive reboots."""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import CheckResult
from ..util import HOME, PLATFORM, env_path, powershell, run, suspicious_reasons
from . import register

PROFILE_FILES = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".bash_login", ".bash_logout"]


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


def _dpkg_owned(prefixes: tuple[str, ...]) -> set[str]:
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


def _linux(items: list[dict]) -> None:
    for f in sorted((HOME / ".config" / "autostart").glob("*.desktop")):
        items.append({"where": "Your login autostart", "name": f.name, "command": _desktop_exec(f), "path": str(f), "base": "low"})
    for f in sorted((HOME / ".config" / "systemd" / "user").glob("*.service")) + sorted((HOME / ".config" / "systemd" / "user").glob("*.timer")):
        if f.is_file():
            items.append({"where": "Your systemd user service", "name": f.name, "command": _unit_exec(f), "path": str(f), "base": "medium"})
    rc, out, _ = run(["crontab", "-l"], timeout=10)
    if rc == 0:
        for line in out.splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                items.append({"where": "Your crontab", "name": line.split()[5] if len(line.split()) > 5 else "cron", "command": line.strip(), "path": "crontab -l", "base": "low"})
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

    # system-wide locations: only flag files that no installed package owns
    prefixes = ("/etc/xdg/autostart/", "/etc/systemd/system/", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/profile.d/")
    owned = _dpkg_owned(prefixes)
    for d in prefixes:
        p = Path(d)
        if not p.is_dir():
            continue
        for f in sorted(p.iterdir()):
            if not f.is_file() or f.is_symlink() or str(f) in owned or f.name.startswith(".placeholder") or f.name == "README":
                continue
            cmd = _desktop_exec(f) if f.suffix == ".desktop" else _unit_exec(f) if f.suffix in (".service", ".timer") else ""
            if not cmd:
                try:
                    cmd = " ".join(l.strip() for l in f.read_text(errors="replace").splitlines() if l.strip() and not l.startswith("#"))[:300]
                except OSError:
                    cmd = ""
            items.append({"where": f"System {d} (not from a package)", "name": f.name, "command": cmd, "path": str(f), "base": "low"})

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


def _windows(items: list[dict]) -> None:
    import winreg

    run_keys = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"]
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for key in run_keys:
            try:
                with winreg.OpenKey(hive, key) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append({"where": f"Registry {hname}\\…\\{key.rsplit(chr(92), 1)[-1]}", "name": name,
                                      "command": str(val), "path": f"{hname}\\{key}", "base": "low"})
                        i += 1
            except OSError:
                pass
    # Winlogon hijack
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon") as k:
            for vn, expected in (("Shell", "explorer.exe"), ("Userinit", r"c:\windows\system32\userinit.exe,")):
                try:
                    v, _ = winreg.QueryValueEx(k, vn)
                    if str(v).strip().lower() != expected:
                        items.append({"where": "Winlogon", "name": vn, "command": str(v), "path": "HKLM\\…\\Winlogon", "base": "high",
                                      "reason": "Windows logon program was changed"})
                except OSError:
                    pass
    except OSError:
        pass
    startup_dirs = [
        (env_path("APPDATA") or HOME) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        (env_path("PROGRAMDATA") or Path("C:/ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp",
    ]
    for d in startup_dirs:
        if d.is_dir():
            for f in d.iterdir():
                if f.name.lower() == "desktop.ini":
                    continue
                base = "high" if f.suffix.lower() in (".vbs", ".js", ".jse", ".bat", ".cmd", ".ps1", ".hta", ".exe", ".scr") else "low"
                items.append({"where": "Startup folder", "name": f.name, "command": str(f), "path": str(d), "base": base,
                              **({"reason": "script/program placed directly in the Startup folder"} if base == "high" else {})})
    rc, out, _ = powershell(
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | ForEach-Object { "
        "[pscustomobject]@{Name=$_.TaskName; Path=$_.TaskPath; State=$_.State.ToString(); "
        "Cmd=(($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join ' ; ')} } | ConvertTo-Json -Compress",
        timeout=90,
    )
    if rc == 0 and out.strip():
        try:
            tasks = json.loads(out)
            for t in (tasks if isinstance(tasks, list) else [tasks]):
                items.append({"where": "Scheduled task", "name": f"{t.get('Path', '')}{t.get('Name', '')}",
                              "command": t.get("Cmd") or "", "path": "Task Scheduler", "base": "low"})
        except ValueError:
            pass


@register("persistence", "Autostart & persistence", "device",
          "Lists everything that starts automatically (autostart, services, cron, registry Run keys, scheduled tasks, startup folder) and flags malware-style entries.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    items: list[dict] = []
    if PLATFORM == "linux":
        _linux(items)
    elif PLATFORM == "windows":
        _windows(items)
    else:
        res.status = "skipped"
        res.message = "Persistence checks are implemented for Linux and Windows."
        return res
    for it in items:
        reasons = suspicious_reasons(it["command"])
        if reasons:
            it["severity"] = "high"
            it["reason"] = "; ".join(reasons)
        else:
            it["severity"] = it["base"]
            it.setdefault("reason", "")
    order = ["critical", "high", "medium", "low", "info"]
    items.sort(key=lambda i: order.index(i["severity"]))
    res.data["items"] = items
    for it in items:
        if it["severity"] in ("critical", "high", "medium"):
            res.add(it["severity"], f"{it['where']}: {it['name']}",
                    (f"Why: {it['reason']}.\n" if it["reason"] else "") + f"Runs: {it['command'][:400]}\nLocation: {it['path']}",
                    "If you didn't set this up and don't recognise the program, remove the entry and scan that program's "
                    "folder with the antivirus. When unsure, search the exact name online before deleting.")
    others = [i for i in items if i["severity"] in ("low", "info")]
    if others:
        res.add("info", f"{len(others)} normal-looking autostart entries", "See the full list below; check that you recognise each one.")
    return res
