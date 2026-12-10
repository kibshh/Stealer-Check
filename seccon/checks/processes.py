"""Live infostealer indicators:
  * programs running from temp/download folders, deleted binaries, fake kernel threads
  * a NON-browser program holding the browser's cookie/password files open
  * outbound connections from suspicious programs or to typical backdoor ports
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import psutil

from ..browsers import BROWSER_EXES, chromium_roots, firefox_roots
from ..models import CheckResult
from ..util import HOME, PLATFORM, powershell
from . import register

SENSITIVE_FILES = {"cookies", "login data", "login data for account", "web data", "local state",
                   "cookies.sqlite", "logins.json", "key4.db", "formhistory.sqlite"}
BAD_PORTS = {1337, 31337, 4444, 5555, 6666, 6667, 6697, 9001, 9030, 9050, 9150, 12345, 54321}


def _suspicious_exe(exe: str) -> tuple[str, str] | None:
    """Return (severity, reason) if the executable path looks like malware staging."""
    if not exe:
        return None
    low = exe.lower().replace("\\", "/")
    if PLATFORM == "linux":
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
    if PLATFORM == "windows":
        if "/appdata/local/temp/" in low or "/windows/temp/" in low or "/users/public/" in low:
            return ("high", "runs from a temporary or public folder")
        if "/downloads/" in low:
            return ("medium", "runs directly from Downloads")
        if "/appdata/roaming/" in low or low.count("/") <= 3 and "/programdata/" in low:
            return ("unsigned?", "runs from AppData\\Roaming or ProgramData")
    return None


def _windows_signatures(paths: list[str]) -> dict[str, str]:
    if not paths:
        return {}
    ps_list = ",".join("'" + p.replace("'", "''") + "'" for p in paths[:60])
    rc, out, _ = powershell(
        f"@({ps_list}) | ForEach-Object {{ $s = Get-AuthenticodeSignature -FilePath $_; "
        "[pscustomobject]@{Path=$_; Status=$s.Status.ToString(); Signer=$s.SignerCertificate.Subject} } | ConvertTo-Json -Compress",
        timeout=120,
    )
    if rc != 0 or not out.strip():
        return {}
    try:
        items = json.loads(out)
    except ValueError:
        return {}
    if isinstance(items, dict):
        items = [items]
    return {i["Path"]: f"{i['Status']} {i.get('Signer') or ''}".strip() for i in items}


def _browser_dirs() -> list[str]:
    dirs = [str(r) for _, r in chromium_roots()] + [str(r) for r in firefox_roots()]
    return [d.lower().replace("\\", "/") for d in dirs]


@register("processes", "Running programs & connections", "device",
          "Looks for programs running from temp/download folders, non-browser programs reading browser cookie/password files, and suspicious network connections.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    me = os.getpid()
    browser_dirs = _browser_dirs()
    flagged: list[dict] = []
    readers: list[dict] = []
    procs: dict[int, dict] = {}

    for p in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        info = p.info
        exe = info.get("exe") or ""
        if PLATFORM == "linux":
            try:
                exe = os.readlink(f"/proc/{info['pid']}/exe")  # keeps the " (deleted)" marker
            except OSError:
                pass
        name = info.get("name") or ""
        procs[info["pid"]] = {"name": name, "exe": exe}
        cmd = " ".join(info.get("cmdline") or [])[:300]

        # fake kernel thread: "[kworker/0:1]" style name but backed by a real file
        if PLATFORM == "linux" and exe and cmd.startswith("[") and cmd.rstrip().endswith("]"):
            flagged.append({"pid": info["pid"], "name": name, "exe": exe, "cmd": cmd, "severity": "critical",
                            "reason": "pretends to be a kernel thread"})
        sus = _suspicious_exe(exe)
        if sus:
            flagged.append({"pid": info["pid"], "name": name, "exe": exe, "cmd": cmd, "severity": sus[0], "reason": sus[1]})

        # who has browser secrets open?
        if info["pid"] == me or Path(exe.replace(" (deleted)", "")).name.lower() in BROWSER_EXES:
            continue
        try:
            files = p.open_files()
        except (psutil.Error, OSError):
            continue
        for f in files:
            low = f.path.lower().replace("\\", "/")
            if Path(low).name in SENSITIVE_FILES and any(low.startswith(d) for d in browser_dirs):
                readers.append({"pid": info["pid"], "name": name, "exe": exe, "file": f.path})

    # Windows: signature check for AppData/ProgramData programs
    if PLATFORM == "windows":
        unknown = [f for f in flagged if f["severity"] == "unsigned?"]
        sigs = _windows_signatures(sorted({f["exe"] for f in unknown}))
        for f in unknown:
            sig = sigs.get(f["exe"], "")
            f["signature"] = sig
            f["severity"] = "low" if sig.startswith("Valid") else "high"
            f["reason"] += " and is signed by " + sig.split("CN=")[-1].split(",")[0] if sig.startswith("Valid") else " and is NOT digitally signed"

    # connections
    conns = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue
            ip = c.raddr.ip
            if ip.startswith(("127.", "::1", "10.", "192.168.", "169.254.", "fe80")) or ip == "::ffff:127.0.0.1":
                continue
            pr = procs.get(c.pid or -1, {})
            conns.append({"pid": c.pid, "process": pr.get("name", "?"), "exe": pr.get("exe", ""),
                          "remote": f"{ip}:{c.raddr.port}", "port": c.raddr.port})
    except (psutil.AccessDenied, PermissionError):
        res.message = "Network connection list needs admin rights on this system; skipped."
    flagged_pids = {f["pid"] for f in flagged if f["severity"] in ("high", "critical")}
    for c in conns:
        c["suspicious"] = c["port"] in BAD_PORTS or c["pid"] in flagged_pids

    res.data.update({"flagged": flagged, "readers": readers, "connections": conns})

    for r in readers:
        res.add("critical", f"“{r['name']}” is reading your browser's secret files",
                f"Program: {r['exe']}\nOpen file: {r['file']}",
                "A program other than the browser has your cookie/password database open — classic infostealer behaviour. "
                "If you don't recognise it: disconnect from the internet, run the antivirus scans, and from another device (e.g. your phone) change "
                "your email password first, then the others, and log out all sessions (Accounts page). "
                "Backup/sync tools can trigger this too — check the program path.")
    outdated = sorted({f["name"] for f in flagged if f["severity"] == "outdated"})
    if outdated:
        res.add("low", f"{len(outdated)} program(s) still run pre-update versions",
                ", ".join(outdated[:20]), "Restart the computer so the security updates take effect.")
    for f in flagged:
        if f["severity"] in ("info", "low", "outdated"):
            continue
        res.add(f["severity"], f"Suspicious program: {f['name']} (PID {f['pid']})",
                f"It {f['reason']}.\nPath: {f['exe']}\nCommand: {f['cmd']}",
                "If you don't know what this is, search the exact file name online, end it in the system monitor, "
                "and run the antivirus scan on that folder.")
    bad = [c for c in conns if c["suspicious"]]
    if bad:
        res.add("high", f"{len(bad)} suspicious network connection(s)",
                "\n".join(f"{c['process']} → {c['remote']}" for c in bad[:20]),
                "Connections to typical backdoor/Tor ports or from suspicious programs. Investigate the program listed.")
    return res
