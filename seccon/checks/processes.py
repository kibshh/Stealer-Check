"""Live infostealer indicators:
  * programs running from temp/download folders, deleted binaries, fake kernel threads
  * a NON-browser program holding the browser's cookie/password files open
  * outbound connections from suspicious programs or to typical backdoor ports
"""
from __future__ import annotations

import os
from pathlib import Path

import psutil

from .. import datafiles
from ..browsers import browser_programs, chromium_roots, firefox_roots
from ..models import CheckResult
from . import register

# Browser secret file names: knowledge/configs/browsers/secret_files.toml; backdoor ports: knowledge/configs/malware/backdoor_ports.toml


def _browser_dirs() -> list[str]:
    dirs = [str(r) for _, r in chromium_roots()] + [str(r) for r in firefox_roots()]
    return [d.lower().replace("\\", "/") for d in dirs]


@register("processes", "Running programs & connections", "device",
          "Looks for programs running from temp/download folders, non-browser programs reading browser cookie/password files, and suspicious network connections.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    me = os.getpid()
    browser_dirs = _browser_dirs()
    browser_exes = browser_programs()
    secret_files = set(datafiles.load("browsers/secret_files")["files"])
    backdoor_ports = set(datafiles.load("malware/backdoor_ports")["ports"])
    flagged: list[dict] = []
    readers: list[dict] = []
    procs: dict[int, dict] = {}

    plat = ctx.platform
    for p in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        info = p.info
        exe = plat.process_exe(info["pid"], info.get("exe") or "")
        name = info.get("name") or ""
        procs[info["pid"]] = {"name": name, "exe": exe}
        cmd = " ".join(info.get("cmdline") or [])[:300]

        if plat.is_fake_kernel_thread(exe, cmd):
            flagged.append({"pid": info["pid"], "name": name, "exe": exe, "cmd": cmd, "severity": "critical",
                            "reason": "pretends to be a kernel thread"})
        sus = plat.classify_exe(exe)
        if sus:
            flagged.append({"pid": info["pid"], "name": name, "exe": exe, "cmd": cmd, "severity": sus[0], "reason": sus[1]})

        # who has browser secrets open?
        if info["pid"] == me or Path(exe.replace(" (deleted)", "")).name.lower() in browser_exes:
            continue
        try:
            files = p.open_files()
        except (psutil.Error, OSError):
            continue
        for f in files:
            low = f.path.lower().replace("\\", "/")
            if Path(low).name in secret_files and any(low.startswith(d) for d in browser_dirs):
                readers.append({"pid": info["pid"], "name": name, "exe": exe, "file": f.path})

    # e.g. Windows: programs in AppData/ProgramData are rated by their digital signature
    plat.review_unsigned(flagged)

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
        c["suspicious"] = c["port"] in backdoor_ports or c["pid"] in flagged_pids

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
