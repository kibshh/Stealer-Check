"""Basic system hygiene: updates, firewall, exposed services, disk encryption,
plus items that only exist on one OS (SSH server, screen lock, UAC, RDP...).
Everything OS-specific comes from ctx.platform (seccon/platforms)."""
from __future__ import annotations

import psutil

from ..models import CheckResult
from . import register


def _listening() -> list[dict]:
    """Services listening on a non-loopback address (reachable from the network)."""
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


@register("hardening", "System hardening", "device",
          "Updates, firewall, network-exposed services, disk encryption, and OS-specific settings "
          "(SSH server and screen lock on Linux; UAC and Remote Desktop on Windows).",
          platforms={"linux", "windows"})
def check(ctx) -> CheckResult:
    res = CheckResult()
    p = ctx.platform

    # updates
    upd = p.pending_updates()
    if upd is None:
        res.add("info", "Couldn't check for pending updates", f"System: {p.name}.", p.upgrade_hint() + " Do this at least weekly.")
    else:
        res.data["updates"] = {"total": len(upd.names), "security": None if upd.security is None else len(upd.security),
                               "last_update_days": upd.last_update_days}
        if upd.security:
            res.add("high", f"{len(upd.security)} security update(s) waiting", ", ".join(upd.security[:15]), p.upgrade_hint())
        elif upd.names and upd.security is None:
            res.add("medium", f"{len(upd.names)} update(s) waiting",
                    "This system doesn't mark which ones are security fixes, so treat them as important.", p.upgrade_hint())
        elif upd.names:
            res.add("low", f"{len(upd.names)} update(s) waiting", "", p.upgrade_hint())
        if upd.last_update_days is not None and upd.last_update_days > 40:
            res.add("high", f"No updates installed for {upd.last_update_days} days", "", p.upgrade_hint())
    if p.reboot_needed():
        res.add("medium", "Restart needed to finish updates", "Security fixes (often the kernel) are installed but not active yet.", "Restart the computer.")
    auto = p.auto_updates()
    res.data["auto_updates"] = auto
    if auto is False:
        res.add("medium", "Automatic security updates are off", "", p.auto_updates_hint)

    # firewall and exposed services
    listening = _listening()
    res.data["listening"] = listening
    fw = p.firewall()
    res.data["firewall"] = {"on": fw.on, "tool": fw.tool}
    exposed = "Services reachable from your network: " + (", ".join(f"{l['process']}:{l['port']}" for l in listening) or "none right now")
    if fw.on is False:
        sev = fw.off_severity or ("medium" if listening else "low")
        res.add(sev, f"Firewall ({fw.tool}) is off", "\n".join(x for x in (fw.detail, exposed) if x), fw.enable_hint)
    elif fw.on is None and fw.tool:  # a known firewall whose state couldn't be read
        res.add("info", f"Couldn't read the {fw.tool} status", fw.detail, fw.enable_hint)
    elif fw.on is None:
        res.add("low" if listening else "info", "No firewall detected", "\n".join(x for x in (exposed, fw.detail) if x), fw.enable_hint)
    elif listening:
        res.add("info", f"{len(listening)} service(s) listen on the network (firewall is on)",
                ", ".join(f"{l['process']}:{l['port']}" for l in listening))

    # disk encryption
    enc = p.disk_encrypted()
    res.data["disk_encrypted"] = enc
    if enc is False:
        res.add("medium", "Disk is not encrypted",
                "If the laptop is lost or stolen, all files and browser sessions can be read by plugging in the disk.",
                p.disk_encryption_hint)

    for issue in p.os_specific_hardening(listening):
        res.add(issue.severity, issue.title, issue.detail, issue.recommendation)
    if not res.findings:
        res.add("info", "No hardening problems found", "")
    return res
