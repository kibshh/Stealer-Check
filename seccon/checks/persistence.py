"""Things that start automatically — where malware hides to survive reboots.
The platform adapter lists the entries (autostart folders, services, cron,
registry Run keys, scheduled tasks...); this check rates them the same way on
every OS."""
from __future__ import annotations

from ..models import CheckResult
from ..util import suspicious_reasons
from . import register

ORDER = ["critical", "high", "medium", "low", "info"]


@register("persistence", "Autostart & persistence", "device",
          "Lists everything that starts automatically (autostart, services, cron, registry Run keys, scheduled tasks, startup folder) and flags malware-style entries.",
          platforms={"linux", "windows"})
def check(ctx) -> CheckResult:
    res = CheckResult()
    items = ctx.platform.autostart_entries()
    for it in items:
        reasons = suspicious_reasons(it["command"])
        if reasons:
            it["severity"] = "high"
            it["reason"] = "; ".join(reasons)
        else:
            it["severity"] = it["base"]
            it.setdefault("reason", "")
    items.sort(key=lambda i: ORDER.index(i["severity"]))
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
