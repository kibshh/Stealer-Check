"""Rootkit scan + hardening audit (Linux, needs root via pkexec)."""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

from .. import datafiles
from ..models import CheckResult
from ..util import run, which
from . import register

SCRIPT = Path(__file__).resolve().parent.parent / "root_audit.sh"


def _known_rkhunter_false_positives() -> re.Pattern:
    """Warnings matching knowledge/configs/malware/rkhunter_false_positives.toml (case ignored)."""
    return datafiles.compile_any(datafiles.load("malware/rkhunter_false_positives")["patterns"])


def _sections(text: str) -> dict[str, dict]:
    out = {}
    for block in text.split("@@@SECTION ")[1:]:
        name, _, body = block.partition("\n")
        body = body.split("@@@END")[0]
        rc = re.search(r"^@@@RC (\d+)", body, re.M)
        out[name.strip()] = {
            "missing": "@@@MISSING" in body,
            "rc": int(rc.group(1)) if rc else None,
            "output": re.sub(r"^@@@.*$", "", body, flags=re.M).strip(),
        }
    return out


def _rkhunter(sec: dict, res: CheckResult) -> list[str]:
    warnings, cur = [], None
    for line in sec["output"].splitlines():
        if line.startswith("Warning:"):
            cur = line[len("Warning:"):].strip()
            warnings.append(cur)
        elif cur is not None and line.startswith((" ", "\t")) and line.strip():
            warnings[-1] += " " + line.strip()
    known_fp = _known_rkhunter_false_positives()
    for w in warnings:
        if re.search(r"rootkit", w, re.I) and not known_fp.search(w):
            sev = "high"
        elif known_fp.search(w):
            sev = "info"
        else:
            sev = "medium"
        res.add(sev, "rkhunter: " + w[:110], w,
                "rkhunter has many false alarms (often files changed by system updates). Search the exact warning text online; "
                "after a system update you can refresh its baseline with: sudo rkhunter --propupd")
    return warnings


def _chkrootkit(sec: dict, res: CheckResult) -> list[str]:
    lines = [l.strip() for l in sec["output"].splitlines() if l.strip()]
    noise = []
    for l in lines:
        if "INFECTED" in l:
            res.add("high", "chkrootkit: " + l[:110], l,
                    "Possible rootkit. Search the exact line online (some are known false alarms). If real, back up documents and reinstall the OS.")
        elif re.search(r"possible|warning", l, re.I):
            res.add("medium", "chkrootkit: " + l[:110], l, "Often a false alarm; search the exact line online.")
        else:
            noise.append(l)
    if noise:
        res.add("info", f"chkrootkit listed {len(noise)} other line(s)", "\n".join(noise[:30]),
                "Usually hidden files from installed software (.gitignore, .build-id...). Normally harmless.")
    return lines


def _lynis(sec: dict, res: CheckResult) -> dict:
    text = sec["output"]
    m = re.search(r"Hardening index\s*:\s*(\d+)", text)
    index = int(m.group(1)) if m else None
    warnings = re.findall(r"^\s*!\s+(.+?)\s*\[([A-Z]+-\d+)\]", text, re.M)
    suggestions = re.findall(r"^\s*\*\s+(.+?)\s*\[([A-Z]+-\d+)\]", text, re.M)
    if index is not None:
        res.add("medium" if index < 60 else "info", f"Lynis hardening index: {index}/100",
                "Above ~70 is good for a desktop.", "Work through the Lynis suggestions below, most important first.")
    for text_, tid in warnings:
        res.add("medium", f"Lynis warning: {text_}", f"Test {tid}", f"Details: https://cisofy.com/lynis/controls/{tid}/",
                f"https://cisofy.com/lynis/controls/{tid}/")
    if suggestions:
        res.add("low", f"Lynis has {len(suggestions)} hardening suggestion(s)",
                "\n".join(f"• {t} [{i}]" for t, i in suggestions[:25]), "See the full list below.")
    return {"index": index, "warnings": warnings, "suggestions": suggestions}


@register("root_audit", "Rootkit scan & hardening audit", "device",
          "Runs rkhunter, chkrootkit and Lynis as root (you'll get a password dialog). Takes ~5 minutes.",
          platforms={"linux"}, quick=False, long=True)
def check(ctx) -> CheckResult:
    res = CheckResult()
    fallback = Path(ctx.data_dir) / "root-audit.txt"
    manual_cmd = f"sudo sh {SCRIPT} > {fallback}"
    output, source = "", ""
    if which("pkexec") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        rc, out, err = run(["pkexec", "/bin/sh", str(SCRIPT)], timeout=45 * 60)
        if "@@@SECTION" in out:
            output, source = out, "pkexec"
        elif rc in (126, 127):
            res.message = "Password dialog was cancelled."
    if not output and fallback.exists() and time.time() - fallback.stat().st_mtime < 7 * 86400:
        output = fallback.read_text(errors="replace")
        source = f"file {fallback}"
    res.data["manual_command"] = manual_cmd
    if not output:
        res.status = "skipped"
        res.message = (res.message + " " if res.message else "") + "Needs root. Use the button again and enter your password, or run it in a terminal."
        res.add("info", "Root audit not run yet", f"Run in a terminal:\n{manual_cmd}\nthen run this check again.",
                "If the tools aren't installed yet: " + ctx.platform.install_hint("rkhunter", "chkrootkit", "lynis"))
        return res
    res.data["source"] = source
    secs = _sections(output)
    missing = [n for n, s in secs.items() if s["missing"]]
    if missing:
        res.add("low", "Not installed: " + ", ".join(missing), "", ctx.platform.install_hint(*missing))
    if "rkhunter" in secs and not secs["rkhunter"]["missing"]:
        res.data["rkhunter"] = _rkhunter(secs["rkhunter"], res)
    if "chkrootkit" in secs and not secs["chkrootkit"]["missing"]:
        res.data["chkrootkit"] = _chkrootkit(secs["chkrootkit"], res)
    if "lynis" in secs and not secs["lynis"]["missing"]:
        res.data["lynis"] = _lynis(secs["lynis"], res)
    return res
