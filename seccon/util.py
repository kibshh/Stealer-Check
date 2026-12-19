from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

if sys.platform.startswith("win"):
    PLATFORM = "windows"
elif sys.platform == "darwin":
    PLATFORM = "macos"
else:
    PLATFORM = "linux"

HOME = Path.home()


def run(cmd: list[str], timeout: float = 120, env: dict | None = None) -> tuple[int, str, str]:
    """Run a command without a shell. Returns (returncode, stdout, stderr).
    returncode is -1 if the program is missing, -2 on timeout."""
    kwargs = {}
    if PLATFORM == "windows":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
            **kwargs,
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return -1, "", f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return -2, "", f"{cmd[0]} timed out after {timeout:.0f}s"


def run_lines(cmd: list[str], timeout: float, on_line) -> tuple[int, str]:
    """Run a command without a shell and pass each stdout line to on_line(line) as it arrives,
    so a long scan keeps its partial output when it times out. Returns (returncode, stderr tail);
    returncode is -1 if the program is missing, -2 on timeout (the process is killed)."""
    kwargs = {"creationflags": 0x08000000} if PLATFORM == "windows" else {}
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             text=True, encoding="utf-8", errors="replace", **kwargs)
    except FileNotFoundError:
        return -1, f"{cmd[0]} not found"
    err_tail: deque[str] = deque(maxlen=20)
    reader = threading.Thread(target=err_tail.extend, args=(p.stderr,), daemon=True)
    reader.start()
    timed_out = threading.Event()

    def stop():
        timed_out.set()
        p.kill()

    timer = threading.Timer(timeout, stop)
    timer.daemon = True
    timer.start()
    try:
        for line in p.stdout:
            on_line(line.rstrip("\n"))
    except BaseException:
        p.kill()
        raise
    finally:
        timer.cancel()
        p.wait()
        reader.join(5)
    if timed_out.is_set():
        return -2, f"{cmd[0]} timed out after {timeout:.0f}s"
    return p.returncode, "".join(err_tail)


def powershell(script: str, timeout: float = 120) -> tuple[int, str, str]:
    return run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


def which(name: str) -> str | None:
    return shutil.which(name)


def env_path(var: str) -> Path | None:
    v = os.environ.get(var)
    return Path(v) if v else None


def read_json(path: Path) -> dict:
    """Parse a JSON file, returning {} if it's missing or invalid."""
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


# --- time helpers -------------------------------------------------------------
_CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def chrome_time(us: int | None) -> datetime | None:
    """Chromium stores times as microseconds since 1601-01-01."""
    if not us or us <= 0:
        return None
    try:
        return _CHROME_EPOCH + timedelta(microseconds=int(us))
    except (OverflowError, ValueError):
        return None


def unix_time(value: float | int | None) -> datetime | None:
    """Accepts seconds, milliseconds or microseconds since the Unix epoch."""
    if not value or value <= 0:
        return None
    v = float(value)
    if v > 1e14:
        v /= 1e6
    elif v > 1e11:
        v /= 1e3
    try:
        return datetime.fromtimestamp(v, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def iso(dt: datetime | None) -> str:
    return dt.isoformat(timespec="seconds") if dt else ""


def days_until(dt: datetime | None) -> float | None:
    if not dt:
        return None
    return (dt - datetime.now(timezone.utc)).total_seconds() / 86400


# --- domains ------------------------------------------------------------------
_TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz", "co.jp", "com.br",
    "com.tr", "co.in", "co.za", "com.mx", "com.ar", "co.rs", "org.rs", "in.rs", "edu.rs",
    "com.cn", "com.hk", "com.sg", "co.kr", "com.ua", "co.il",
}


def site_of(host: str) -> str:
    """Approximate registrable domain: 'www.accounts.google.com' -> 'google.com'."""
    host = host.strip().lstrip(".").lower()
    if host.startswith("http"):
        from urllib.parse import urlparse

        host = urlparse(host).hostname or ""
    host = host.split(":")[0]
    if not host or re.fullmatch(r"[\d.]+", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# --- suspicious command lines (shared by persistence/process checks) -----------
SUSPICIOUS_CMD = [
    (re.compile(r"(curl|wget)[^|;]*\|\s*(ba|z|da)?sh", re.I), "downloads and runs a script"),
    (re.compile(r"base64\s+(-d|--decode)", re.I), "decodes hidden (base64) data"),
    (re.compile(r"/dev/tcp/|\bnc(at)?\b.*\s-e\s|socat\s", re.I), "opens a raw network shell"),
    (re.compile(r"python[0-9.]*\s+-c\s", re.I), "runs inline Python code"),
    (re.compile(r"(^|[\s/])(tmp|var/tmp|dev/shm)/", re.I), "runs something from a temporary folder"),
    (re.compile(r"LD_PRELOAD", re.I), "injects a library into programs"),
    (re.compile(r"powershell[^\n]*\s-(e|ec|enc|encodedcommand)\s", re.I), "runs encoded PowerShell"),
    (re.compile(r"powershell[^\n]*-w(indowstyle)?\s+hidden", re.I), "runs a hidden PowerShell window"),
    (re.compile(r"(iex|invoke-expression|downloadstring|frombase64string|invoke-webrequest|\biwr\b)", re.I),
     "downloads or executes hidden code"),
    (re.compile(r"\bmshta(\.exe)?\b", re.I), "uses mshta (common malware launcher)"),
    (re.compile(r"\b(wscript|cscript)(\.exe)?\b", re.I), "runs a VBScript/JScript file"),
    (re.compile(r"regsvr32[^\n]*/i:\s*http", re.I), "loads code from the internet via regsvr32"),
    (re.compile(r"rundll32[^\n]*\\(appdata|temp|users\\public|programdata)\\", re.I),
     "loads a DLL from a user-writable folder"),
    (re.compile(r"\\(appdata\\local\\temp|users\\public|windows\\temp)\\", re.I),
     "runs something from a temporary/public folder"),
    (re.compile(r"\.(vbs|vbe|js|jse|hta|wsf|scr)(\"|'|\s|$)", re.I), "runs a script file type often used by malware"),
]


def suspicious_reasons(command: str) -> list[str]:
    return [reason for rx, reason in SUSPICIOUS_CMD if rx.search(command or "")]
