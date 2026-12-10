"""Find browser profiles on Linux, Windows and macOS and open their
databases strictly read-only (immutable, no locks, no writes)."""
from __future__ import annotations

import configparser
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .util import HOME, PLATFORM, env_path

CHROMIUM_EXES = {
    "chrome", "chrome.exe", "google-chrome", "chromium", "chromium-browser", "chromium.exe",
    "msedge", "msedge.exe", "microsoft-edge", "brave", "brave.exe", "brave-browser",
    "chrome_crashpad_handler", "msedge_crashpad_handler", "msedgewebview2.exe",
}
FIREFOX_EXES = {"firefox", "firefox.exe", "firefox-bin", "firefox-esr"}
BROWSER_EXES = CHROMIUM_EXES | FIREFOX_EXES


@dataclass
class Profile:
    browser: str   # Chrome | Edge | Brave | Chromium | Firefox
    engine: str    # chromium | firefox
    name: str
    path: Path

    @property
    def label(self) -> str:
        return f"{self.browser} — {self.name}"


def chromium_roots() -> list[tuple[str, Path]]:
    if PLATFORM == "windows":
        local = env_path("LOCALAPPDATA") or HOME / "AppData" / "Local"
        return [
            ("Chrome", local / "Google" / "Chrome" / "User Data"),
            ("Edge", local / "Microsoft" / "Edge" / "User Data"),
            ("Brave", local / "BraveSoftware" / "Brave-Browser" / "User Data"),
            ("Chromium", local / "Chromium" / "User Data"),
        ]
    if PLATFORM == "macos":
        sup = HOME / "Library" / "Application Support"
        return [
            ("Chrome", sup / "Google" / "Chrome"),
            ("Edge", sup / "Microsoft Edge"),
            ("Brave", sup / "BraveSoftware" / "Brave-Browser"),
            ("Chromium", sup / "Chromium"),
        ]
    cfg = HOME / ".config"
    return [
        ("Chrome", cfg / "google-chrome"),
        ("Edge", cfg / "microsoft-edge"),
        ("Brave", cfg / "BraveSoftware" / "Brave-Browser"),
        ("Chromium", cfg / "chromium"),
        ("Chromium", HOME / "snap" / "chromium" / "common" / "chromium"),
        ("Chrome", HOME / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),
        ("Edge", HOME / ".var" / "app" / "com.microsoft.Edge" / "config" / "microsoft-edge"),
    ]


def firefox_roots() -> list[Path]:
    if PLATFORM == "windows":
        roaming = env_path("APPDATA") or HOME / "AppData" / "Roaming"
        return [roaming / "Mozilla" / "Firefox"]
    if PLATFORM == "macos":
        return [HOME / "Library" / "Application Support" / "Firefox"]
    return [
        HOME / ".mozilla" / "firefox",
        HOME / "snap" / "firefox" / "common" / ".mozilla" / "firefox",  # Ubuntu default (snap)
        HOME / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",  # flatpak
    ]


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def discover() -> list[Profile]:
    profiles: list[Profile] = []
    seen: set[Path] = set()
    for browser, root in chromium_roots():
        if not root.is_dir():
            continue
        info = read_json(root / "Local State").get("profile", {}).get("info_cache", {})
        for d in sorted(root.iterdir()):
            if not d.is_dir() or not (d.name == "Default" or d.name.startswith("Profile ")):
                continue
            if not (d / "Preferences").exists():
                continue
            rp = d.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            name = info.get(d.name, {}).get("name") or d.name
            profiles.append(Profile(browser, "chromium", f"{name} ({d.name})" if name != d.name else name, d))
    for root in firefox_roots():
        ini = root / "profiles.ini"
        if not ini.exists():
            continue
        cp = configparser.RawConfigParser()
        try:
            cp.read(ini, encoding="utf-8")
        except (configparser.Error, OSError):
            continue
        for section in cp.sections():
            if not section.startswith("Profile"):
                continue
            rel = cp.get(section, "Path", fallback="")
            if not rel:
                continue
            is_rel = cp.get(section, "IsRelative", fallback="1") == "1"
            path = (root / rel) if is_rel else Path(rel)
            if not path.is_dir() or not ((path / "prefs.js").exists() or (path / "cookies.sqlite").exists()):
                continue
            rp = path.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            profiles.append(Profile("Firefox", "firefox", cp.get(section, "Name", fallback=path.name), path))
    return profiles


class DatabaseLocked(Exception):
    pass


def open_ro(path: Path) -> sqlite3.Connection:
    """Open a browser SQLite DB read-only without taking locks.

    On Windows, Chrome/Edge hold an exclusive lock on some files while running;
    in that case DatabaseLocked is raised and the UI asks to close the browser."""
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=1)
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        return con
    except sqlite3.Error as exc:
        raise DatabaseLocked(str(exc)) from exc


def chromium_cookie_db(profile: Profile) -> Path | None:
    for p in (profile.path / "Network" / "Cookies", profile.path / "Cookies"):
        if p.exists():
            return p
    return None


def chromium_prefs(profile: Profile) -> dict:
    """Merge Preferences and Secure Preferences (extension settings live in either)."""
    prefs = read_json(profile.path / "Preferences")
    secure = read_json(profile.path / "Secure Preferences")
    merged = dict(prefs)
    ext = dict(prefs.get("extensions", {}).get("settings", {}))
    ext.update(secure.get("extensions", {}).get("settings", {}))
    merged.setdefault("extensions", {})
    merged["extensions"] = {**merged["extensions"], "settings": ext}
    return merged


def firefox_prefs(profile: Profile) -> dict:
    """Parse user_pref("name", value); lines from prefs.js."""
    import re

    out = {}
    try:
        text = (profile.path / "prefs.js").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for m in re.finditer(r'user_pref\("([^"]+)",\s*(.+?)\);', text):
        raw = m.group(2).strip()
        if raw in ("true", "false"):
            out[m.group(1)] = raw == "true"
        elif raw.startswith('"'):
            out[m.group(1)] = raw.strip('"')
        else:
            try:
                out[m.group(1)] = int(raw)
            except ValueError:
                out[m.group(1)] = raw
    return out
