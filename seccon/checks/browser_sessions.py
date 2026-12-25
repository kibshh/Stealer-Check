"""Which sites keep you logged in? Session cookies are what infostealers take to hijack accounts.

Reads only cookie METADATA (site, cookie name, expiry, last use). Cookie
values are never selected, so nothing secret is read or stored."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache

from .. import datafiles
from ..browsers import DatabaseLocked, chromium_cookie_db, discover, open_ro
from ..models import CheckResult
from ..sites import critical_categories, lookup, steps_for
from ..util import chrome_time, days_until, iso, site_of, unix_time
from . import register



@lru_cache(maxsize=1)
def _login_name_rules() -> tuple[re.Pattern, re.Pattern]:
    """(looks like a login cookie, but is analytics/consent) built from knowledge/configs/browsers/login_cookie_names.toml."""
    c = datafiles.load("browsers/login_cookie_names")
    esc = re.escape
    login = ([esc(x) for x in c["login_name_contains"]] + [f"^{esc(x)}$" for x in c["login_name_is"]]
             + [f"^{esc(x)}" for x in c["login_name_starts_with"]] + [f"{esc(x)}$" for x in c["login_name_ends_with"]])
    not_login = [f"^{esc(x)}" for x in c["not_login_starts_with"]]
    return datafiles.compile_any(login), datafiles.compile_any(not_login)


def looks_like_login_cookie(name: str) -> bool:
    login, not_login = _login_name_rules()
    return bool(login.search(name)) and not not_login.search(name)


def _rows_chromium(prof):
    db = chromium_cookie_db(prof)
    if not db:
        return []
    con = open_ro(db)
    try:
        return [
            (host, name, chrome_time(exp), bool(persistent), chrome_time(last))
            for host, name, exp, persistent, last in con.execute(
                "SELECT host_key, name, expires_utc, is_persistent, last_access_utc FROM cookies"
            )
        ]
    finally:
        con.close()


def _rows_firefox(prof):
    db = prof.path / "cookies.sqlite"
    if not db.exists():
        return []
    con = open_ro(db)
    try:
        return [
            (host, name, unix_time(exp), True, unix_time(last))
            for host, name, exp, last in con.execute("SELECT host, name, expiry, lastAccessed FROM moz_cookies")
        ]
    finally:
        con.close()


def analyse(rows) -> list[dict]:
    sites: dict[str, dict] = defaultdict(lambda: {"cookies": 0, "auth": set(), "known": False, "expires": None, "last_used": None})
    for host, name, exp, persistent, last in rows:
        site = site_of(host)
        s = sites[site]
        s["cookies"] += 1
        if last and (s["last_used"] is None or last > s["last_used"]):
            s["last_used"] = last
        known = lookup(site)
        is_auth = False
        if known and name in known.session_cookies:
            is_auth = True
            s["known"] = True
        elif persistent and looks_like_login_cookie(name):
            d = days_until(exp)
            is_auth = d is not None and d > 1
        if is_auth:
            s["auth"].add(name)
            if exp and (s["expires"] is None or exp > s["expires"]):
                s["expires"] = exp
    out = []
    for site, s in sites.items():
        if not s["auth"]:
            continue
        info = lookup(site)
        out.append({
            "site": site,
            "name": info.name if info else site,
            "category": info.category if info else "",
            "confidence": "known" if s["known"] else "likely",
            "cookie_names": sorted(s["auth"])[:6],
            "expires": iso(s["expires"]),
            "days_left": round(days_until(s["expires"]) or 0),
            "last_used": iso(s["last_used"]),
        })
    critical = critical_categories()
    out.sort(key=lambda x: (x["category"] not in critical, x["confidence"] != "known", x["site"]))
    return out


@register("browser_sessions", "Logged-in sessions (cookies)", "browsers",
          "Finds sites where your browsers hold login cookies — exactly what infostealers steal. Reads metadata only, never cookie values.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    res.data["profiles"] = []
    locked = []
    for prof in discover():
        try:
            rows = _rows_chromium(prof) if prof.engine == "chromium" else _rows_firefox(prof)
        except DatabaseLocked:
            locked.append(prof.label)
            continue
        sessions = analyse(rows)
        res.data["profiles"].append({"label": prof.label, "total_cookies": len(rows), "sessions": sessions})

        important = [s for s in sessions if s["category"] in critical_categories()]
        for s in sessions:
            if s["confidence"] == "known":
                ctx.store.upsert_account(s["site"], "", "session")
        if important:
            lines = []
            for s in important:
                st = steps_for(s["site"])
                lines.append(f"• {s['name']}: {st['sessions']}")
            res.add("medium", f"{prof.label}: logged in to {len(important)} important account(s)",
                    "If this computer ever had an infostealer, these sessions could be in an attacker's hands — "
                    "they work without your password or 2FA:\n" + ", ".join(s["name"] for s in important),
                    "Do this for each account, from your phone, or from this computer once the Device scans are clean "
                    "(changing the password + logging out everywhere kills stolen cookies):\n" + "\n".join(lines))
        long_lived = [s for s in sessions if s["days_left"] > 365]
        if long_lived:
            res.add("low", f"{prof.label}: {len(long_lived)} login(s) last more than a year",
                    ", ".join(s["name"] for s in long_lived[:20]),
                    "Log out of sites you rarely use (fewer live sessions = less to steal). "
                    "Optional: in browser settings, clear cookies on exit for everything except a few sites you trust.")
        if len(sessions) > 40:
            res.add("low", f"{prof.label}: {len(sessions)} sites keep you logged in",
                    "That's a lot of stealable sessions.",
                    "Delete cookies for sites you don't use any more (browser → Settings → Privacy → Cookies and site data → See all site data).")
    if locked:
        res.add("info", "Some browsers were busy", "Could not read cookies for: " + ", ".join(locked),
                "Close those browsers completely and run this check again (Windows locks the cookie file while Chrome/Edge run).")
    res.data["scanned_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return res
