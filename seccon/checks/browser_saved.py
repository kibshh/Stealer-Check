"""Passwords and payment cards saved inside browsers.

Infostealers grab browser password stores first. Passwords belong in a
dedicated password manager, so the browser stores should be empty and
"offer to save passwords" switched off. Only site + username + counts are
read; password and card columns are never selected."""
from __future__ import annotations

import json

from ..browsers import DatabaseLocked, chromium_prefs, discover, firefox_prefs, open_ro, read_json
from ..models import CheckResult
from ..util import chrome_time, iso, site_of, unix_time
from . import register


def _chromium(prof) -> dict:
    out = {"logins": [], "cards": 0, "saving_enabled": True, "card_autofill": True, "locked": False}
    for fname in ("Login Data", "Login Data For Account"):
        db = prof.path / fname
        if not db.exists():
            continue
        try:
            con = open_ro(db)
        except DatabaseLocked:
            out["locked"] = True
            continue
        try:
            for origin, user, last_used in con.execute(
                "SELECT origin_url, username_value, date_last_used FROM logins WHERE blacklisted_by_user = 0"
            ):
                out["logins"].append({"site": site_of(origin), "url": origin, "username": user or "",
                                      "last_used": iso(chrome_time(last_used))})
        except Exception:
            pass
        finally:
            con.close()
    web = prof.path / "Web Data"
    if web.exists():
        try:
            con = open_ro(web)
            try:
                out["cards"] = con.execute("SELECT COUNT(*) FROM credit_cards").fetchone()[0]
            except Exception:
                pass
            con.close()
        except DatabaseLocked:
            out["locked"] = True
    prefs = chromium_prefs(prof)
    out["saving_enabled"] = prefs.get("credentials_enable_service", True) is not False
    out["card_autofill"] = prefs.get("autofill", {}).get("credit_card_enabled", True) is not False
    return out


def _firefox(prof) -> dict:
    out = {"logins": [], "cards": 0, "saving_enabled": True, "card_autofill": True, "locked": False}
    data = read_json(prof.path / "logins.json")
    for lg in data.get("logins", []):
        # usernames are encrypted in Firefox; we only show the site
        out["logins"].append({"site": site_of(lg.get("hostname", "")), "url": lg.get("hostname", ""),
                              "username": "", "last_used": iso(unix_time(lg.get("timeLastUsed")))})
    cards = read_json(prof.path / "autofill-profiles.json").get("creditCards", [])
    out["cards"] = len(cards)
    prefs = firefox_prefs(prof)
    out["saving_enabled"] = prefs.get("signon.rememberSignons", True) is not False
    out["card_autofill"] = prefs.get("extensions.formautofill.creditCards.enabled", True) is not False
    return out


@register("browser_saved", "Passwords & cards saved in browsers", "browsers",
          "Counts passwords and payment cards stored in browsers (infostealers' first target). Never reads the secrets themselves.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    res.data["profiles"] = []
    for prof in discover():
        info = _chromium(prof) if prof.engine == "chromium" else _firefox(prof)
        res.data["profiles"].append({"label": prof.label, **info})
        for lg in info["logins"]:
            if lg["site"]:
                user = lg["username"] if "@" in lg["username"] else ""
                ctx.store.upsert_account(lg["site"], user, "browser-password")
        n = len(info["logins"])
        if n:
            sites = sorted({lg["site"] for lg in info["logins"] if lg["site"]})
            res.add("high", f"{prof.label}: {n} password(s) saved in the browser",
                    "Sites: " + ", ".join(sites[:40]) + (" …" if len(sites) > 40 else ""),
                    "1) Make sure each of these is in your password manager — they're all listed on the Accounts page "
                    "(source 'browser-password') so you can tick them off. 2) Change each one to a new generated "
                    "password (consider the old ones exposed; use your phone if this PC might be infected). 3) Then delete them here: "
                    + ("Firefox → Settings → Privacy & Security → Saved passwords → ⋯ → Remove all."
                       if prof.engine == "firefox" else
                       f"{prof.browser} → Settings → Autofill and passwords → Password Manager → select all → Delete."))
        if info["saving_enabled"]:
            res.add("medium" if n else "low", f"{prof.label}: browser still offers to save passwords",
                    "Passwords are safer in a dedicated password manager than in the browser.",
                    "Firefox → Settings → Privacy & Security → untick 'Ask to save passwords'." if prof.engine == "firefox"
                    else f"{prof.browser} → Settings → Autofill and passwords → Password Manager → Settings → turn off 'Offer to save passwords' and 'Sign in automatically'.")
        if info["cards"]:
            res.add("high", f"{prof.label}: {info['cards']} payment card(s) saved in the browser",
                    "Saved cards can be stolen by malware.",
                    "Delete them (browser → Settings → Autofill → Payment methods) and turn off card autofill. "
                    "Check your bank statements for unknown transactions.")
        if info["locked"]:
            res.add("info", f"{prof.label}: some data was locked", "", "Close the browser and run this check again.")
    if not res.data["profiles"]:
        res.message = "No browser profiles found."
    return res
