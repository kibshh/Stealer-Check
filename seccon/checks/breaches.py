"""Where have my email addresses leaked?

Provider selection (automatic):
  * HIBP key present AND /subscription/status answers -> Have I Been Pwned
    (+ stealer-log search if the plan includes it)
  * no key, key invalid, or subscription ended          -> XposedOrNot (free)

Only the email addresses themselves are sent, over HTTPS, to the provider.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from .. import keystore
from ..models import CheckResult
from ..sites import steps_for
from ..storage import now_iso
from ..util import site_of
from . import register

HIBP = "https://haveibeenpwned.com/api/v3"
XON = "https://api.xposedornot.com/v1"
UA = "seccon-personal-security-console"


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def hibp_subscription(client: httpx.Client, key: str) -> tuple[dict | None, str]:
    """Returns (status_json, problem). problem == '' when subscribed."""
    try:
        r = client.get(f"{HIBP}/subscription/status", headers={"hibp-api-key": key})
    except httpx.HTTPError as exc:
        return None, f"could not reach haveibeenpwned.com ({exc.__class__.__name__})"
    if r.status_code == 200:
        sub = r.json()
        until = _parse_dt(sub.get("SubscribedUntil"))
        if until and until < datetime.now(timezone.utc):
            return sub, "subscription has expired"
        return sub, ""
    if r.status_code in (401, 403):
        return None, "the API key is not accepted (subscription ended or key was regenerated)"
    return None, f"unexpected answer from HIBP (HTTP {r.status_code})"


def subscription_info() -> dict:
    """Used by the Settings / Breaches page without running a full check."""
    key, source = keystore.get_hibp_key()
    if not key:
        return {"has_key": False, "active": False, "source": source}
    with httpx.Client(timeout=20, headers={"user-agent": UA}) as client:
        sub, problem = hibp_subscription(client, key)
    return {"has_key": True, "source": source, "active": not problem, "problem": problem, "sub": sub or {}}


def _hibp_get(client: httpx.Client, key: str, path: str, delay: float):
    for _ in range(4):
        r = client.get(f"{HIBP}{path}", headers={"hibp-api-key": key})
        if r.status_code == 429:
            time.sleep(float(r.headers.get("retry-after", "6")) + 0.5)
            continue
        time.sleep(delay)
        if r.status_code == 404:
            return []
        r.raise_for_status()
        return r.json()
    raise RuntimeError("HIBP rate limit kept being hit")


def _strip_html(s: str) -> str:
    return re.sub(r"<[^>]+>", "", s or "").strip()


def _hibp_breaches(client, key, email, delay) -> list[dict]:
    raw = _hibp_get(client, key, f"/breachedaccount/{quote(email)}?truncateResponse=false&includeUnverified=true", delay)
    return [
        {
            "name": b.get("Title") or b.get("Name"),
            "domain": (b.get("Domain") or "").lower(),
            "date": b.get("BreachDate", ""),
            "data": b.get("DataClasses", []),
            "description": _strip_html(b.get("Description", ""))[:600],
            "verified": b.get("IsVerified", True),
            "stealer_log": bool(b.get("IsStealerLog")),
            "source": "HIBP",
        }
        for b in raw
    ]


def _xon_breaches(client, email) -> list[dict]:
    for attempt in range(3):
        r = client.get(f"{XON}/breach-analytics", params={"email": email})
        if r.status_code == 429:
            time.sleep(3 + attempt * 3)
            continue
        if r.status_code == 404:
            return []
        r.raise_for_status()
        body = r.json()
        details = ((body or {}).get("ExposedBreaches") or {}).get("breaches_details") or []
        time.sleep(1.2)  # be polite to a free service
        return [
            {
                "name": b.get("breach", ""),
                "domain": (b.get("domain") or "").lower(),
                "date": str(b.get("xposed_date", "")),
                "data": [x for x in (b.get("xposed_data") or "").split(";") if x],
                "description": (b.get("details") or "")[:600],
                "verified": b.get("verified") == "Yes",
                "stealer_log": False,
                "password_risk": b.get("password_risk", ""),
                "source": "XposedOrNot",
            }
            for b in details
        ]
    raise RuntimeError("XposedOrNot rate limit kept being hit")


def _breach_year(b: dict) -> int:
    m = re.match(r"(\d{4})", b.get("date") or "")
    return int(m.group(1)) if m else 0


def _severity(b: dict) -> str:
    if b.get("stealer_log"):
        return "high"
    has_pw = any("password" in d.lower() for d in b["data"])
    recent = _breach_year(b) >= datetime.now().year - 3
    if has_pw and recent:
        return "high"
    if has_pw:
        return "medium"
    return "low"


def _phone_steps(domain: str) -> str:
    if not domain:
        return ("If you still have this account, change its password to a new one from your password manager "
                "and enable 2FA. If you ever reused that password elsewhere, change it on those sites too.")
    s = steps_for(site_of(domain))
    return (f"1) New password: generate one in your password manager and save it in the entry for {site_of(domain)}, "
            f"then change it here: {s['password']}. 2) Sessions: {s['sessions']}. 3) 2FA: {s['twofa']}. "
            "If you ever reused this password on other sites, change those too. Then tick it off on the Accounts page. "
            "Tip: if this computer might be infected, do these steps from your phone.")


@register(
    "breaches", "Email breach exposure", "identity",
    "Looks up your email addresses in breach databases (Have I Been Pwned if subscribed, otherwise XposedOrNot).",
    network=True,
)
def check(ctx) -> CheckResult:
    res = CheckResult()
    emails = ctx.config.emails
    if not emails:
        res.status = "skipped"
        res.message = "Add your email addresses on the Settings page first."
        return res

    key, key_source = keystore.get_hibp_key()
    with httpx.Client(timeout=30, headers={"user-agent": UA}) as client:
        sub, problem = (None, "no API key")
        if key:
            sub, problem = hibp_subscription(client, key)
        provider = "HIBP" if key and not problem else "XposedOrNot"
        res.data["provider"] = provider
        res.data["subscription"] = sub or {}
        res.data["key_source"] = key_source

        if key and problem:
            res.add("low", "HIBP key present but not usable — using the free provider",
                    f"Have I Been Pwned says: {problem}.",
                    "If you cancelled on purpose, remove the key on the Settings page. To use HIBP again, "
                    "re-subscribe at haveibeenpwned.com/API/Key and paste the new key in Settings.",
                    "https://haveibeenpwned.com/API/Key")

        stealer_ok = bool(sub and not problem and sub.get("IncludesStealerLogs"))
        rpm = (sub or {}).get("Rpm") or 10
        delay = 60.0 / max(int(rpm), 1) + 0.2
        checked_at = ctx.config.get("hibp_checked_at") or {}
        per_email = {}
        for email in emails:
            entry = {"breaches": [], "stealer_domains": [], "error": ""}
            try:
                if provider == "HIBP":
                    entry["breaches"] = _hibp_breaches(client, key, email, delay)
                    if stealer_ok:
                        try:
                            entry["stealer_domains"] = _hibp_get(client, key, f"/stealerlogsbyemail/{quote(email)}", delay) or []
                        except Exception as exc:
                            entry["error"] = f"stealer-log lookup failed: {exc}"
                    checked_at[email] = now_iso()
                else:
                    entry["breaches"] = _xon_breaches(client, email)
            except Exception as exc:
                entry["error"] = f"{exc.__class__.__name__}: {exc}"
            entry["breaches"].sort(key=_breach_year, reverse=True)
            per_email[email] = entry
        ctx.config.set("hibp_checked_at", checked_at)

    res.data["emails"] = per_email
    res.data["stealer_logs_available"] = stealer_ok

    # ---- findings -------------------------------------------------------------
    for email, entry in per_email.items():
        if entry["error"]:
            res.add("low", f"Lookup problem for {email}", entry["error"], "Try again in a few minutes.")
        for dom in entry["stealer_domains"]:
            ctx.store.upsert_account(site_of(dom), email, "stealer-log")
            res.add("critical", f"{email} found in INFOSTEALER logs for {dom}",
                    "Malware on a device you used captured this login (password and/or session cookies) for this site.",
                    "First make sure the infected device is cleaned (Device page). Then " + _phone_steps(dom))
        minor = []
        for b in entry["breaches"]:
            if b["domain"]:
                ctx.store.upsert_account(site_of(b["domain"]), email, "breach")
            sev = _severity(b)
            b["severity"] = sev
            if sev == "low":
                minor.append(b["name"])
                continue
            data = ", ".join(b["data"][:8])
            res.add(sev, f"{email} leaked in {b['name']} ({b['date'] or 'date unknown'})",
                    f"Exposed: {data}." + (f" Domain: {b['domain']}." if b["domain"] else ""),
                    _phone_steps(b["domain"]))
        if minor:
            res.add("low", f"{email}: {len(minor)} other leak(s) without passwords",
                    ", ".join(minor[:60]) + (" …" if len(minor) > 60 else ""),
                    "No password leaked there, but expect spam and phishing at this address. Be suspicious of emails that "
                    "mention these services, and never log in through links in such emails.")
        if not entry["error"] and not entry["breaches"] and not entry["stealer_domains"]:
            res.add("info", f"No known breaches for {email}", f"Checked with {provider}.")

    # ---- subscription advice --------------------------------------------------
    if provider == "HIBP" and sub:
        until = _parse_dt(sub.get("SubscribedUntil"))
        all_checked = all(email in checked_at for email in emails)
        res.data["subscribed_until"] = until.isoformat() if until else ""
        if all_checked:
            res.add("info", "HIBP: all your emails are checked — you can cancel the subscription now",
                    f"Plan: {sub.get('SubscriptionName', '?')}. Paid until {until:%Y-%m-%d}." if until else "",
                    "Cancel in your HIBP dashboard; the key keeps working until the paid-until date and this console "
                    "will then switch to the free provider automatically. For free ongoing alerts, register each email at "
                    "haveibeenpwned.com/NotifyMe. Re-subscribe for one month every ~6 months or after big breach news.",
                    "https://haveibeenpwned.com/Dashboard")
    elif not key:
        res.add("info", "Using the free XposedOrNot database",
                "HIBP has better coverage and (on higher plans) infostealer-log search, which reveals accounts whose "
                "passwords or session cookies were stolen by malware.",
                "Optional: buy one month at haveibeenpwned.com/API/Key, paste the key in Settings, run this check, then cancel. "
                "Free alternative for ongoing alerts: haveibeenpwned.com/NotifyMe.",
                "https://haveibeenpwned.com/API/Key")
    return res
