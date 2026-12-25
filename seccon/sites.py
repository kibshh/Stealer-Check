"""Knowledge base of important sites: how to recognise a logged-in session in
browser cookies, and step-by-step instructions to secure the account.

The facts live in seccon/knowledge/configs/sites/<category>.toml (one file per account
category, so a site's category is the file it's in) and seccon/knowledge/configs/accounts/.
Anyone can correct a menu path or add a site there without touching code; this
module turns them into Site objects.

Instructions are written for the site's mobile app or website, so they can be
followed on a phone, the recommended place to change passwords when the
computer might be infected. The dashboard never asks for or stores passwords.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from . import datafiles


@dataclass(frozen=True)
class Site:
    name: str
    category: str  # the sites/<category>.toml file it comes from
    session_cookies: frozenset = field(default_factory=frozenset)
    password: str = ""     # where to change the password (in the site's app or website)
    sessions: str = ""     # where to see / log out other sessions
    twofa: str = ""        # where to enable 2FA / passkeys
    best_2fa: str = ""


def critical_categories() -> list[str]:
    """Account categories treated as most important, in display order."""
    return datafiles.load("accounts/important_categories")["categories"]


def _generic() -> dict:
    return datafiles.load("accounts/generic_steps")


@lru_cache(maxsize=1)
def all_sites() -> dict[str, Site]:
    """domain -> Site; important categories first (in their listed order), then the rest by name."""
    files = datafiles.load_folder("sites")
    important = critical_categories()
    order = important + sorted(c for c in files if c not in important)
    default_2fa = _generic()["best_2fa"]
    return {
        s["domain"]: Site(s["name"], category, frozenset(s.get("session_cookies", [])), s.get("password", ""),
                          s.get("sessions", ""), s.get("twofa", ""), s.get("best_2fa", default_2fa))
        for category in order for s in files[category]["site"]
    }


def lookup(domain: str) -> Site | None:
    return all_sites().get(domain)


def generic_steps(domain: str) -> dict:
    g = _generic()
    return {k: g[k].replace("{domain}", domain) for k in ("password", "sessions", "twofa")}


def steps_for(domain: str) -> dict:
    site = lookup(domain)
    base = generic_steps(domain)
    if not site:
        return {"name": domain, "category": "", **base, "best_2fa": _generic()["best_2fa"]}
    return {
        "name": site.name,
        "category": site.category,
        "password": site.password or base["password"],
        "sessions": site.sessions or base["sessions"],
        "twofa": site.twofa or base["twofa"],
        "best_2fa": site.best_2fa,
    }
