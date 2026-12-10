"""Knowledge base of important sites: how to recognise a logged-in session in
browser cookies, and step-by-step instructions to secure the account.

Instructions are written for the site's mobile app or website, so they can be
followed on a phone, the recommended place to change passwords when the
computer might be infected. The dashboard never asks for or stores passwords.
Menu names drift over time; if a path has moved, use the app's settings
search for "password", "security" or "devices".
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Site:
    name: str
    category: str  # email | social | finance | dev | shopping | media | ai | passwords
    session_cookies: frozenset = field(default_factory=frozenset)
    password: str = ""     # where to change the password (on the phone)
    sessions: str = ""     # where to see / log out other sessions
    twofa: str = ""        # where to enable 2FA / passkeys
    best_2fa: str = "authenticator app or passkey"


def _s(*names: str) -> frozenset:
    return frozenset(names)


SITES: dict[str, Site] = {
    "instagram.com": Site(
        "Instagram", "social", _s("sessionid"),
        password="Instagram app → Profile → ☰ → Accounts Center → Password and security → Change password",
        sessions="Instagram app → Profile → ☰ → Accounts Center → Password and security → Where you're logged in → select account → Select devices to log out → Select all → Log out",
        twofa="Instagram app → Profile → ☰ → Accounts Center → Password and security → Two-factor authentication → Authentication app",
    ),
    "facebook.com": Site(
        "Facebook", "social", _s("c_user", "xs"),
        password="Facebook app → Menu → Settings & privacy → Settings → Accounts Center → Password and security → Change password",
        sessions="Facebook app → Menu → Settings → Accounts Center → Password and security → Where you're logged in → Log out of all",
        twofa="Facebook app → Accounts Center → Password and security → Two-factor authentication → Authentication app",
    ),
    "google.com": Site(
        "Google / Gmail", "email",
        _s("SID", "__Secure-1PSID", "__Secure-3PSID", "SAPISID", "SSID"),
        password="Gmail or Google app → profile picture → Manage your Google Account → Security → Password",
        sessions="Google app → Manage your Google Account → Security → Your devices → Manage all devices → sign out every device you don't recognise (or all except the device you're using)",
        twofa="Manage your Google Account → Security → 2-Step Verification → add Passkeys and Authenticator; turn OFF SMS as a fallback once those work",
        best_2fa="passkey (stored in your password manager or your phone)",
    ),
    "youtube.com": Site("YouTube (Google account)", "media", _s("__Secure-1PSID", "__Secure-3PSID", "LOGIN_INFO"),
                        password="Same as your Google account", sessions="Same as your Google account",
                        twofa="Same as your Google account"),
    "live.com": Site(
        "Microsoft / Outlook", "email", _s("__Host-MSAAUTH", "MSPAuth", "WLSSC"),
        password="Browser → account.microsoft.com → Security → Change password",
        sessions="Browser → account.microsoft.com → Security → Manage how I sign in → Sign me out of all devices",
        twofa="Browser → account.microsoft.com → Security → Manage how I sign in → Two-step verification (use Microsoft Authenticator or a passkey)",
    ),
    "microsoftonline.com": Site("Microsoft work/school", "email", _s("ESTSAUTHPERSISTENT", "ESTSAUTH")),
    "apple.com": Site(
        "Apple Account", "email", _s("myacinfo"),
        password="On an Apple device: Settings → [your name] → Sign-In & Security → Change Password (or account.apple.com)",
        sessions="On an Apple device: Settings → [your name] → device list → remove devices you don't recognise (or account.apple.com → Devices)",
        twofa="Apple Account already uses two-factor; add Security Keys under Sign-In & Security if you own one",
    ),
    "icloud.com": Site("iCloud", "email", _s("X-APPLE-WEBAUTH-TOKEN")),
    "proton.me": Site(
        "Proton", "email",
        password="Proton Mail app → Settings → Account → Password",
        sessions="Proton Mail app → Settings → Security → Session management → Revoke all other sessions",
        twofa="Browser → account.proton.me → Settings → Account and password → Two-factor authentication",
    ),
    "yahoo.com": Site("Yahoo", "email", _s("T", "Y"),
                      password="Yahoo Mail app → Profile → Account info → Security settings → Change password",
                      sessions="Yahoo account security → Recent activity → sign out of sessions",
                      twofa="Yahoo account security → Two-step verification"),
    "x.com": Site(
        "X (Twitter)", "social", _s("auth_token"),
        password="X app → Settings and privacy → Your account → Change your password",
        sessions="X app → Settings and privacy → Security and account access → Apps and sessions → Sessions → Log out all other sessions",
        twofa="X app → Settings and privacy → Security and account access → Security → Two-factor authentication → Authentication app",
    ),
    "twitter.com": Site("X (Twitter)", "social", _s("auth_token")),
    "tiktok.com": Site(
        "TikTok", "social", _s("sessionid", "sessionid_ss", "sid_tt"),
        password="TikTok app → Profile → ☰ → Settings and privacy → Account → Password",
        sessions="TikTok app → Settings and privacy → Security → Manage devices → remove others",
        twofa="TikTok app → Settings and privacy → Security → 2-step verification",
    ),
    "linkedin.com": Site(
        "LinkedIn", "social", _s("li_at"),
        password="LinkedIn app → profile picture → Settings → Sign in & security → Change password",
        sessions="LinkedIn app → Settings → Sign in & security → Where you're signed in → Sign out of all sessions",
        twofa="LinkedIn app → Settings → Sign in & security → Two-step verification",
    ),
    "reddit.com": Site(
        "Reddit", "social", _s("reddit_session", "token_v2"),
        password="Reddit app → avatar → Settings → Account settings → Change password (changing it signs out other sessions)",
        sessions="Changing the password logs out other sessions",
        twofa="Browser → reddit.com/settings → Account → Two-factor authentication",
    ),
    "discord.com": Site(
        "Discord", "social", _s(),
        password="Discord app → You → Settings (gear) → Account → Password. Infostealers steal Discord tokens directly, a password change invalidates them.",
        sessions="Discord app → Settings → Devices → Log out of all known devices",
        twofa="Discord app → Settings → Account → Enable Authenticator App",
    ),
    "github.com": Site(
        "GitHub", "dev", _s("user_session", "__Host-user_session_same_site"),
        password="Browser → github.com → Settings → Password and authentication",
        sessions="Browser → github.com/settings/sessions → revoke all but this one; also check Settings → SSH keys and Personal access tokens",
        twofa="Browser → github.com/settings/security → add a passkey and an authenticator app",
        best_2fa="passkey",
    ),
    "gitlab.com": Site("GitLab", "dev", _s("_gitlab_session"),
                       sessions="Browser → gitlab.com → Preferences → Active sessions → revoke"),
    "amazon.com": Site(
        "Amazon", "shopping", _s("session-token", "x-main", "at-main"),
        password="Amazon app → Profile → Your Account → Login & security → Password",
        sessions="Amazon app → Your Account → Login & security → Secure your account / sign out of all devices",
        twofa="Amazon app → Your Account → Login & security → 2-step verification",
    ),
    "paypal.com": Site(
        "PayPal", "finance",
        password="PayPal app → Profile (gear) → Login and security → Password",
        sessions="PayPal app → Login and security → Manage devices",
        twofa="PayPal app → Login and security → 2-step verification → Authenticator app (or passkey)",
    ),
    "revolut.com": Site("Revolut", "finance",
                        password="Revolut app → Profile → Security", sessions="Revolut app → Profile → Security → Devices"),
    "netflix.com": Site("Netflix", "media", _s("NetflixId", "SecureNetflixId"),
                        password="Netflix app → My Netflix → ☰ → Account → Change password (tick 'sign out of all devices')",
                        sessions="Netflix account → Security → Sign out of all devices"),
    "spotify.com": Site("Spotify", "media", _s("sp_dc"),
                        password="Browser → spotify.com/account → Change password",
                        sessions="Browser → spotify.com/account → Sign out everywhere"),
    "steampowered.com": Site("Steam", "media", _s("steamLoginSecure"),
                             password="Steam app → ☰ → Account details → Change password",
                             sessions="Steam app → Steam Guard → Remove authorizations / Deauthorize all other devices",
                             twofa="Steam app → Steam Guard → Mobile authenticator"),
    "steamcommunity.com": Site("Steam", "media", _s("steamLoginSecure")),
    "twitch.tv": Site("Twitch", "media", _s("auth-token"),
                      password="Twitch app → avatar → Account settings → Security and privacy → Change password",
                      twofa="Twitch app → Account settings → Security and privacy → Two-factor authentication"),
    "chatgpt.com": Site("ChatGPT", "ai", _s("__Secure-next-auth.session-token"),
                        sessions="ChatGPT app → Settings → Security → Log out of all devices",
                        twofa="ChatGPT app → Settings → Security → Multi-factor authentication"),
    "claude.ai": Site("Claude", "ai", _s("sessionKey"),
                      sessions="Claude app → Settings → Account → active sessions → log out of all"),
    "bitwarden.com": Site(
        "Bitwarden", "passwords",
        password="Bitwarden master password: change only from Browser → vault.bitwarden.com → Settings → Security → Master password (write the new one down / store it safely first)",
        sessions="Browser → vault.bitwarden.com → Settings → Security → Deauthorize sessions",
        twofa="Browser → vault.bitwarden.com → Settings → Security → Two-step login → Authenticator app (a DIFFERENT app than Bitwarden) and store the recovery code offline",
    ),
}

CRITICAL_CATEGORIES = {"email", "social", "finance", "dev", "passwords"}


def lookup(domain: str) -> Site | None:
    return SITES.get(domain)


def generic_steps(domain: str) -> dict:
    return {
        "password": f"Generate a new password in your password manager → open the {domain} app or website → account/security settings → change password → save it in the password manager entry for {domain}",
        "sessions": f"In the {domain} app or website: Settings → Security → look for 'devices', 'sessions' or 'where you're logged in' → log out all others",
        "twofa": f"In the {domain} security settings: enable two-factor with an authenticator app or a passkey (avoid SMS if possible)",
    }


def steps_for(domain: str) -> dict:
    site = SITES.get(domain)
    base = generic_steps(domain)
    if not site:
        return {"name": domain, "category": "", **base, "best_2fa": "authenticator app or passkey"}
    return {
        "name": site.name,
        "category": site.category,
        "password": site.password or base["password"],
        "sessions": site.sessions or base["sessions"],
        "twofa": site.twofa or base["twofa"],
        "best_2fa": site.best_2fa,
    }
