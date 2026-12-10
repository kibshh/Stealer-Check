# Session cookie detection

**Code:** `seccon/checks/browser_sessions.py`, `SITES[*].session_cookies` in `seccon/sites.py`

## Why
Infostealers copy the browser cookie store. A login cookie works on the attacker's machine without a password or 2FA. This is how most account takeovers by malware happen. Knowing *which* sites hold live login cookies tells you which accounts need "log out of all sessions" after an infection.

## What is read
Chromium: `SELECT host_key, name, expires_utc, is_persistent, last_access_utc FROM cookies`
Firefox: `SELECT host, name, expiry, lastAccessed FROM moz_cookies`
**`value` / `encrypted_value` are never selected.**

Time conversion: Chromium uses microseconds since 1601-01-01 (`util.chrome_time`). Firefox `expiry` is in seconds (milliseconds in newer versions) and `lastAccessed` in microseconds. `util.unix_time` picks the unit by magnitude (>1e14 is µs, >1e11 is ms).

## Classifying a cookie as a login
Cookies are grouped by registrable domain (`util.site_of`, a simplified public-suffix rule with a small list of two-level suffixes such as `co.uk` and `co.rs`).

1. **Known:** the site is in `SITES` and the cookie name is in its `session_cookies` (e.g. Instagram `sessionid`, Google `__Secure-1PSID`, GitHub `user_session`, X `auth_token`). This gives confidence `known`.
2. **Likely:** the name matches `AUTH_NAME` (`sess|auth|token|login|logged|^sid$|_sid$|^sid_|jwt|remember|credential`), does **not** match `NOT_AUTH` (analytics/consent: `_ga`, `_fbp`, `OptanonConsent`, `cf_`…), is persistent, and expires more than 1 day from now.

A site appears in the results only if it has at least one login cookie. For each site the check records the matched cookie names (max 6), the furthest expiry (`days_left`) and the last access.

Sorting: critical categories first (`email`, `social`, `finance`, `dev`, `passwords`), then known before likely, then alphabetical.

## Findings
- **medium** per profile: "logged in to N important accounts", with the "log out everywhere" step for each (`steps_for(site).sessions`).
- **low**: logins that last more than a year, and profiles with more than 40 logged-in sites.
- **info**: profiles whose DB was locked.

Sites detected with confidence `known` are added to the tracker with source `session`. "Likely" ones aren't, because heuristics would flood the tracker.

## Limits
- Discord, Bitwarden web and many single-page apps keep tokens in Local Storage or IndexedDB, not cookies. Those are covered by [credential-files.md](credential-files.md) for desktop apps, but not for web storage.
- Cookie names change. Update `SITES` when a site renames its session cookie.
