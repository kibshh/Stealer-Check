# Session cookie detection

**Code:** `seccon/checks/browser_sessions.py`. **Data:** `session_cookies` per site in `seccon/knowledge/configs/sites/*.toml`, name rules in `seccon/knowledge/configs/browsers/login_cookie_names.toml`

## Why
Infostealers copy the browser cookie store. A login cookie works on the attacker's machine without a password or 2FA. This is how most account takeovers by malware happen. Knowing *which* sites hold live login cookies tells you which accounts need "log out of all sessions" after an infection.

## What is read
Chromium: `SELECT host_key, name, expires_utc, is_persistent, last_access_utc FROM cookies`
Firefox: `SELECT host, name, expiry, lastAccessed FROM moz_cookies`
**`value` / `encrypted_value` are never selected.**

Time conversion: Chromium uses microseconds since 1601-01-01 (`util.chrome_time`). Firefox `expiry` is in seconds (milliseconds in newer versions) and `lastAccessed` in microseconds. `util.unix_time` picks the unit by magnitude (>1e14 is µs, >1e11 is ms).

## Classifying a cookie as a login
Cookies are grouped by registrable domain (`util.site_of`, a simplified public-suffix rule with a small list of two-level endings such as `co.uk` and `co.rs`, kept in `knowledge/configs/accounts/domain_endings.toml`).

1. **Known:** the site has a `[[site]]` block in one of the `sites/*.toml` files and the cookie name is in its `session_cookies` (e.g. Instagram `sessionid`, Google `__Secure-1PSID`, GitHub `user_session`, X `auth_token`). This gives confidence `known`.
2. **Likely:** `looks_like_login_cookie(name)` is true (the name contains `sess`, `auth`, `token`, `login`, `jwt`… or is `sid`, starts with `sid_`, ends with `_sid`), it does **not** start with an analytics/consent prefix (`_ga`, `_fbp`, `OptanonConsent`, `cf_`…), it's persistent, and it expires more than 1 day from now. All of these lists are in `login_cookie_names.toml`; matching ignores case.

A site appears in the results only if it has at least one login cookie. For each site the check records the matched cookie names (max 6), the furthest expiry (`days_left`) and the last access.

Sorting: critical categories first (`email`, `social`, `finance`, `dev`, `passwords`), then known before likely, then alphabetical.

## Findings
- **medium** per profile: "logged in to N important accounts", with the "log out everywhere" step for each (`steps_for(site).sessions`).
- **low**: logins that last more than a year, and profiles with more than 40 logged-in sites.
- **info**: profiles whose DB was locked.

Sites detected with confidence `known` are added to the tracker with source `session`. "Likely" ones aren't, because heuristics would flood the tracker.

## Limits
- Discord, Bitwarden web and many single-page apps keep tokens in Local Storage or IndexedDB, not cookies. Those are covered by [credential-files.md](credential-files.md) for desktop apps, but not for web storage.
- Cookie names change. Update `session_cookies` in the site's `sites/<category>.toml` when a site renames its session cookie.
