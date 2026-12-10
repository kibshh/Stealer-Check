# Accounts tracker

**Code:** `/accounts*` routes in `seccon/app.py`, `accounts` table in `seccon/storage.py`, `templates/accounts.html`, autosave in `static/app.js`

## Purpose
This answers "where are my emails used?" and turns the move to a password manager into a checklist. The console stores **only ticks and notes**. All the actual work (passwords, sessions, 2FA) happens in each site's app or website, using the steps shown in each row.

## Where rows come from
| Source tag | Added by | Login stored |
|---|---|---|
| `stealer-log` | breaches (HIBP stealer-log domains) | the email |
| `breach` | breaches (every breach that has a domain) | the email |
| `browser-password` | browser_saved (every saved login) | the username, if it contains `@` |
| `session` | browser_sessions (sites with a **known** login cookie) | empty |
| `manual` | the "Add account" form (a URL is reduced to its host, `www.` stripped) | as typed |

`upsert_account(domain, login, source)` is keyed on `(domain, login)` and only appends new source tags. Scans never touch the user's ticks.

## Ordering
1. Sites in critical categories (`email`, `social`, `finance`, `dev`, `passwords`) first,
2. then by the most urgent source: stealer-log, breach, browser-password, session, manual,
3. then alphabetically.

## Fields and "secured"
`in_manager`, `password_changed`, `sessions_revoked` (0/1), `twofa` (`''|none|sms|app|passkey|key`), `notes` (max 500 chars), `hidden`.
A row is **secured** when the three boxes are ticked **and** `twofa` is `app`, `passkey` or `key`. SMS doesn't count, because of SIM-swap risk. The progress cards count each field across the visible rows.

## Saving
Each row is a `form.autosave`. Any change POSTs the whole form via `fetch` with `X-Requested-With: fetch`, and the route returns JSON. Unchecked boxes are sent as `0` because each has a hidden input with the same name placed **before** it. The server reads the last value. Only whitelisted fields are written (`Store.update_account`).

"Hide" sets `hidden=1` for rows that aren't yours or don't matter (e.g. old spam-list breaches). `?hidden=1` shows them again. "Remove" deletes the row, but a later scan may add it back. Hide is the persistent choice.
