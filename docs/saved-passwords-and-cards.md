# Passwords and cards saved in browsers

**Code:** `seccon/checks/browser_saved.py`

## Why
A browser password store is the first thing an infostealer exfiltrates. On Windows, Chromium encrypts it with a DPAPI key the logged-in user can unlock. On Linux, the key comes from the desktop keyring (GNOME Keyring or KWallet), which is unlocked at login. Either way, malware running as you can decrypt everything. Passwords belong in a dedicated password manager, so the browser stores should be **empty** and saving should be **off**.

## Chromium
- `Login Data` and `Login Data For Account`:
  `SELECT origin_url, username_value, date_last_used FROM logins WHERE blacklisted_by_user = 0`
  (`blacklisted_by_user = 1` rows are "never save for this site" entries, not passwords). **`password_value` is never selected.**
- `Web Data`: `SELECT COUNT(*) FROM credit_cards` (count only).
- `Preferences`: `credentials_enable_service` (missing = enabled) and `autofill.credit_card_enabled`.

## Firefox
- `logins.json`: `hostname` and `timeLastUsed`. Usernames are encrypted with NSS (`key4.db`) and are **not** decrypted. Only the site is shown.
- `autofill-profiles.json`: the length of `creditCards`.
- `prefs.js`: `signon.rememberSignons` and `extensions.formautofill.creditCards.enabled`.

## Findings
- **high**: N saved passwords per profile. The recommendation lists the order: confirm it's in the password manager → change it (from another device if this PC may be infected) → delete it from the browser (exact menu path per browser).
- **medium/low**: "offer to save passwords" is still on (medium if passwords exist, low otherwise).
- **high**: saved payment cards.

Each saved login is added to the tracker as `browser-password`. The username is stored only if it looks like an email address. This is how the tracker answers "on which websites is my email used".
