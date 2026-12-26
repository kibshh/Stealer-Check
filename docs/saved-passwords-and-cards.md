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
- `logins.db` (newer Firefox, seen in 162):
  `SELECT origin, timeLastUsed FROM loginsL WHERE is_deleted = 0 UNION ALL SELECT origin, timeLastUsed FROM loginsM WHERE is_overridden = 0`.
  `loginsL` holds local logins, `loginsM` the copy from Firefox Sync. A deleted password stays in `loginsL` as a row with `is_deleted = 1` (and an empty origin) so Sync can pass the deletion on, and a synced login changed locally has `is_overridden = 1` in `loginsM`. Neither is a saved password. **`secFields` (the encrypted username and password) is never selected.**
- `logins.json`: only when `logins.db` is missing (older Firefox): `hostname` and `timeLastUsed`. After the move to `logins.db`, Firefox leaves this file behind and never updates it, so reading it would keep reporting passwords you already deleted.
- Usernames are encrypted with NSS (`key4.db`) and are **not** decrypted. Only the site is shown.
- Cards: `SELECT COUNT(*) FROM credit_cards_data` in `autofill.db` (count only), or the length of `creditCards` in `autofill-profiles.json` when `autofill.db` is missing.
- `prefs.js`: `signon.rememberSignons` and `extensions.formautofill.creditCards.enabled`.

## Findings
- **high**: N saved passwords per profile. The recommendation lists the order: confirm it's in the password manager → change it (from another device if this PC may be infected) → delete it from the browser (exact menu path per browser).
- **medium/low**: "offer to save passwords" is still on (medium if passwords exist, low otherwise).
- **high**: saved payment cards.

Each saved login is added to the tracker as `browser-password`. The username is stored only if it looks like an email address. This is how the tracker answers "on which websites is my email used".
