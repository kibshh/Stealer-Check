# Sites knowledge base (account security steps)

**Code:** `seccon/sites.py` (loader and `steps_for`). **Data:** `seccon/knowledge/configs/sites/<category>.toml` (one file per category) and `seccon/knowledge/configs/accounts/`, editable without coding (see [data-files.md](data-files.md) and `CONTRIBUTING.md`).

## Purpose
One place that knows, per important site (one `[[site]]` block each):
- `session_cookies`: the names of its real login cookies (used by [session-cookie-detection.md](session-cookie-detection.md)),
- `password`, `sessions`, `twofa`: steps in the site's mobile app or website to change the password, log out everywhere and enable 2FA,
- category: the file the block is in (`sites/email.toml` → `email`). `accounts/important_categories.toml` decides what counts as an "important account" (and the display order),
- `best_2fa`: what to aim for (passkey or authenticator app).

`domain` is a registrable domain as produced by `util.site_of()` (a test enforces this). Sites with several domains get several entries (`x.com` and `twitter.com`, `steampowered.com` and `steamcommunity.com`). Entries without steps exist only for cookie recognition.

## steps_for(domain)
Returns a dict with `name, category, password, sessions, twofa, best_2fa`. Missing fields fall back to `generic_steps(domain)` (the texts in `accounts/generic_steps.toml` with `{domain}` filled in), which say: generate a password in your password manager, open the app or website, go to security settings, find devices or sessions. Every recommendation that mentions an account calls this, so the instructions are consistent across the Breaches findings, the Browsers tables, the Accounts tracker and the Playbook.

## Writing steps
- Start from where the user is: "Instagram app → Profile → ☰ → Accounts Center → …".
- Prefer the native app path, since it works on any phone. Use "Browser → site.com/…" only when the app can't do it.
- Don't assume a specific phone, password manager or browser. Platform-specific paths (Apple settings) belong only to that platform's own account.
- Mention side effects that matter: "changing the password logs out other sessions" (Reddit), "tick 'sign out of all devices'" (Netflix).
- Never ask the user to type anything into this console.

Menus drift over time. The Playbook tells users to search the app's settings if a path has moved. When you notice an outdated path, fix it in the site's `sites/<category>.toml`, since every page picks it up.
