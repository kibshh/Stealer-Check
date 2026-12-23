# Gotchas

- **`root_audit` opens a system password dialog (pkexec) on the user's screen.** Never run it from tests or scripts. Run it only when the user clicks it. Test its parsers with fixed text instead (`tests/test_parsing.py`).
- **Running checks reads the real user's browser data.** When testing on someone's machine, print counts and statuses, not finding details, and delete any temporary data dirs and screenshots afterwards.
- **Breach check = network + personal data.** Test it with dummy addresses (`a@b.com`) unless the user asks for a real lookup.
- **`pkill -f <pattern>` can kill your own shell** if the pattern appears in the command line. Stop test servers by port instead: `ss -ltnpH 'sport = :PORT'`.
- **Chromium cookie DB moved:** `<profile>/Network/Cookies` (new) vs `<profile>/Cookies` (old). `chromium_cookie_db()` handles both.
- **Time formats differ:** Chromium uses µs since 1601. Firefox uses s, ms or µs depending on the column and version. Use `util.chrome_time` / `util.unix_time` (it detects the magnitude).
- **`immutable=1` ignores the WAL**, so Firefox data can be a few minutes stale. That's acceptable; the alternative is taking locks on a running browser.
- **Windows locks Chrome/Edge Cookies and Login Data** while the browser runs, which raises `DatabaseLocked`. The checks report "close the browser" instead of failing.
- **Ubuntu Firefox is a snap.** Profiles are in `~/snap/firefox/common/.mozilla/firefox`, and it ships its own `distribution/policies.json`, so only extension-install policies are flagged.
- **"(deleted)" executables** are normal after `apt upgrade` for programs under `/usr`, `/opt` and `/snap`. They're grouped as "restart needed", not flagged as malware.
- **Starlette ≥ 1.0:** use `templates.TemplateResponse(request, name, context)` (request first).
- **FormData with hidden + checkbox of the same name:** the server reads the *last* value (`form.get`), so `<input type=hidden value=0>` must come before the checkbox.
- **Tracker column renamed:** `accounts.in_bitwarden` (v0.1) became `in_manager`. `Store._migrate()` renames it in old databases.
- **Don't set `Referrer-Policy: no-referrer`:** browsers then send `Origin: null` on same-origin form POSTs and the Origin guard rejects them ("Cross-site request blocked"). Test clients don't send `Origin`, so only `tests/test_app.py`, which sets it explicitly, catches this.
- **CSP blocks inline styles,** so progress bar widths are set from `data-pct` in `app.js`.
- **HIBP API returns 404 for "not found"** (not an error), and 401/403 when a subscription lapses. Those are what trigger the free-provider fallback.
- **Data files are cached:** `datafiles.load()` and a few derived builders (`sites.all_sites`, `util._two_level_endings`, `util._suspicious_commands`, `browser_sessions._login_name_rules`) use `lru_cache`. Edits to `seccon/knowledge/` need a console restart, and tests that point `datafiles.KNOWLEDGE_DIR` elsewhere must call `datafiles.clear_caches()` and clear the derived ones too.
- **The knowledge folder is `seccon/knowledge/`, not `data/`:** `.gitignore` excludes every `data/` folder as a safety net against committing personal data. A folder named `data/` would silently never be committed.
