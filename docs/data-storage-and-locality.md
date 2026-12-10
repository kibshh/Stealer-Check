# Data storage and locality

**Code:** `seccon/config.py`, `seccon/storage.py`, `seccon/keystore.py`

## Data directory
`config.data_dir()` uses `platformdirs.user_data_dir("seccon", appauthor=False)`:
- Linux `~/.local/share/seccon`
- Windows `%LOCALAPPDATA%\seccon`
- macOS `~/Library/Application Support/seccon`

`SECCON_DATA_DIR` overrides it, which is how tests and experiments avoid the real data. The directory is `chmod 700`, and `config.json` and `seccon.db` are `chmod 600` (the chmod is a no-op on Windows, where the profile ACLs protect them).

Because the directory is outside the repo, cloning or pushing never touches personal data. `.gitignore` also excludes `*.db`, `config.json`, `root-audit.txt` and `.env` as a second safety net.

## config.json
Keys: `emails`, `extra_scan_paths`, `hibp_checked_at` (email → ISO time of the last *HIBP* lookup, used for the cancel-subscription advice). Writes are atomic: write `config.tmp`, chmod, then `os.replace`.

## SQLite (`seccon.db`)
- `runs`: one row per check execution (`findings` and `data` are JSON text). After each insert, rows beyond the newest **20 per check** are deleted. `latest_runs()` joins on `MAX(id)` per check.
- `accounts`: the tracker, `UNIQUE(domain, login)`. `sources` is a comma-separated set (`breach`, `stealer-log`, `browser-password`, `session`, `manual`) that `upsert_account` extends without duplicates. The user-owned fields (`in_bitwarden`, `password_changed`, `sessions_revoked`, `twofa`, `hidden`, `notes`) are never overwritten by scans.
- A single connection uses `check_same_thread=False`, guarded by one lock. That's enough because the writes are tiny.

## HIBP API key
`keystore.get_hibp_key()` returns `(key, source)`:
1. env var `SECCON_HIBP_API_KEY` (useful on headless machines without a keyring),
2. `keyring.get_password("seccon", "hibp_api_key")`: GNOME Keyring/KWallet via Secret Service on Linux, Credential Manager on Windows, Keychain on macOS.

If no keyring backend exists, `set_hibp_key` returns an error message telling the user to use the env var. The key never touches `config.json`.

## What is never stored
Passwords (there is no input for them), cookie values, card numbers. Usernames from Chromium `Login Data` *are* stored in run data and the tracker, because they answer "where is my email used".
