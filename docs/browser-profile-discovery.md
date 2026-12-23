# Browser profile discovery and read-only DB access

**Code:** `seccon/browsers.py`; the per-OS folders come from `seccon/knowledge/configs/browsers/chromium.toml` and `firefox.toml`, read by `Platform.chromium_roots()` / `firefox_roots()` in `seccon/platforms/base.py`

## Chromium family (Chrome, Edge, Brave, Chromium)
`chromium_roots()` lists each browser's "User Data" folder per OS (one `[[browser]]` block per browser in `chromium.toml`; add a block to support another Chromium-based browser):

| | Linux | Windows | macOS |
|---|---|---|---|
| Chrome | `~/.config/google-chrome` (+ flatpak) | `%LOCALAPPDATA%\Google\Chrome\User Data` | `~/Library/Application Support/Google/Chrome` |
| Edge | `~/.config/microsoft-edge` (+ flatpak) | `%LOCALAPPDATA%\Microsoft\Edge\User Data` | `…/Microsoft Edge` |
| Brave | `~/.config/BraveSoftware/Brave-Browser` | `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` | `…/BraveSoftware/Brave-Browser` |
| Chromium | `~/.config/chromium`, `~/snap/chromium/common/chromium` | `%LOCALAPPDATA%\Chromium\User Data` | `…/Chromium` |

Inside a root, the profile folders are `Default` and `Profile N`, each of which must contain a `Preferences` file. The display name comes from `Local State → profile.info_cache[<dir>].name`, which is the name you see in the browser's profile menu.

Files used per profile:
- `Network/Cookies` (Chrome ≥ 96) or `Cookies` (older): see `chromium_cookie_db()`
- `Login Data`, `Login Data For Account` (passwords, the second one for the Google-account store)
- `Web Data` (autofill and cards)
- `Preferences` and `Secure Preferences`: extension settings can be in either, so `chromium_prefs()` merges `extensions.settings` from both, with Secure Preferences winning.

## Firefox
Roots: `~/.mozilla/firefox`, **`~/snap/firefox/common/.mozilla/firefox`** (the Ubuntu default), the flatpak path, `%APPDATA%\Mozilla\Firefox`, and `~/Library/Application Support/Firefox`.
`profiles.ini` is parsed with `RawConfigParser`. Each `[ProfileN]` has `Path` and `IsRelative`. A profile counts only if it contains `prefs.js` or `cookies.sqlite`. `firefox_prefs()` parses `user_pref("name", value);` lines with a regex. There's no JavaScript evaluation.

Duplicate profiles (e.g. symlinked roots) are de-duplicated by their resolved path.

## Opening databases without disturbing the browser
```python
sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
```
- `mode=ro`: SQLite refuses to write.
- `immutable=1`: SQLite assumes nobody else changes the file, so it **takes no locks** and doesn't touch `-wal` or `-shm`. A running browser is never blocked or corrupted.
- Trade-off: changes still sitting in the WAL (written in the last few minutes) are invisible.
- On **Windows**, Chrome and Edge open `Cookies` and `Login Data` with exclusive share flags, so `connect` fails. `open_ro` raises `DatabaseLocked`, and the checks turn that into "close the browser and run again".

No database is copied anywhere. Copies would leave secret blobs (encrypted cookies) in temp folders.

## Browser program names
`browser_programs()`: the set of executable names (`knowledge/configs/browsers/programs.toml`) that legitimately open browser files. `processes.py` uses it to tell browsers apart from possible stealers.
