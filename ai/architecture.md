# Architecture

```
seccon/
  __main__.py        CLI: `seccon` (serve, the default) / `seccon scan [--full]`
  app.py             FastAPI app: auth guard middleware, Jobs thread pool, routes, score summary
  checks/__init__.py Check registry (@register), Context, run_check(); imports every check module
  checks/*.py        One module per check, each returns a CheckResult
  models.py          Finding, CheckResult, severity order and score costs
  storage.py         SQLite: `runs` (scan history, 20 per check) and `accounts` (tracker)
  config.py          data_dir() plus config.json (emails, extra scan paths, HIBP check timestamps)
  keystore.py        HIBP API key in the OS keyring (env var override)
  browsers.py        Browser profile discovery plus read-only SQLite opening
  sites.py           Knowledge base: known session cookies + security steps per site
  util.py            run()/powershell(), PLATFORM, read_json(), time converters, site_of(), suspicious_reasons()
  platforms/         OS/distro adapters; checks use them via ctx.platform (see docs/platform-adapters.md)
    base.py          Platform interface with "unknown" defaults; Issue, Updates, Firewall, AntivirusReport
    linux/           base.py (shared Linux + fallback), debian.py, fedora.py, opensuse.py, arch.py
    windows/         registry, PowerShell, Defender, Authenticode
    macos/           browser locations only
  root_audit.sh      Run as root via pkexec: rkhunter, chkrootkit, lynis with @@@ markers
  templates/         Jinja2 pages; macros.html holds the shared card/finding components
  static/            style.css and app.js (no inline JS/CSS allowed, because of the CSP)
tests/               pytest for parsers and heuristics (no I/O on the real machine)
docs/                One markdown file per mechanism, start at READING_ORDER.md
```

## Data flow
1. A browser POSTs `/scan` with check ids → `Jobs.start()` submits `run_check(id, ctx)` to a thread pool (4 workers).
2. `run_check` calls the check function, catches **all** exceptions (turning them into `status="error"`) and calls `store.save_run()`.
3. Checks can also call `ctx.store.upsert_account(domain, login, source)` to feed the Accounts tracker.
4. Pages call `store.latest_runs()` and render each check's findings plus its `data` dict (tables).
5. `app.js` polls `/api/jobs` and reloads the page when the `finished` counter changes.

## Platform adapters
`platforms.current()` picks one adapter per process from `util.PLATFORM` and `/etc/os-release` (`ID`, then `ID_LIKE`; unknown distros get the generic `LinuxPlatform`). It's the default of `Context.platform`. Checks ask it for facts (`pending_updates()`, `firewall()`, `autostart_entries()`, `antivirus_scan()`, ...) and turn them into findings; they never test the OS themselves.

## Check ids (stable: they're stored in the DB and used in templates)
`breaches`, `browser_extensions`, `browser_sessions`, `browser_saved`, `processes`, `persistence`,
`secrets_at_rest`, `malware_quick`, `malware_full`, `root_audit`, `hardening`.

Categories (`identity`, `browsers`, `device`) map to pages through `PAGE_FOR_CATEGORY` in `app.py`.
