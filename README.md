<picture>
  <source media="(prefers-color-scheme: dark)" srcset="seccon/static/brand/logo-dark.svg">
  <img src="brand/logo-light.svg" alt="Cooked Raccoon" height="72">
</picture>

# Cooked Raccoon

**Is your security cooked?** A personal security dashboard that runs **only on your own computer** (Linux, Windows, and partly macOS). It answers:

- **Where have my email addresses leaked?** Uses Have I Been Pwned if you have a subscription (including infostealer logs on plans that have them), otherwise the free XposedOrNot database. It detects the subscription state automatically.
- **Which sites am I logged in to, and what would an infostealer take?** Covers session cookies, passwords and cards saved in the browser, extensions, and force-installed extension policies, for Chrome, Edge, Brave and Firefox.
- **Is this computer clean?** Antivirus (ClamAV / Microsoft Defender), rootkit scan and hardening audit (rkhunter, chkrootkit, Lynis), autostart/persistence entries, suspicious processes, non-browser programs reading browser files, credential files on disk, and updates, firewall and disk encryption.
- **What do I do about it?** Every finding comes with steps. Anything involving a password, a session or 2FA is an **instruction to follow in the site's own app or website**, ideally on a separate device such as your phone if this computer might be infected. The console never asks for or stores a password.

The Python package and command are called `seccon`. Brand guide: [brand/BRAND.md](brand/BRAND.md).

## Start

### Linux
```bash
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/seccon               # opens the dashboard in your browser
```
Install the scanners once (optional but recommended). The dashboard shows the exact command for your distribution; for example:
```bash
sudo apt install clamav rkhunter chkrootkit lynis                 # Debian, Ubuntu, Mint
sudo dnf install clamav clamav-update rkhunter chkrootkit lynis   # Fedora
sudo pacman -S clamav rkhunter lynis                              # Arch (chkrootkit is in the AUR)
sudo freshclam                                                    # download virus signatures once
```
Optional: the ClamAV daemon makes antivirus scans several times faster (it keeps about 1 GB of memory in use). The console uses it automatically once it runs; on Debian/Ubuntu: `sudo apt install clamav-daemon clamdscan`. The full scan card shows the command for other systems.

### Windows
```powershell
py -m venv .venv
.venv\Scripts\pip install -e .
.venv\Scripts\seccon
```
Windows uses Microsoft Defender for scanning. Some checks (BitLocker status, Defender exclusions, full scan) only show results when the console runs from an **administrator** terminal. Close Chrome and Edge before the session and saved-password checks, because Windows locks those files while the browsers run.

### macOS
```bash
brew install python@3.12       # the python3 that comes with macOS is often too old (3.11+ needed)
python3.12 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/seccon               # opens the dashboard in your browser
```
Optional antivirus with ClamAV from Homebrew. It doesn't update its signatures by itself, so run `freshclam` now and then:
```bash
brew install clamav
cp "$(brew --prefix)/etc/clamav/freshclam.conf.sample" "$(brew --prefix)/etc/clamav/freshclam.conf"
# open that freshclam.conf and delete the line that says Example, then:
freshclam                      # download virus signatures
```
On macOS the breach, browser, process, credential-file and ClamAV checks run. Autostart entries, the hardening audit and the rootkit scan are Linux/Windows only for now (their cards say "Not available"). The full scan card shows how to set up the optional ClamAV daemon. macOS support is **not yet tested on a real Mac**.

### Terminal-only scan
```bash
seccon scan          # quick checks, prints findings, exit code 2 if anything high/critical
seccon scan --full   # also the full antivirus scan
```

## What stays local (and what goes in git)

| What | Where | In git? |
|---|---|---|
| Code, templates, site instructions | this repository | yes |
| Your emails, scan history, accounts tracker | `~/.local/share/seccon/` (Linux), `%LOCALAPPDATA%\seccon\` (Windows). Folder mode 700, files 600 | **never** (outside the repo; `.gitignore` also blocks `*.db`, `config.json`) |
| HIBP API key | OS keyring (GNOME Keyring or KWallet on Linux, Windows Credential Manager), or the `SECCON_HIBP_API_KEY` env var | **never** |
| Root audit output (if you run it manually) | data folder, `root-audit.txt` | **never** |

**Leaves the computer:** only your email addresses, sent over HTTPS to the breach provider. Nothing else.

**Never read:** cookie values, saved password values, card numbers. The checks select only site names, cookie names, expiry dates, usernames and counts.

## Security of the console itself

- Listens on `127.0.0.1` only. Requests with any other `Host` header are rejected (this blocks DNS-rebinding attacks).
- Each launch creates a random secret. The link printed in the terminal sets it as an `HttpOnly`, `SameSite=Strict` cookie, and every request must carry it. Other websites and other local users can't drive the console.
- Cross-origin POSTs are rejected. A strict Content-Security-Policy is applied (no inline scripts, no external resources), with no CDN and no telemetry.
- Browser databases are opened in SQLite `immutable` read-only mode. The console never writes to browser files.
- The root audit runs `seccon/root_audit.sh` through `pkexec`, which shows the system password dialog. It only reads the system (rkhunter creates its baseline database on the first run).

## Pages

- **Overview:** score, counts, and the most important findings across all checks.
- **Identity & breaches:** provider and subscription status, and breaches per email. Breached sites go to the tracker.
- **Browsers & sessions:** live login sessions per browser profile with "log out everywhere" steps, saved passwords and cards, and extensions.
- **This computer:** processes and connections, autostart, credential files, antivirus, root audit, and hardening.
- **Accounts tracker:** every account found (breaches, browser passwords, sessions, manual), with checkboxes for *in password manager*, *new password*, *logged out everywhere* and *2FA*, plus the steps for each site.
- **Playbook:** what to do when an account is taken over, password manager setup, app-by-app security settings, finding where your emails are used, and habits that stop infostealers.
- **Settings:** emails, HIBP key, extra scan folders.

## HIBP subscription logic

1. If no key is set, the free XposedOrNot database is used.
2. If a key is set, `GET /api/v3/subscription/status` is called:
   - If the subscription is active, HIBP is used. If the plan `IncludesStealerLogs`, the check also searches infostealer logs per email. The dashboard shows the plan and the paid-until date. Once every email has been checked during the current subscription, it tells you that you can cancel.
   - If the key is rejected or expired, the console falls back to the free provider and tells you to remove or replace the key.
3. For free ongoing alerts, register your addresses at https://haveibeenpwned.com/NotifyMe.

## Documentation

- [`USAGE.md`](USAGE.md): how to use the dashboard, what to do first, and a routine for afterwards.
- [`docs/READING_ORDER.md`](docs/READING_ORDER.md): the order in which to read the code, plus one doc per mechanism (server security, breach providers, cookie detection, heuristics, root audit, …).
- [`ai/`](ai/): context for AI coding agents and new developers. [`CLAUDE.md`](CLAUDE.md) imports it automatically in Claude Code.

## Contributing

You don't need to code to help: site security steps, login cookie names, browser folders, malware indicators and Linux distro commands are kept in plain TOML files in [`seccon/knowledge/configs/`](seccon/knowledge/configs/). See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how to edit them, even straight from GitHub's web editor.

## Adding a check

Create `seccon/checks/<name>.py` with a function decorated by `@register(...)` that returns a `CheckResult`. Then import the module in `seccon/checks/__init__.py` and add a card to the relevant template.

## Platform status

Linux is tested on Ubuntu 24.04. Everything OS- or distro-specific lives in platform adapters (`seccon/platforms/`, see [docs/platform-adapters.md](docs/platform-adapters.md)): Debian/Ubuntu family, Fedora/RHEL family, openSUSE and Arch, plus a generic Linux fallback that reports "unknown" instead of guessing. The non-Debian adapters have not been run on a real system yet. The Windows code paths (Defender, registry Run keys, scheduled tasks, firewall/UAC/BitLocker, Edge/Chrome paths, Authenticode checks) are written but **not yet tested on a real Windows machine**. On macOS the breach and browser checks work, and the antivirus scan uses ClamAV from Homebrew (`brew install clamav`); the macOS scan is **not yet tested on a real Mac**. Please report anything that errors. Errors show on the check's card and never break the console.

## License

[MIT](LICENSE). The software is provided as is, without warranty. A clean scan doesn't guarantee that a computer is free of malware.
