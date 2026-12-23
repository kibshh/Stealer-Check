# Root audit: rkhunter, chkrootkit, Lynis (Linux)

**Code:** `seccon/checks/root_audit.py`, `seccon/root_audit.sh`

## Why a separate script
These tools need root. The web server must **never** run as root, so the check runs one shell script through **pkexec**, which shows the desktop's graphical password dialog (polkit agent). One authentication covers all three tools.

```
pkexec /bin/sh seccon/root_audit.sh      # only if pkexec exists and DISPLAY or WAYLAND_DISPLAY is set
```
pkexec exit codes 126/127 mean the dialog was cancelled or not authorised.

## Fallback without pkexec
The card shows `sudo sh <repo>/seccon/root_audit.sh > <data_dir>/root-audit.txt`. Your own shell creates the redirect target, so the file belongs to you even though the script ran as root. The check reads this file if it's less than 7 days old.

## Script output protocol
```
@@@SECTION rkhunter      … tool output …   @@@RC <exit code>    (or @@@MISSING)
@@@SECTION chkrootkit    …
@@@SECTION lynis         …
@@@END
```
`_sections()` splits on these markers. Using markers instead of three separate commands keeps it to one password prompt.

Script details: `LANG=C` (stable English output for parsing) and a fixed `PATH`. On first use `rkhunter --propupd` creates the file-properties baseline, then `rkhunter --check --sk --rwo --nocolors` runs (skip keypress, report warnings only). It also runs `chkrootkit -q` (quiet: only suspicious lines) and `lynis audit system --no-colors --quick` (no pauses).

## Parsing
- **rkhunter:** each `Warning:` line starts an entry, and indented lines that follow belong to it. Mentions of "rootkit" → high. Known false alarms (seen on Debian/Ubuntu) (`lwp-request` replaced by a script, `/etc/.updated`, `.resolv.conf` backups, `/etc/.java`) → info. The list is `seccon/knowledge/configs/malware/rkhunter_false_positives.toml`, so anyone who confirms another false alarm can add it. Everything else → medium, with a "search the exact text" hint.
- **chkrootkit:** `INFECTED` → high, `possible` or `warning` → medium. The remaining lines (typically `.gitignore` or `.build-id` files listed as "suspicious") are grouped into one info finding.
- **Lynis:** `Hardening index : N` (below 60 → medium), warnings `! text [TEST-ID]` → medium each with a link to `cisofy.com/lynis/controls/<ID>/`, and suggestions `* text [TEST-ID]` → one low finding plus the full list on the page.

## Safety note for developers
Running this check opens a password dialog on the user's screen. Never trigger it from tests or automation. See `ai/gotchas.md`.
