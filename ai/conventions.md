# Conventions

## Findings
- `res.add(severity, title, detail, recommendation, link)`.
- Severity meaning:
  - `critical`: active compromise is likely (malware found, a non-browser process reading browser secrets, stealer-log hit).
  - `high`: an attacker gains a lot easily (saved browser passwords, pending security updates, sideloaded extension).
  - `medium`: a real weakness worth fixing soon.
  - `low`: hygiene.
  - `info`: context or "all good". Costs no score.
- **Title:** short and specific, and includes the profile/email/file it's about. It shows collapsed on the overview.
- **Recommendation:** concrete steps. Anything about accounts goes through `sites.steps_for(domain)`. Steps happen in the site's app or website, never in the console. Suggest another device (e.g. the phone) when the computer may be infected. Say "password manager", not a product name. Terminal commands are written out exactly (`sudo apt install ...`).
- Don't create hundreds of findings. Group minor items into one finding (see the low-severity breaches in `breaches.py`) and put the full list in `res.data` for a table.
- Per check, the overview only shows 4 serious findings, and the score caps one check's penalty at 35.

## Checks
- Signature: `@register(id, name, category, description, platforms=..., quick=..., network=..., long=...)` on `def check(ctx) -> CheckResult`.
- A missing tool or unsupported situation gives `res.status = "skipped"` plus `res.message`, and may still add a finding that explains how to install it.
- Never raise for expected conditions. Unexpected exceptions are caught by `run_check`, but they show up as an error on the card.
- **Checks are OS-neutral.** No `PLATFORM` branches, `winreg`, PowerShell, package managers or distro paths inside `seccon/checks/`. Anything that differs per OS or distro is a method on `seccon/platforms/base.py:Platform`, implemented in `platforms/linux/*.py`, `windows/` or `macos/`; the check calls `ctx.platform.<method>()`. Linux means any distribution, never just Ubuntu. Adapter defaults mean "unknown" (the check reports skipped/info), and adapters make no network requests (`dnf -C`, `pacman -Qu`). Templates use the `os_name` and `scanner_install` globals set from the adapter in `app.py`. See `docs/platform-adapters.md`.
- External commands go through `util.run([...])` (no shell, timeout, returns `-1` if missing and `-2` on timeout) or `util.powershell(script)`.
- Browser DBs are opened only with `browsers.open_ro()`.
- `res.data` must be JSON-serialisable (it's stored with `json.dumps(default=str)`).

## Templates
- Every page extends `base.html` and does `{% import "macros.html" as m with context %}`.
- A check card with extra tables: `{% call(run) m.check_card('check_id', '/page') %} ... {% endcall %}`. The block only renders once the check has run.
- **No inline `<script>`, `style=""` or `on*=` handlers.** The CSP blocks them. Put behaviour in `static/app.js` and use `data-*` attributes.
- Jinja autoescape is on. Never use `|safe` on data that came from a scan or an API.
- **Brand (Cooked Raccoon, `brand/BRAND.md`):** the playful voice ("sniff", "cooked", "toasty") is only for UI chrome: page prompts, mood lines, empty states, button labels. Finding titles, details, recommendations and every instruction stay plain. Use the colour variables in `style.css`, never new hex values in templates. Mascot/icon SVGs are generated: edit `brand/build.py` and rerun it (a test compares them).

## Data files (editable knowledge)
- **Facts go in `seccon/knowledge/configs/<topic>/*.toml`, not in Python:** site steps and cookie names, browser folders and program names, extension permissions, credential file locations, malware indicators, autostart and scan folders, distro commands. Code reads them with `datafiles.load(name)`. Non-developers edit these files (`CONTRIBUTING.md`), so keep their header comments accurate when you change a field.
- **Logic stays in code,** and so do finding texts written inside checks, security settings (allowed hosts, CSP, API URLs), score weights and tool-defined enums.
- **One kind of thing per file, one JSON Schema per kind** (`knowledge/schemas/`, mapped in `datafiles.SCHEMA_FOR`, named on the file's first line `#:schema …`). New field: add it to the schema with a `description` and to the header comment of the files. New kind of file: schema + `SCHEMA_FOR` + `#:schema` line. Use only the JSON Schema keywords `datafiles.validate()` supports (a test enforces it). Cross-file rules go in `_extra_rules` / `_folder_rules`.
- **Paths in data files** use `~` and `%APPDATA%` / `%LOCALAPPDATA%` with `/`, resolved by `ctx.platform.os_paths(entry)` / `expand_path()`. Per-OS values use the keys `linux`, `windows`, `macos`.
- **Don't load at import time.** Call `datafiles.load()` inside functions so a broken file shows as an error card instead of stopping the console.

## Python
- `from __future__ import annotations`, Python ≥ 3.11, standard library first. The only deps are the ones in `pyproject.toml`.
- Import Windows-only modules (`winreg`) inside Windows branches.
