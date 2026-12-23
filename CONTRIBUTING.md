# Contributing

You don't need to know how to code to make this project better. Much of what the console knows is kept in plain text files that anyone can read and fix:
- the security menus of a website;
- the name of a login cookie;
- where a browser keeps its profiles;
- the command a Linux distribution uses to install updates.

## Fix or add knowledge (no coding)

All of these files are in [`seccon/knowledge/configs/`](seccon/knowledge/configs/), grouped in folders by topic. Each file holds one kind of thing and starts with a comment explaining its fields.

| Folder | What's in it | Typical contributors |
|---|---|---|
| [`sites/`](seccon/knowledge/configs/sites/) | One file per account category (`email.toml`, `social.toml`, `finance.toml`, …). Per website: how to change the password, log out other devices and turn on two-factor login, plus the names of its login cookies. To add a site, put it in the file of its category. | Anyone who uses the site and notices that a menu moved |
| [`accounts/`](seccon/knowledge/configs/accounts/) | Which categories count as important, the fallback steps for unknown sites, country domain endings like `co.uk` | Rarely changed |
| [`browsers/`](seccon/knowledge/configs/browsers/) | Where each browser stores its profiles on Linux, Windows and macOS (incl. snap/flatpak), browser program names, browser secret file names, how login cookies are recognised | Users of a browser or packaging format that isn't covered yet; people who follow cookies |
| [`extensions/`](seccon/knowledge/configs/extensions/) | Dangerous extension permissions and why, "all websites" patterns, password manager extension IDs, extension policy locations | People who follow browser extension security |
| [`credentials/`](seccon/knowledge/configs/credentials/) | App tokens, sessions and crypto wallets that infostealers copy: where they are on each OS, how serious, what to do | Users of an app that keeps a login token on disk |
| [`malware/`](seccon/knowledge/configs/malware/) | Suspicious command patterns, backdoor ports, autostart locations, antivirus scan folders, known rkhunter false alarms | Security folks; anyone who sees a false alarm |
| [`linux/`](seccon/knowledge/configs/linux/) | One file per Linux family (`debian.toml`, `fedora.toml`, `opensuse.toml`, `arch.toml`): install and upgrade commands, auto-update advice, package names | Each distribution's community |

The [`seccon/knowledge/schemas/`](seccon/knowledge/schemas/) folder, next to `configs/`, holds the rules each kind of file must follow (JSON Schema). You don't need to touch it to add or fix knowledge.

### How to edit, step by step
1. Open the file on the project's GitHub page and click the pencil icon ("Edit this file"). GitHub makes a copy for you if needed.
2. Make the change. Usually you copy an existing block and change its values.
3. Below the editor, describe what you changed **and how you know**, for example: "Instagram moved 'Where you're logged in' under Accounts Center, checked in app version 3xx on Android, December 2026".
4. Click "Propose changes", then "Create pull request". A maintainer runs the checks and merges it.

### The file format (TOML) in one minute
```toml
# A line starting with # is a comment. The console ignores it.
name = "Instagram"                         # text goes in "double quotes"
session_cookies = ["c_user", "xs"]        # a list: [ "a", "b" ]
backdoor_ports = [4444, 31337]             # numbers have no quotes

[[site]]          # [[name]] starts a new block of that kind; copy a whole block to add one
domain = "example.com"
```
- Keep the quotes. Inside a text, write `\"` for a double quote, or use single quotes for the outside: `'say "hi"'`.
- Arrows (`→`), emoji and non-English letters are fine.
- Patterns in `malware/suspicious_commands.toml` and `malware/rkhunter_false_positives.toml` are *regular expressions*. Try a new one on [regex101.com](https://regex101.com) with the "Python" flavour before adding it.

### Rules for every change
- **Never put secrets or personal data in a file.** That means no passwords, no cookie values, no tokens and no email addresses. For cookies, list only their **names**.
- **Account steps happen in the site's own app or website.** Write them so they can be followed on a phone, since people should change passwords from another device if their computer may be infected.
- **Stay neutral:** say "your password manager", not a product name. Don't assume a particular phone or browser.
- **Keep menu paths generic enough to survive small redesigns**, e.g. "Settings → Security → Devices".
- **Folders that don't exist are skipped,** so adding a location for one OS or packaging format can't break anyone else's.

### Editor help (optional)
If you edit in VS Code, install the recommended "Even Better TOML" extension (VS Code suggests it when you open the project). The first line of each file (`#:schema …`) points it at the file's rules, so it can suggest field names, explain each field when you hover over it, and underline mistakes while you type. The checks below still catch every mistake if you use another editor.

### If you made a mistake
The console checks every knowledge file against its rules. A mistake gives a message that names the file, the block and the field, for example:

```
seccon/knowledge/configs/credentials/files.toml, [[file]] block 1 (label = "Git credentials in plain text"),
severity: must be one of: critical, high, medium, low, info; got 'severe'
```

If you can run Python, check before sending:
```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q tests/test_datafiles.py
```
If not, just send the change. A maintainer runs the checks and tells you if something needs fixing.

## Contribute code

Start with [`docs/READING_ORDER.md`](docs/READING_ORDER.md), then the rules in [`ai/project-context.md`](ai/project-context.md) and [`ai/conventions.md`](ai/conventions.md). How the knowledge files and their schemas are loaded and checked is explained in [`docs/data-files.md`](docs/data-files.md). Run the full test suite with `.venv/bin/python -m pytest -q`.
