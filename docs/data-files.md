# Knowledge files (editable data + JSON Schemas)

**Code:** `seccon/datafiles.py`. **Files:** `seccon/knowledge/configs/<topic>/<name>.toml`, schemas in `seccon/knowledge/schemas/`. **Tests:** `tests/test_datafiles.py`. **Contributor guide:** [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Why
Facts that change over time, or that need niche knowledge, are kept out of the Python code:
- site menus and login cookie names;
- browser folders and extension permissions;
- credential file locations;
- malware indicators;
- distro commands.

That way anyone can correct them without reading code, and a change to them can't break program logic.

**What stays in code:**
- logic and parsers;
- finding texts written inline in checks;
- security settings: allowed hosts, the CSP, API URLs, keyring names;
- scoring weights;
- the DB schema;
- tool-defined enums (Chromium's extension `location` values in `browser_extensions.LOC`).

## Layout
`seccon/knowledge/` has two folders: `configs/` (the TOML files people edit, one subfolder per topic) and `schemas/` (the rules for them). Each TOML file holds **one kind of thing**, so files stay small and every file of a kind looks the same.

| Folder (in `configs/`) | Files | Read by |
|---|---|---|
| `sites/` | one file per account category (`email.toml`, `social.toml`, …), `[[site]]` blocks only. The file name **is** the category. | `sites.all_sites()`, `lookup()`, `steps_for()` |
| `accounts/` | `important_categories`, `generic_steps`, `domain_endings` | `sites.critical_categories()`, `generic_steps()`, `util.site_of()` |
| `browsers/` | `chromium` (`[[browser]]` folders per OS), `firefox`, `programs`, `secret_files`, `login_cookie_names` | `Platform.chromium_roots()` / `firefox_roots()`, `browsers.browser_programs()`, `processes`, `browser_sessions.looks_like_login_cookie()` |
| `extensions/` | `dangerous_permissions`, `broad_host_patterns`, `password_managers`, `policy_locations` | `browser_extensions`, `forced_extension_policies()` |
| `credentials/` | `files` (`[[file]]`), `shared_advice` | `secrets_at_rest._targets()` |
| `malware/` | `suspicious_commands`, `backdoor_ports`, `rkhunter_false_positives`, `linux_autostart`, `windows_autostart`, `clamav_folders` | `util.suspicious_reasons()`, `processes`, `root_audit`, Linux/Windows `autostart_entries()`, ClamAV scan |
| `linux/` | one file per distro family (`debian.toml`, `fedora.toml`, …) | `LinuxPlatform` via `data_key` |

## Schemas: one source of truth for field rules
`seccon/knowledge/schemas/` holds one JSON Schema per kind of file (22). The files in `configs/sites/` share one, and so do those in `configs/linux/`.
- **The `#:schema` line:** every TOML file starts with `#:schema ../../schemas/<kind>.schema.json` (up from `configs/<topic>/`). That's the directive Taplo / the "Even Better TOML" VS Code extension uses to offer completion, hover help (from `description`) and live errors.
  - The relative path works: hover help shows in VS Code, and the Taplo CLI (0.9.3, the same validator) reports misspelt fields and wrong types.
  - **No `$id` in schemas.** Taplo rejects a schema with a relative `$id` and then silently skips validation, while hover still works. A test forbids `$id`.
  - Every entry, including list items and `[[block]]` items, needs a `description`, or the editor shows nothing on hover. A test enforces it.
  - `.vscode/extensions.json` recommends the extension.
- **Which schema checks which file:** `datafiles.SCHEMA_FOR` maps each file (or `folder/*`) to its schema. A test ensures each file's `#:schema` line names the same schema, and that every schema is used.
- **No new runtime dependency:** at runtime, `datafiles.validate()` checks a file against its schema. It's a small validator for the JSON Schema keywords these schemas use:
  - `type`, `properties`, `required`, `additionalProperties`;
  - `items`, `enum`, `minimum`/`maximum`, `minItems`, `minLength`, `pattern`;
  - `format: regex`.

  It phrases errors for people who don't code, using the schema's `description` for `pattern` failures.
- **Staying standard:** the tests validate every file with the official `jsonschema` library (a test-only dependency, `pip install -e ".[test]"`) and check that every schema is valid Draft 2020-12. A further test fails if a schema uses a keyword the built-in validator doesn't support, so the editor, the tests and the console can never disagree silently.
- **Rules a schema can't express** live in `_extra_rules()` / `_folder_rules()`:
  - unique domains across all `sites/` files;
  - unique distro IDs across `linux/`;
  - unique permission names, password manager IDs and credential labels;
  - every important category has a `sites/<category>.toml`;
  - `advice_from` names an entry in `credentials/shared_advice.toml`;
  - exactly one of `advice` / `advice_from`;
  - `path` or per-OS keys, not both;
  - a Chromium browser has at least one OS.

## Loading
- **`load("browsers/chromium")`:** parses one file with the standard library `tomllib`, validates it, applies the extra rules and caches the result.
- **`load_folder("sites")`:** returns `{file name: data}` for a folder, plus the folder-wide rules.
- **Errors:** every error is a `DataFileError` naming the file, the block (with its domain, label, ID or name) and the field. For example: `seccon/knowledge/configs/sites/social.toml, [[site]] block 1 (domain = "www.instagram.com"), domain: 'www.instagram.com' isn't in the expected form (Main domain, lowercase, without www. or https://)`. TOML syntax errors keep tomllib's line and column.
- **When a mistake shows up:** files are read the first time a check needs them, not at import. A broken file therefore shows as an error on the cards that use it (via `run_check`), and the console still starts.

## Paths in knowledge files
- **Placeholders:** `~` and `%APPDATA%` / `%LOCALAPPDATA%` (always with `/`) are expanded by `Platform.expand_path()`. Each adapter declares its `%NAME%` variables in `path_variables()`.
- **Per-OS values:** `Platform.os_paths(entry)` picks the entry's `linux` / `windows` / `macos` value for `self.family`, or `path` for every OS.

## Linux distro families
`LinuxPlatform.data_key` names the file `linux/<data_key>.toml`. A distro class keeps only what needs code: the package-manager queries and parsers. `upgrade_command` is built in this order:
1. `upgrade_command_for[ID]`, falling back to `upgrade_command`;
2. plus `"   (also: …)"` for each `upgrade_also` program that is installed.

`test_linux_files_match_the_code` makes sure every file has a class and every class has a file.

## Changing the format
- **New kind of file:**
  1. Write the TOML in `knowledge/configs/<topic>/` with its `#:schema` line and a header comment for contributors.
  2. Add a schema in `knowledge/schemas/`.
  3. Map it in `SCHEMA_FOR`.
  4. Read it with `load()`.
  5. Add a mistake case to `tests/test_datafiles.py` if it has special rules.
- **New field:** add it to the schema (with a `description`), document it in the header comments of the files that use it, and read it in code. Old field names are rejected as unknown, so renames must update every file.

## Gotchas
- **Folder name:** the folder is `knowledge/` because `.gitignore` excludes every `data/` folder (a safety net against committing personal data). It also keeps it apart from the user's data dir (`config.data_dir()`).
- **Derived caches:** `sites.all_sites()`, `util._two_level_endings()`, `util._suspicious_commands()` and `browser_sessions._login_name_rules()` cache what they build. Tests that point `KNOWLEDGE_DIR` elsewhere must clear those as well as `datafiles.clear_caches()`. Edits to the files need a console restart.
- **Regex patterns:** these are Python regular expressions matched case-insensitively. Write them as TOML literal strings (`'...'`) so backslashes don't need escaping.
