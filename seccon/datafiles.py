"""Editable knowledge: seccon/knowledge/configs/<topic>/<name>.toml, each checked by a JSON Schema.

Facts that people without coding skills can keep up to date live in small TOML
files grouped by topic (sites/, accounts/, browsers/, extensions/, credentials/,
malware/, linux/). Each file starts with a `#:schema` line naming its JSON Schema
in knowledge/schemas/ (next to configs/), which editors with TOML schema support can use for
completion and live checks.

`load("browsers/chromium")` parses a file once (cached), checks it against its
schema and the few cross-file rules a schema can't express, and returns a dict.
`load_folder("sites")` does the same for every file in a folder.

The console validates with the small built-in `validate()` below, which supports
the JSON Schema keywords these schemas use, so it needs no extra dependency and
can phrase errors for non-programmers. tests/test_datafiles.py also validates
every file with the official `jsonschema` library, so the schemas stay standard.

A mistake raises DataFileError naming the file, block and field. Files are read
when a check first needs them, so a broken file shows as an error on that
check's card instead of stopping the console.
"""
from __future__ import annotations

import json
import re
import tomllib
from functools import lru_cache
from pathlib import Path

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"   # configs/<topic>/*.toml and schemas/*.schema.json
OS_KEYS = ("linux", "windows", "macos")

# Which schema checks which file. "folder/*" covers every file in that folder.
SCHEMA_FOR = {
    "sites/*": "site-list",
    "linux/*": "linux-distro",
    "accounts/important_categories": "important-categories",
    "accounts/generic_steps": "generic-steps",
    "accounts/domain_endings": "domain-endings",
    "browsers/chromium": "chromium-browsers",
    "browsers/firefox": "firefox-folders",
    "browsers/programs": "browser-programs",
    "browsers/secret_files": "secret-files",
    "browsers/login_cookie_names": "login-cookie-names",
    "extensions/dangerous_permissions": "dangerous-permissions",
    "extensions/broad_host_patterns": "broad-host-patterns",
    "extensions/password_managers": "password-managers",
    "extensions/policy_locations": "extension-policy-locations",
    "credentials/files": "credential-files",
    "credentials/shared_advice": "shared-advice",
    "malware/suspicious_commands": "suspicious-commands",
    "malware/backdoor_ports": "backdoor-ports",
    "malware/rkhunter_false_positives": "rkhunter-false-positives",
    "malware/linux_autostart": "linux-autostart",
    "malware/windows_autostart": "windows-autostart",
    "malware/clamav_folders": "clamav-folders",
}


def config_dir() -> Path:
    """Folder with the editable TOML files (read at call time so tests can move KNOWLEDGE_DIR)."""
    return KNOWLEDGE_DIR / "configs"


def schema_dir() -> Path:
    return KNOWLEDGE_DIR / "schemas"


class DataFileError(ValueError):
    """A knowledge file is missing, isn't valid TOML, or breaks its schema."""


def schema_name(rel: str) -> str:
    """Schema for a file given as "topic/name" (no .toml)."""
    folder = rel.split("/", 1)[0]
    name = SCHEMA_FOR.get(rel) or SCHEMA_FOR.get(f"{folder}/*")
    if not name:
        raise DataFileError(f"seccon/knowledge/{rel}.toml has no schema (add it to datafiles.SCHEMA_FOR)")
    return name


@lru_cache(maxsize=None)
def schema(name: str) -> dict:
    return json.loads((schema_dir() / f"{name}.schema.json").read_text(encoding="utf-8"))


def all_files() -> list[str]:
    """Every knowledge file as "topic/name"."""
    return sorted(p.relative_to(config_dir()).with_suffix("").as_posix() for p in config_dir().glob("*/*.toml"))


# ---- validation (the JSON Schema keywords used in knowledge/schemas) ---------------------------
_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
_TYPE_WORDS = {"object": "a table", "array": "a list [ ... ]", "string": "text in quotes",
               "integer": "a whole number", "boolean": "true or false"}
_ID_FIELDS = ("domain", "label", "id", "name")


def validate(value, sch: dict, where: str) -> None:
    """Check `value` against schema `sch`; raise DataFileError with a readable location."""
    def fail(msg: str):
        raise DataFileError(f"{where}: {msg}")

    t = sch.get("type")
    if t:
        ok = isinstance(value, _TYPES[t]) and not (t == "integer" and isinstance(value, bool))
        if not ok:
            fail(f"must be {_TYPE_WORDS[t]}, got {value!r}")
    if "enum" in sch and value not in sch["enum"]:
        fail(f"must be one of: {', '.join(map(str, sch['enum']))}; got {value!r}")
    if isinstance(value, str):
        if len(value) < sch.get("minLength", 0):
            fail("must not be empty")
        if "pattern" in sch and not re.search(sch["pattern"], value):
            fail(f"{value!r} isn't in the expected form" + (f" ({sch['description']})" if "description" in sch else ""))
        if sch.get("format") == "regex":
            try:
                re.compile(value)
            except re.error as exc:
                fail(f"is not a valid regular expression ({exc})")
    if isinstance(value, int) and not isinstance(value, bool):
        lo, hi = sch.get("minimum"), sch.get("maximum")
        if (lo is not None and value < lo) or (hi is not None and value > hi):
            fail(f"{value} must be between {lo} and {hi}")
    if isinstance(value, list):
        if len(value) < sch.get("minItems", 0):
            fail(f"needs at least {sch['minItems']} entr{'y' if sch['minItems'] == 1 else 'ies'}")
        items = sch.get("items")
        if items:
            for i, item in enumerate(value, 1):
                if isinstance(item, dict):
                    tag = next((f'{f} = "{item[f]}"' for f in _ID_FIELDS if isinstance(item.get(f), str)), "")
                    sub = f"{where} block {i}" + (f" ({tag})" if tag else "")
                else:
                    sub = f"{where}, item {i}"
                validate(item, items, sub)
    if isinstance(value, dict):
        props = sch.get("properties", {})
        extra = sch.get("additionalProperties", True)
        for k in sch.get("required", []):
            if k not in value:
                fail(f"missing field {k!r}")
        for k, v in value.items():
            if k in props:
                # [[name]] blocks read better as "[[site]] block 3" than "site, item 3"
                sub = f"{where}, [[{k}]]" if isinstance(v, list) and v and isinstance(v[0], dict) else f"{where}, {k}"
                validate(v, props[k], sub)
            elif extra is False:
                fail(f"unknown field {k!r} (allowed: {', '.join(props)}). Check the spelling.")
            elif isinstance(extra, dict):
                validate(v, extra, f"{where} → {k}")


# ---- rules a schema can't express (uniqueness, references between files) -------------------------
def _unique(values, what: str, where: str) -> None:
    seen = set()
    for v in values:
        if v in seen:
            raise DataFileError(f"{where}: {what} {v!r} appears twice")
        seen.add(v)


def _extra_rules(rel: str, data: dict, where: str) -> None:
    def fail(msg: str):
        raise DataFileError(f"{where}: {msg}")

    if rel == "accounts/important_categories":
        known = {p.stem for p in (config_dir() / "sites").glob("*.toml")}
        for c in data["categories"]:
            if c not in known:
                fail(f"category {c!r} has no file sites/{c}.toml")
    elif rel == "browsers/chromium":
        for b in data["browser"]:
            if not any(k in b for k in OS_KEYS):
                fail(f'[[browser]] "{b["name"]}" needs at least one of linux / windows / macos')
    elif rel == "extensions/dangerous_permissions":
        _unique([p["name"] for p in data["permission"]], "permission", where)
    elif rel == "extensions/password_managers":
        _unique([p["id"] for p in data["password_manager"]], "extension id", where)
    elif rel == "credentials/files":
        shared = load("credentials/shared_advice")
        _unique([f["label"] for f in data["file"]], "label", where)
        for f in data["file"]:
            tag = f'[[file]] "{f["label"]}"'
            if ("advice" in f) == ("advice_from" in f):
                fail(f"{tag}: give exactly one of advice or advice_from")
            if "advice_from" in f and f["advice_from"] not in shared:
                fail(f"{tag}: advice_from = {f['advice_from']!r} is not in credentials/shared_advice.toml")
            if "path" in f and any(k in f for k in OS_KEYS):
                fail(f"{tag}: use either path (every OS) or linux / windows / macos, not both")
            if "path" not in f and not any(k in f for k in OS_KEYS):
                fail(f"{tag}: needs path, or at least one of linux / windows / macos")


def _folder_rules(folder: str, files: dict[str, dict]) -> None:
    """Rules across all files of a folder."""
    where = f"seccon/knowledge/configs/{folder}/*.toml"
    if folder == "sites":
        _unique([s["domain"] for f in files.values() for s in f["site"]], "domain", where)
    elif folder == "linux":
        _unique([i for f in files.values() for i in f["ids"]], "distribution id", where)


# ---- loading -----------------------------------------------------------------------------------
@lru_cache(maxsize=None)
def load(rel: str) -> dict:
    """Parse and check seccon/knowledge/configs/<rel>.toml, e.g. load("browsers/chromium") (cached)."""
    where = f"seccon/knowledge/configs/{rel}.toml"
    try:
        with (config_dir() / f"{rel}.toml").open("rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise DataFileError(f"{where} is missing") from None
    except tomllib.TOMLDecodeError as exc:
        raise DataFileError(f"{where} is not valid TOML: {exc}. Look for a missing quote, comma or bracket.") from None
    validate(data, schema(schema_name(rel)), where)
    _extra_rules(rel, data, where)
    return data


@lru_cache(maxsize=None)
def load_folder(folder: str) -> dict[str, dict]:
    """{file name without .toml: data} for every file in seccon/knowledge/configs/<folder>/, sorted by name."""
    files = {p.stem: load(f"{folder}/{p.stem}") for p in sorted((config_dir() / folder).glob("*.toml"))}
    _folder_rules(folder, files)
    return files


def compile_any(patterns: list[str], ignore_case: bool = True) -> re.Pattern:
    """One regex that matches if any of the patterns does."""
    flags = re.I if ignore_case else 0
    return re.compile("|".join(f"(?:{p})" for p in patterns) if patterns else r"(?!)", flags)


def clear_caches() -> None:
    """Forget loaded files (for tests that point KNOWLEDGE_DIR elsewhere)."""
    load.cache_clear()
    load_folder.cache_clear()
    schema.cache_clear()
