"""Knowledge files in seccon/knowledge/: every file must pass its JSON Schema (with both the
built-in validator and the official `jsonschema` library) and the cross-file rules, and
mistakes a contributor is likely to make must give a clear message.

Run after editing a knowledge file:  .venv/bin/python -m pytest -q tests/test_datafiles.py
"""
from __future__ import annotations

import json
import re
import shutil
import tomllib

import pytest

from seccon import datafiles
from seccon.platforms.linux import DISTROS
from seccon.util import site_of

FILES = datafiles.all_files()
SCHEMAS = sorted(p.name for p in (datafiles.schema_dir()).glob("*.schema.json"))


@pytest.fixture
def fresh_cache():
    datafiles.clear_caches()
    yield
    datafiles.clear_caches()


# ---- every file is valid ----------------------------------------------------------------------
@pytest.mark.parametrize("rel", FILES)
def test_every_file_passes_its_schema_and_rules(rel, fresh_cache):
    assert datafiles.load(rel) is not None


@pytest.mark.parametrize("folder", ["sites", "linux"])
def test_folder_wide_rules(folder, fresh_cache):
    assert datafiles.load_folder(folder)


@pytest.mark.parametrize("rel", FILES)
def test_schema_line_points_at_the_schema_the_code_uses(rel):
    """Editors read the #:schema line; the console reads SCHEMA_FOR. They must agree."""
    first = (datafiles.config_dir() / f"{rel}.toml").read_text(encoding="utf-8").splitlines()[0]
    depth = rel.count("/") + 1   # configs/<topic>/ → ../../schemas/
    assert first == f"#:schema {'../' * depth}schemas/{datafiles.schema_name(rel)}.schema.json"


def test_every_schema_is_used():
    used = {f"{datafiles.schema_name(rel)}.schema.json" for rel in FILES}
    assert used == set(SCHEMAS)


# ---- the schemas are standard JSON Schema and agree with the built-in validator ----------------------
jsonschema = pytest.importorskip("jsonschema", reason="pip install jsonschema (test-only dependency)")


@pytest.mark.parametrize("name", SCHEMAS)
def test_schemas_are_valid_json_schema(name):
    jsonschema.Draft202012Validator.check_schema(json.loads((datafiles.schema_dir() / name).read_text()))


@pytest.mark.parametrize("rel", FILES)
def test_official_validator_accepts_every_file(rel):
    data = tomllib.loads((datafiles.config_dir() / f"{rel}.toml").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(datafiles.schema(datafiles.schema_name(rel)),
                                                format_checker=jsonschema.FormatChecker())
    assert [e.message for e in validator.iter_errors(data)] == []


def test_schemas_use_only_keywords_the_console_understands():
    """The built-in validator knows only some keywords; a schema using others would be checked
    by editors and tests but silently ignored by the console."""
    # No "$id": the VS Code TOML extension (Taplo) rejects a schema with a relative $id and then
    # silently stops validating the file (hover still works, so it looks fine).
    supported = {"$schema", "title", "description", "type", "properties", "required", "additionalProperties",
                 "items", "enum", "minimum", "maximum", "minItems", "minLength", "pattern", "format"}

    def keywords(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "properties":  # its keys are field names, not keywords
                    for sub in v.values():
                        yield from keywords(sub)
                else:
                    yield k
                    yield from keywords(v)

    for name in SCHEMAS:
        used = set(keywords(json.loads((datafiles.schema_dir() / name).read_text())))
        assert used <= supported, (name, used - supported)


@pytest.mark.parametrize("name", SCHEMAS)
def test_every_schema_entry_has_a_description(name):
    """Editors show `description` on hover, for lists and their items too; contributors rely on it."""
    missing = []

    def walk(node, path):
        if "type" in node and "description" not in node:
            missing.append(path or "(top)")
        for k, sub in node.get("properties", {}).items():
            walk(sub, f"{path}.{k}")
        for key, suffix in (("items", "[]"), ("additionalProperties", ".*")):
            if isinstance(node.get(key), dict):
                walk(node[key], path + suffix)

    walk(json.loads((datafiles.schema_dir() / name).read_text()), "")
    assert missing == []


# ---- meaning, beyond the schemas -------------------------------------------------------------------
def test_site_domains_match_how_cookies_are_grouped():
    """Cookies are grouped by site_of(host); a [[site]] whose domain differs would never match."""
    for category, data in datafiles.load_folder("sites").items():
        for s in data["site"]:
            assert site_of(s["domain"]) == s["domain"], f'sites/{category}.toml: "{s["domain"]}" should be "{site_of(s["domain"])}"'


def test_linux_files_match_the_code():
    """Each linux/<family>.toml needs a class that knows its package manager, and the other way round."""
    assert set(datafiles.load_folder("linux")) == {cls.data_key for cls in DISTROS}


# ---- mistakes give a readable message ----------------------------------------------------------------
def _broken(tmp_path, monkeypatch, rel: str, old: str, new: str, folder: str | None = None) -> str:
    """Copy the real knowledge folder, apply one edit, and return the error message."""
    knowledge = tmp_path / "knowledge"
    shutil.copytree(datafiles.KNOWLEDGE_DIR, knowledge)
    path = knowledge / "configs" / f"{rel}.toml"
    text = path.read_text(encoding="utf-8")
    assert old in text, old
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    monkeypatch.setattr(datafiles, "KNOWLEDGE_DIR", knowledge)
    with pytest.raises(datafiles.DataFileError) as exc:
        datafiles.load_folder(folder) if folder else datafiles.load(rel)
    return str(exc.value)


@pytest.mark.parametrize("rel, old, new, expect", [
    ("sites/social", 'name = "Instagram"', 'name = "Instagram', ["social.toml is not valid TOML", "line"]),
    ("sites/social", 'domain = "instagram.com"', 'domain = "www.instagram.com"', ["[[site]] block 1", "isn't in the expected form", "without www."]),
    ("sites/social", 'session_cookies = ["sessionid"]', 'session_cookie = ["sessionid"]', ['domain = "instagram.com"', "unknown field 'session_cookie'", "Check the spelling"]),
    ("sites/social", 'name = "Instagram"\n', "", ["missing field 'name'"]),
    ("accounts/generic_steps", 'twofa = "In the {domain} security', 'twofa = "In the site security', ["twofa", "expected form", "{domain}"]),
    ("accounts/important_categories", '"email"', '"mail"', ["category 'mail' has no file sites/mail.toml"]),
    ("credentials/files", 'severity = "high"', 'severity = "severe"', ['label = "Git credentials in plain text"', "severity", "one of: critical"]),
    ("credentials/files", 'advice_from = "rotate_token"', 'advice_from = "rotate"', ["'rotate' is not in credentials/shared_advice.toml"]),
    ("malware/backdoor_ports", "ports = [1337,", "ports = [70000,", ["ports, item 1", "70000 must be between 1 and 65535"]),
    ("malware/rkhunter_false_positives", "'lwp-request'", "'lwp-(request'", ["patterns, item 1", "not a valid regular expression"]),
    ("linux/arch", 'install_command = "sudo pacman -S"\n', "", ["missing field 'install_command'"]),
    ("extensions/dangerous_permissions", 'allows = "read your login cookies"', "allows = 5", ['[[permission]] block 1 (name = "cookies")', "text in quotes"]),
])
def test_mistakes_name_the_file_entry_and_field(tmp_path, monkeypatch, fresh_cache, rel, old, new, expect):
    msg = _broken(tmp_path, monkeypatch, rel, old, new)
    assert f"seccon/knowledge/configs/{rel}.toml" in msg
    for part in expect:
        assert part in msg, msg


def test_duplicate_domain_across_site_files(tmp_path, monkeypatch, fresh_cache):
    msg = _broken(tmp_path, monkeypatch, "sites/media", 'domain = "netflix.com"', 'domain = "instagram.com"', folder="sites")
    assert "domain 'instagram.com' appears twice" in msg


def test_official_validator_catches_the_same_schema_mistakes():
    """The editor (official JSON Schema) and the console reject the same kinds of mistakes."""
    sch = datafiles.schema("site-list")
    bad = {"site": [{"domain": "www.x.com", "name": "X", "colour": "red"}]}
    errors = {e.validator for e in jsonschema.Draft202012Validator(sch).iter_errors(bad)}
    assert {"pattern", "additionalProperties"} <= errors
    with pytest.raises(datafiles.DataFileError):
        datafiles.validate(bad, sch, "x")
    assert re.compile(sch["properties"]["site"]["items"]["properties"]["domain"]["pattern"]).search("bbc.co.uk")
