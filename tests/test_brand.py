"""Brand: mascot moods follow the results, badges carry the doneness hint, brand files exist."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from seccon.models import CheckResult

STATIC = Path(__file__).resolve().parent.parent / "seccon" / "static"
MOODS = ("default", "clear", "scanning", "alarmed", "cooked")


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SECCON_DATA_DIR", str(tmp_path))
    from seccon.app import create_app
    from seccon.config import data_dir
    from seccon.storage import Store, now_iso

    c = TestClient(create_app("tok"), base_url="http://127.0.0.1:8765")
    c.cookies.set("seccon_session", "tok")
    store = Store(data_dir() / "seccon.db")

    def save(cid, *findings):
        r = CheckResult()
        for f in findings:
            r.add(*f)
        store.save_run(cid, now_iso(), r)
    return c, save


def _hero_mood(html: str) -> str:
    return re.search(r'class="mascot-hero" src="/static/brand/raccoon-(\w+)\.svg"', html).group(1)


def test_overview_mood_follows_worst_finding(app):
    client, save = app
    assert _hero_mood(client.get("/").text) == "default"          # nothing scanned
    save("hardening", ("info", "Firewall active"))
    assert _hero_mood(client.get("/").text) == "clear"
    save("browser_saved", ("high", "Chrome: 3 password(s) saved in the browser"))
    assert _hero_mood(client.get("/").text) == "alarmed"
    save("processes", ("critical", "Unknown program reading browser cookies"))
    html = client.get("/").text
    assert _hero_mood(html) == "cooked"
    assert "CRITICAL items" in html


def test_badges_show_doneness_and_cards_show_mood(app):
    client, save = app
    save("browser_saved", ("high", "Chrome: 3 password(s) saved"), ("low", "Chrome offers to save passwords"))
    save("browser_sessions", ("medium", "Firefox: logged in to 4 important account(s)"))
    html = client.get("/browsers").text
    assert 'high<span class="doneness"> · burning</span>' in html
    assert 'low<span class="doneness"> · warm</span>' in html
    assert 'medium<span class="doneness"> · toasty</span>' in html
    # alarmed raccoon on the card with a HIGH finding, none on the MEDIUM-only card
    assert html.count('class="mascot-card" src="/static/brand/raccoon-alarmed.svg"') == 1
    assert "raccoon-clear.svg" not in html


def test_brand_files_exist_and_are_served(app):
    client, _ = app
    for name in [f"brand/raccoon-{m}.svg" for m in MOODS] + ["brand/icon.svg", "brand/logo-dark.svg"]:
        assert (STATIC / name).read_text().startswith("<svg "), name
    for name in ("space-grotesk-500", "space-grotesk-700", "jetbrains-mono-400", "jetbrains-mono-700"):
        assert (STATIC / "fonts" / f"{name}.woff2").read_bytes()[:4] == b"wOF2", name
        assert f"fonts/{name}.woff2" in (STATIC / "style.css").read_text()
    assert client.get("/static/brand/icon.svg").status_code == 200
    page = client.get("/").text
    assert 'rel="icon" href="/static/brand/icon.svg"' in page
    assert "<title>Overview · Cooked Raccoon</title>" in page


def test_generator_matches_committed_mascots():
    """brand/build.py is the source of the mascot SVGs; regenerate after editing it."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("brand_build", STATIC.parent.parent / "brand" / "build.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    for m in MOODS:
        assert (STATIC / "brand" / f"raccoon-{m}.svg").read_text() == build.mascot(m), m
    assert (STATIC / "brand" / "icon.svg").read_text() == build.icon()
