"""Request guard tests. Uses a throwaway data dir; no check is actually run."""
import pytest
from fastapi.testclient import TestClient

TOKEN = "test-token"
BASE = "http://127.0.0.1:8765"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SECCON_DATA_DIR", str(tmp_path))
    from seccon.app import create_app

    c = TestClient(create_app(TOKEN), base_url=BASE)
    c.cookies.set("seccon_session", TOKEN)
    return c


def test_locked_without_token(client):
    client.cookies.clear()
    assert client.get("/").status_code == 401


def test_same_origin_post_allowed(client):
    # browsers send the page's own origin on form POSTs; this must pass
    r = client.post("/scan", data={"check": "none", "next": "/"}, headers={"origin": BASE}, follow_redirects=False)
    assert r.status_code == 303


@pytest.mark.parametrize("origin", ["http://evil.example", "null"])
def test_foreign_or_null_origin_blocked(client, origin):
    r = client.post("/scan", data={"check": "none"}, headers={"origin": origin}, follow_redirects=False)
    assert r.status_code == 403


def test_referrer_policy_keeps_origin_header(client):
    # "no-referrer" makes browsers send `Origin: null` on our own POSTs (blocked above)
    assert client.get("/").headers["referrer-policy"] == "same-origin"


def test_foreign_host_rejected(client):
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400
