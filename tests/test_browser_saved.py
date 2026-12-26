from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace

from seccon.checks.browser_saved import _firefox


def _profile(tmp_path, json_logins=(), json_cards=0):
    (tmp_path / "logins.json").write_text(json.dumps(
        {"logins": [{"hostname": h, "timeLastUsed": 1700000000000} for h in json_logins]}))
    (tmp_path / "autofill-profiles.json").write_text(json.dumps({"creditCards": [{}] * json_cards}))
    return SimpleNamespace(path=tmp_path)


def _logins_db(path, local=(), mirror=()):
    con = sqlite3.connect(path / "logins.db")
    con.execute("CREATE TABLE loginsL (origin TEXT, timeLastUsed INTEGER, is_deleted INTEGER, secFields TEXT)")
    con.execute("CREATE TABLE loginsM (origin TEXT, timeLastUsed INTEGER, is_overridden INTEGER, secFields TEXT)")
    con.executemany("INSERT INTO loginsL VALUES (?, 1700000000000, ?, 'secret')", local)
    con.executemany("INSERT INTO loginsM VALUES (?, 1700000000000, ?, 'secret')", mirror)
    con.commit()
    con.close()


def _autofill_db(path, cards):
    con = sqlite3.connect(path / "autofill.db")
    con.execute("CREATE TABLE credit_cards_data (guid TEXT, cc_number_enc TEXT)")
    con.executemany("INSERT INTO credit_cards_data VALUES (?, 'secret')", [(str(i),) for i in range(cards)])
    con.commit()
    con.close()


def test_firefox_deleted_logins_in_db_win_over_stale_json(tmp_path):
    # After deleting every password, logins.db holds only deletion markers and logins.json is stale.
    prof = _profile(tmp_path, json_logins=["https://a.com", "https://b.com"], json_cards=1)
    _logins_db(tmp_path, local=[("", 1), ("", 1)])
    _autofill_db(tmp_path, 0)
    out = _firefox(prof)
    assert out["logins"] == []
    assert out["cards"] == 0


def test_firefox_db_counts_live_local_and_synced_logins(tmp_path):
    prof = _profile(tmp_path)
    _logins_db(tmp_path, local=[("https://www.github.com", 0), ("", 1)],
               mirror=[("https://example.org", 0), ("https://www.github.com", 1)])
    _autofill_db(tmp_path, 2)
    out = _firefox(prof)
    assert sorted(lg["site"] for lg in out["logins"]) == ["example.org", "github.com"]
    assert all(lg["username"] == "" for lg in out["logins"])
    assert out["cards"] == 2


def test_firefox_falls_back_to_json_without_db(tmp_path):
    prof = _profile(tmp_path, json_logins=["https://a.com"], json_cards=3)
    out = _firefox(prof)
    assert [lg["site"] for lg in out["logins"]] == ["a.com"]
    assert out["cards"] == 3
