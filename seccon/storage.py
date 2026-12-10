"""SQLite store for scan history and the account tracker (local only)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .models import CheckResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT,
    findings TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_check ON runs(check_id, id);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    login TEXT NOT NULL DEFAULT '',
    sources TEXT NOT NULL DEFAULT '',
    in_manager INTEGER NOT NULL DEFAULT 0,
    password_changed INTEGER NOT NULL DEFAULT 0,
    twofa TEXT NOT NULL DEFAULT '',
    sessions_revoked INTEGER NOT NULL DEFAULT 0,
    hidden INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(domain, login)
);
"""

KEEP_RUNS_PER_CHECK = 20


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._migrate()
        self.db.commit()
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _migrate(self) -> None:
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(accounts)")}
        if "in_bitwarden" in cols:  # v0.1 name, before the tool became password-manager neutral
            self.db.execute("ALTER TABLE accounts RENAME COLUMN in_bitwarden TO in_manager")

    # ---- scan runs -------------------------------------------------------
    def save_run(self, check_id: str, started_at: str, result: CheckResult) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO runs(check_id, started_at, finished_at, status, message, findings, data)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    check_id,
                    started_at,
                    now_iso(),
                    result.status,
                    result.message,
                    json.dumps([f.to_dict() for f in result.findings]),
                    json.dumps(result.data, default=str),
                ),
            )
            self.db.execute(
                "DELETE FROM runs WHERE check_id = ? AND id NOT IN"
                " (SELECT id FROM runs WHERE check_id = ? ORDER BY id DESC LIMIT ?)",
                (check_id, check_id, KEEP_RUNS_PER_CHECK),
            )
            self.db.commit()

    def latest_runs(self) -> dict[str, dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT r.* FROM runs r JOIN (SELECT check_id, MAX(id) AS id FROM runs GROUP BY check_id) m"
                " ON r.id = m.id"
            ).fetchall()
        out = {}
        for row in rows:
            d = dict(row)
            d["findings"] = json.loads(d["findings"])
            d["data"] = json.loads(d["data"])
            out[d["check_id"]] = d
        return out

    def history(self, check_id: str, limit: int = 10) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT id, check_id, started_at, finished_at, status, message, findings FROM runs"
                " WHERE check_id = ? ORDER BY id DESC LIMIT ?",
                (check_id, limit),
            ).fetchall()
        return [{**dict(r), "findings": json.loads(r["findings"])} for r in rows]

    # ---- account tracker -------------------------------------------------
    def upsert_account(self, domain: str, login: str = "", source: str = "") -> None:
        domain = domain.strip().lower()
        login = (login or "").strip().lower()
        if not domain:
            return
        with self._lock:
            row = self.db.execute(
                "SELECT id, sources FROM accounts WHERE domain = ? AND login = ?", (domain, login)
            ).fetchone()
            if row is None:
                self.db.execute(
                    "INSERT INTO accounts(domain, login, sources, updated_at) VALUES (?,?,?,?)",
                    (domain, login, source, now_iso()),
                )
            elif source and source not in row["sources"].split(","):
                sources = ",".join(s for s in [*row["sources"].split(","), source] if s)
                self.db.execute("UPDATE accounts SET sources = ? WHERE id = ?", (sources, row["id"]))
            self.db.commit()

    def accounts(self, include_hidden: bool = False) -> list[dict]:
        q = "SELECT * FROM accounts"
        if not include_hidden:
            q += " WHERE hidden = 0"
        q += " ORDER BY domain, login"
        with self._lock:
            return [dict(r) for r in self.db.execute(q).fetchall()]

    def update_account(self, account_id: int, **fields) -> None:
        allowed = {"in_manager", "password_changed", "twofa", "sessions_revoked", "hidden", "notes"}
        fields = {k: v for k, v in fields.items() if k in allowed}
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        with self._lock:
            self.db.execute(
                f"UPDATE accounts SET {cols}, updated_at = ? WHERE id = ?",
                (*fields.values(), now_iso(), account_id),
            )
            self.db.commit()

    def delete_account(self, account_id: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            self.db.commit()
