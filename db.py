# SentryShield  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator)
# Licensed under the MIT License.
"""SQLite persistence layer for SentryShield.

Four tables:
  users    - login accounts (passwords stored as salted hashes, never plaintext)
  uploads  - one row per analysed log file
  events   - normalised log events belonging to an upload
  alerts   - detections raised for an upload

The module exposes small helper functions so the Flask app never writes raw
SQL inline. Connections use Row factory so results behave like dicts.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sentryshield.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS uploads (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL,
    filename     TEXT NOT NULL,
    uploaded_at  TEXT NOT NULL,
    event_count  INTEGER NOT NULL DEFAULT 0,
    alert_count  INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id  INTEGER NOT NULL,
    timestamp  TEXT,
    kind       TEXT,
    source_ip  TEXT,
    FOREIGN KEY (upload_id) REFERENCES uploads(id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id   INTEGER NOT NULL,
    rule        TEXT,
    severity    TEXT,
    source_ip   TEXT,
    title       TEXT,
    detail      TEXT,
    count       INTEGER,
    first_seen  TEXT,
    last_seen   TEXT,
    FOREIGN KEY (upload_id) REFERENCES uploads(id)
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


# --- users ---------------------------------------------------------------

def create_user(username: str, password_hash: str) -> int:
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
            (username, password_hash, datetime.now().isoformat(timespec="seconds")),
        )
        return cur.lastrowid


def get_user(username: str):
    with connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def user_count() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]


# --- uploads + results ---------------------------------------------------

def save_analysis(user_id: int, filename: str, events, alerts) -> int:
    """Persist one analysis run and return the new upload id."""
    now = datetime.now().isoformat(timespec="seconds")
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO uploads (user_id, filename, uploaded_at, event_count, alert_count) "
            "VALUES (?,?,?,?,?)",
            (user_id, filename, now, len(events), len(alerts)),
        )
        upload_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO events (upload_id, timestamp, kind, source_ip) VALUES (?,?,?,?)",
            [(upload_id, str(e.timestamp), e.kind, e.source_ip) for e in events],
        )
        conn.executemany(
            "INSERT INTO alerts (upload_id, rule, severity, source_ip, title, detail, count, "
            "first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
            [(upload_id, a.rule, a.severity, a.source_ip, a.title, a.detail, a.count,
              a.first_seen, a.last_seen) for a in alerts],
        )
        return upload_id


def list_uploads(user_id: int):
    with connect() as conn:
        return conn.execute(
            "SELECT * FROM uploads WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()


def get_upload(upload_id: int):
    with connect() as conn:
        return conn.execute("SELECT * FROM uploads WHERE id = ?", (upload_id,)).fetchone()


def alerts_for_upload(upload_id: int):
    with connect() as conn:
        return conn.execute(
            "SELECT * FROM alerts WHERE upload_id = ? "
            "ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 ELSE 1 END DESC, count DESC",
            (upload_id,),
        ).fetchall()


def dashboard_stats(user_id: int) -> dict:
    """Aggregate numbers across all of a user's uploads for the dashboard."""
    with connect() as conn:
        totals = conn.execute(
            "SELECT COUNT(*) AS uploads, COALESCE(SUM(event_count),0) AS events, "
            "COALESCE(SUM(alert_count),0) AS alerts FROM uploads WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        by_sev = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts a "
            "JOIN uploads u ON a.upload_id = u.id WHERE u.user_id = ? GROUP BY severity",
            (user_id,),
        ).fetchall()
        top_ips = conn.execute(
            "SELECT a.source_ip AS ip, COUNT(*) AS n FROM alerts a "
            "JOIN uploads u ON a.upload_id = u.id WHERE u.user_id = ? "
            "GROUP BY a.source_ip ORDER BY n DESC LIMIT 8",
            (user_id,),
        ).fetchall()
        recent = conn.execute(
            "SELECT a.*, u.filename FROM alerts a JOIN uploads u ON a.upload_id = u.id "
            "WHERE u.user_id = ? ORDER BY a.id DESC LIMIT 10",
            (user_id,),
        ).fetchall()
    sev = {r["severity"]: r["n"] for r in by_sev}
    return {
        "uploads": totals["uploads"], "events": totals["events"], "alerts": totals["alerts"],
        "by_severity": sev,
        "top_ips": [(r["ip"], r["n"]) for r in top_ips],
        "recent": recent,
    }
