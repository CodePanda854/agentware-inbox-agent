"""SQLite state: processed-mail idempotency, bookings, follow-ups, outbox.

Idempotency is a safety property: a restarted agent must never re-send a
reply or double-book a meeting, so every processed message id is recorded
before its actions are considered done.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS processed (
    message_id TEXT PRIMARY KEY,
    run_id TEXT, classification TEXT, action TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT, start TEXT, end TEXT, with_addr TEXT, message_id TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS followups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_ref TEXT, note TEXT, chased_on TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, to_addr TEXT, subject TEXT, body TEXT,
    status TEXT, message_id TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS quarantined (
    message_id TEXT PRIMARY KEY, reason TEXT, run_id TEXT, ts TEXT
);
"""


class State:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.dir / "agent.db")
        self.db.executescript(SCHEMA)
        self.db.commit()

    # -- idempotency ------------------------------------------------------
    def is_processed(self, message_id: str) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM processed WHERE message_id = ?", (message_id,)
        ).fetchone()
        return row is not None

    def mark_processed(self, message_id: str, run_id: str, classification: str,
                       action: str, ts: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO processed VALUES (?,?,?,?,?)",
            (message_id, run_id, classification, action, ts),
        )
        self.db.commit()

    # -- actions ----------------------------------------------------------
    def add_booking(self, title: str, start: str, end: str, with_addr: str,
                    message_id: str, ts: str) -> None:
        self.db.execute(
            "INSERT INTO bookings (title,start,end,with_addr,message_id,ts)"
            " VALUES (?,?,?,?,?,?)",
            (title, start, end, with_addr, message_id, ts),
        )
        self.db.commit()

    def add_followup(self, thread_ref: str, note: str, chased_on: str, ts: str) -> None:
        self.db.execute(
            "INSERT INTO followups (thread_ref,note,chased_on,ts) VALUES (?,?,?,?)",
            (thread_ref, note, chased_on, ts),
        )
        self.db.commit()

    def chased_on(self, thread_ref: str, day: str) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM followups WHERE thread_ref = ? AND chased_on = ?",
            (thread_ref, day),
        ).fetchone()
        return row is not None

    def add_outbox(self, kind: str, to_addr: str, subject: str, body: str,
                   status: str, message_id: str, ts: str) -> None:
        self.db.execute(
            "INSERT INTO outbox (kind,to_addr,subject,body,status,message_id,ts)"
            " VALUES (?,?,?,?,?,?,?)",
            (kind, to_addr, subject, body, status, message_id, ts),
        )
        self.db.commit()

    def quarantine(self, message_id: str, reason: str, run_id: str, ts: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO quarantined VALUES (?,?,?,?)",
            (message_id, reason, run_id, ts),
        )
        self.db.commit()

    def close(self) -> None:
        self.db.close()
