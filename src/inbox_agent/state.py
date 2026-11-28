"""SQLite state: processed-mail idempotency, bookings, follow-ups, outbox.

Idempotency is a safety property: a restarted agent must never re-send a
reply or double-book a meeting, so every processed message id is recorded
before its actions are considered done.
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime
from pathlib import Path


def normalize_title(title: str) -> str:
    """Title comparison key for booking dedupe: case, whitespace and
    trailing punctuation differences in a re-sent mail must not make
    the same meeting look like a new one."""
    return re.sub(r"\s+", " ", (title or "").strip().lower()).strip(" .?!")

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
CREATE TABLE IF NOT EXISTS invite_uids (
    uid TEXT PRIMARY KEY, sender TEXT, organizer TEXT,
    title TEXT, start TEXT, end TEXT, ts TEXT
);
"""


class State:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        # Name of a corrupt DB file moved aside during recovery (None
        # in the normal case); the loop surfaces it in the trace.
        self.recovered_from: str | None = None
        db_file = self.dir / "agent.db"
        self.db = sqlite3.connect(db_file)
        try:
            self.db.executescript(SCHEMA)
            self.db.commit()
        except sqlite3.DatabaseError:
            # A corrupt agent.db must not crash the run: move the bad
            # file aside and start from a fresh schema. (The trade-off
            # is losing idempotency history for the damaged file —
            # surfaced in the trace and digest by the loop, never
            # silent.)
            self.db.close()
            aside = db_file.with_name(
                "agent.db.corrupt-" + datetime.now().strftime("%Y%m%d%H%M%S"))
            db_file.rename(aside)
            self.recovered_from = aside.name
            self.db = sqlite3.connect(db_file)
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

    def find_booking(self, with_addr: str, start: str, title: str) -> dict | None:
        """An existing booking by this sender at this start time with
        the same (normalized) title, or None. This is the booking-level
        dedupe key: message-id idempotency cannot catch a re-sent mail,
        which arrives under a new id for the same meeting."""
        rows = self.db.execute(
            "SELECT title, start, end FROM bookings"
            " WHERE with_addr = ? AND start = ?",
            ((with_addr or "").strip().lower(), start)).fetchall()
        want = normalize_title(title)
        for t, s, e in rows:
            if normalize_title(t) == want:
                return {"title": t, "start": s, "end": e}
        return None

    def booking_for_message(self, message_id: str) -> dict | None:
        """The booking this exact message already produced, or None.
        Crash-window guard: a booking is written to the ledger and to
        the calendar before the mail is marked processed, so if the
        run dies in between, the restarted run re-reads the mail —
        this lookup lets the booking flow recognise its own earlier
        booking instead of creating a second one (possibly at a
        different, rescheduled slot, which the sender/start/title
        dedupe cannot match)."""
        row = self.db.execute(
            "SELECT title, start, end FROM bookings WHERE message_id = ?"
            " ORDER BY id LIMIT 1", (message_id,)).fetchone()
        if row is None:
            return None
        return {"title": row[0], "start": row[1], "end": row[2]}

    def bookings_by_sender(self, with_addr: str) -> list[dict]:
        """All bookings made for one sender, oldest first. The cancel
        flow matches against this list: only the sender's own
        bookings can ever be cancelled by their mail."""
        rows = self.db.execute(
            "SELECT id, title, start, end, message_id FROM bookings"
            " WHERE with_addr = ? ORDER BY id",
            ((with_addr or "").strip().lower(),)).fetchall()
        return [{"id": r[0], "title": r[1], "start": r[2], "end": r[3],
                 "message_id": r[4]} for r in rows]

    def remove_booking(self, booking_id: int) -> None:
        self.db.execute("DELETE FROM bookings WHERE id = ?", (booking_id,))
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

    # -- invite UID ownership (actuation authority) --------------------
    def record_invite_uid(self, uid: str, sender: str, organizer: str,
                          title: str, start: str, end: str, ts: str) -> None:
        """Remember which sender's mail created the booking an invite
        UID refers to. This is the authority record for later
        METHOD:CANCEL / UID-reuse decisions: an invite UID is not a
        capability — knowing a UID grants nothing unless the mail
        sender matches the recorded owner."""
        self.db.execute(
            "INSERT OR REPLACE INTO invite_uids VALUES (?,?,?,?,?,?,?)",
            (uid, (sender or "").strip().lower(),
             (organizer or "").strip().lower(), title, start, end, ts),
        )
        self.db.commit()

    def invite_uid_owner(self, uid: str) -> dict | None:
        """The ownership record for an invite UID, or None when this
        agent never booked that UID (authority then cannot be
        verified and any actuation on it is refused)."""
        row = self.db.execute(
            "SELECT sender, organizer, title, start, end FROM invite_uids"
            " WHERE uid = ?", (uid,)).fetchone()
        if row is None:
            return None
        return {"sender": row[0], "organizer": row[1], "title": row[2],
                "start": row[3], "end": row[4]}

    def forget_invite_uid(self, uid: str) -> None:
        self.db.execute("DELETE FROM invite_uids WHERE uid = ?", (uid,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()
