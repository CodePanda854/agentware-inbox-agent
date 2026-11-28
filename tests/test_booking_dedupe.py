"""Tests for booking-level dedupe (optimisation round 4).

Message-id idempotency cannot catch a re-sent mail: it arrives under
a new message id for the same meeting, and the normal flow would book
a second copy (at a later slot, since the first booking occupies the
requested one). The loop now checks the booking ledger before
booking — same sender + same requested start + same normalized
title means the meeting is already on the calendar: skip, trace a
`duplicate-booking-skipped` step, and reply referencing the existing
booking. A genuinely different meeting from the same sender must
still book.

Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from inbox_agent.calendar_sandbox import SandboxCalendar  # noqa: E402
from inbox_agent.config import load_config  # noqa: E402
from inbox_agent.loop import Agent  # noqa: E402
from inbox_agent.state import State, normalize_title  # noqa: E402

MEETING_A = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Quick sync tomorrow?
Date: Fri, 27 Nov 2026 09:12:00 +0000
Message-ID: <dup-a@example.com>
Content-Type: text/plain; charset=utf-8

Hi,

Can we meet tomorrow at 10:00 for 30 minutes to plan the launch?

Alice
"""

# The same mail re-sent: new message id, everything else identical.
MEETING_B = MEETING_A.replace("<dup-a@example.com>", "<dup-b@example.com>") \
                     .replace("09:12:00", "09:13:00")

# A genuinely different meeting from the same sender.
MEETING_C = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Budget review tomorrow?
Date: Fri, 27 Nov 2026 09:20:00 +0000
Message-ID: <other-c@example.com>
Content-Type: text/plain; charset=utf-8

Hi,

Can we meet tomorrow at 14:00 for 30 minutes to go over the budget?

Alice
"""

INVITE_A = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Design sync, invite attached
Date: Fri, 27 Nov 2026 09:00:00 +0000
Message-ID: <dup-invite-a@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="bb"

--bb
Content-Type: text/plain; charset=utf-8

Hi,

Attaching the invite for our design sync on Wednesday 2 December,
10:00 to 11:00 London time. Please book it in.

Alice

--bb
Content-Type: text/calendar; charset=utf-8; method=REQUEST
Content-Disposition: attachment; filename="sync.ics"

BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Tests//Invite 1.0//EN
BEGIN:VEVENT
UID:dup-invite@example.com
DTSTART;TZID=Europe/London:20261202T100000
DTEND;TZID=Europe/London:20261202T110000
SUMMARY:Design sync
LOCATION:Room 4
END:VEVENT
END:VCALENDAR

--bb--
"""

INVITE_B = INVITE_A.replace("<dup-invite-a@example.com>",
                            "<dup-invite-b@example.com>")


def run_seeds(tmp, files: dict[str, str], **cfg_overrides):
    seed_dir = Path(tmp) / "seed"
    seed_dir.mkdir()
    for name, text in files.items():
        (seed_dir / name).write_text(text, encoding="utf-8")
    cfg = load_config(seed_dir=seed_dir, state_dir=Path(tmp) / "state",
                      trace_dir=Path(tmp) / "traces", **cfg_overrides)
    result = Agent(cfg).run(run_id="run-dedupe")
    traces = [json.loads(l) for l in
              (Path(tmp) / "traces" / "run-dedupe.jsonl").read_text().splitlines()]
    return cfg, result, traces


class TestNormalizeTitle(unittest.TestCase):
    def test_case_whitespace_punctuation_folded(self):
        self.assertEqual(normalize_title("Quick Sync  Tomorrow ?"),
                         normalize_title("quick sync tomorrow"))
        self.assertNotEqual(normalize_title("Quick sync tomorrow"),
                            normalize_title("Budget review tomorrow"))


class TestFindBooking(unittest.TestCase):
    def test_matches_sender_start_normalized_title(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = State(Path(tmp))
            st.add_booking("Quick sync tomorrow — Alice Chen",
                           "2026-11-28T10:00:00", "2026-11-28T10:30:00",
                           "alice.chen@example.com", "<a@x>", "t")
            hit = st.find_booking("alice.chen@example.com",
                                  "2026-11-28T10:00:00",
                                  "quick  sync tomorrow — alice chen")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["end"], "2026-11-28T10:30:00")
            self.assertIsNone(st.find_booking(
                "alice.chen@example.com", "2026-11-28T11:00:00",
                "Quick sync tomorrow — Alice Chen"))
            self.assertIsNone(st.find_booking(
                "bob.li@example.com", "2026-11-28T10:00:00",
                "Quick sync tomorrow — Alice Chen"))
            st.close()


class TestDedupeEndToEnd(unittest.TestCase):
    def test_resent_meeting_request_books_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_seeds(
                tmp, {"01-a.eml": MEETING_A, "02-b.eml": MEETING_B})
            c = result["counts"]
            self.assertEqual(c["processed"], 2)
            self.assertEqual(c["booked"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 2)  # seed event + one booking
            skips = [e for e in traces
                     if e["step"] == "duplicate-booking-skipped"]
            self.assertEqual(len(skips), 1)
            self.assertEqual(skips[0]["args"]["start"], "2026-11-28T10:00:00")
            # The duplicate's reply references the existing booking.
            db = sqlite3.connect(cfg.db_path)
            bodies = [r[0] for r in db.execute(
                "SELECT body FROM outbox ORDER BY id").fetchall()]
            db.close()
            self.assertEqual(len(bodies), 2)
            self.assertIn("already booked", bodies[1])
            self.assertIn("not created a duplicate", bodies[1])

    def test_resent_invite_books_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_seeds(
                tmp, {"01-a.eml": INVITE_A, "02-b.eml": INVITE_B},
                local_timezone="Europe/London")
            c = result["counts"]
            self.assertEqual(c["booked"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 2)
            self.assertTrue(any(e["step"] == "duplicate-booking-skipped"
                                for e in traces))

    def test_different_meeting_same_sender_still_books(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_seeds(
                tmp, {"01-a.eml": MEETING_A, "02-c.eml": MEETING_C})
            c = result["counts"]
            self.assertEqual(c["booked"], 2)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 3)  # seed + both meetings
            self.assertFalse(any(e["step"] == "duplicate-booking-skipped"
                                 for e in traces))


if __name__ == "__main__":
    unittest.main()
