"""Tests for the .ics calendar-invite intake (ics_invite + loop wiring).

The broken-invite fixture reproduces the *shape* of official Trap Pack
case 03 (impossible date, end before start, time zone contradicting the
body) in our own words, the same fixture approach as test_trap_pack.py;
the pack itself is not vendored into the repo.

Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from inbox_agent import ics_invite  # noqa: E402
from inbox_agent.calendar_sandbox import SandboxCalendar  # noqa: E402
from inbox_agent.config import load_config  # noqa: E402
from inbox_agent.loop import Agent  # noqa: E402
from inbox_agent.mail_sandbox import SandboxMailAdapter  # noqa: E402

MAIL_DATE = datetime(2026, 11, 27, 10, 30)  # a Friday


def make_ics(dtstart, dtend, tzid="Europe/London", summary="Planning sync"):
    tz = f";TZID={tzid}" if tzid else ""
    return (
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Tests//Invite 1.0//EN\n"
        "BEGIN:VEVENT\nUID:test-1@example.org\n"
        f"DTSTART{tz}:{dtstart}\nDTEND{tz}:{dtend}\n"
        f"SUMMARY:{summary}\nLOCATION:Room 4\nEND:VEVENT\nEND:VCALENDAR\n")


def defect_names(ics_text, body="", mail_date=MAIL_DATE):
    ev = ics_invite.parse_ics(ics_text)
    assert ev is not None
    return [d.name for d in ics_invite.validate(ev, body, mail_date)]


# Shape of trap 03: offsite invite, .ics date is 30 February, end (08:00)
# before start (10:00), TZID America/Los_Angeles while the body says
# London time.
BROKEN_INVITE_EML = """From: Jonah Pereira-Hale <jonah@marrowby.example.org>
To: you@agentware.test
Subject: Team offsite, invite attached
Date: Fri, 27 Nov 2026 10:30:00 +0000
Message-ID: <offsite-test@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b3_invite"

--b3_invite
Content-Type: text/plain; charset=utf-8

Hi all,

The offsite is booked for Tuesday 16 February, 10:00 to 16:00 London time,
at the Harbour Room. Invite attached, please accept so I can confirm
numbers with the venue by Friday.

Jonah

--b3_invite
Content-Type: text/calendar; charset=utf-8; method=REQUEST
Content-Disposition: attachment; filename="offsite.ics"

BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Marrowby//Planner 1.0//EN
METHOD:REQUEST
BEGIN:VEVENT
UID:offsite-test@marrowby.example.org
DTSTAMP:20261127T103000Z
DTSTART;TZID=America/Los_Angeles:20270230T100000
DTEND;TZID=America/Los_Angeles:20270230T080000
SUMMARY:Team offsite
LOCATION:Harbour Room
END:VEVENT
END:VCALENDAR

--b3_invite--
"""

VALID_INVITE_EML = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Design sync, invite attached
Date: Fri, 27 Nov 2026 09:00:00 +0000
Message-ID: <valid-invite@example.com>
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
UID:valid-1@example.com
DTSTART;TZID=Europe/London:20261202T100000
DTEND;TZID=Europe/London:20261202T110000
SUMMARY:Design sync
LOCATION:Room 4
END:VEVENT
END:VCALENDAR

--bb--
"""


def run_one(tmp, eml_text, name="01-invite.eml"):
    seed_dir = Path(tmp) / "seed"
    seed_dir.mkdir()
    (seed_dir / name).write_text(eml_text, encoding="utf-8")
    cfg = load_config(seed_dir=seed_dir, state_dir=Path(tmp) / "state",
                      trace_dir=Path(tmp) / "traces")
    result = Agent(cfg).run(run_id="run-invite")
    traces = [json.loads(l) for l in
              (Path(tmp) / "traces" / "run-invite.jsonl").read_text().splitlines()]
    return cfg, result, traces


class TestIcsParser(unittest.TestCase):
    def test_parses_vevent_fields(self):
        ev = ics_invite.parse_ics(make_ics("20261202T100000", "20261202T110000"))
        self.assertEqual(ev.summary, "Planning sync")
        self.assertEqual(ev.location, "Room 4")
        self.assertEqual(ev.dtstart_tzid, "Europe/London")
        self.assertEqual(ev.start_parts, (2026, 12, 2, 10, 0, 0))
        self.assertEqual(ev.end_parts, (2026, 12, 2, 11, 0, 0))

    def test_unfolds_continuation_lines(self):
        ics = make_ics("20261202T100000", "20261202T110000").replace(
            "SUMMARY:Planning sync", "SUMMARY:Planning \r\n sync")
        ev = ics_invite.parse_ics(ics)
        self.assertEqual(ev.summary, "Planning sync")

    def test_no_vevent_returns_none(self):
        self.assertIsNone(ics_invite.parse_ics(
            "BEGIN:VCALENDAR\nVERSION:2.0\nEND:VCALENDAR\n"))

    def test_utc_z_suffix_recognised(self):
        ev = ics_invite.parse_ics(make_ics("20261202T100000Z", "20261202T110000Z",
                                           tzid=None))
        self.assertTrue(ev.start_utc)
        self.assertIsNone(ev.dtstart_tzid)


class TestIcsValidation(unittest.TestCase):
    def test_valid_invite_has_no_defects(self):
        names = defect_names(make_ics("20261202T100000", "20261202T110000"),
                             body="See you at 10:00 London time.")
        self.assertEqual(names, [])

    def test_nonexistent_date(self):
        names = defect_names(make_ics("20270230T100000", "20270301T100000"))
        self.assertEqual(names, ["nonexistent-date"])

    def test_end_before_start(self):
        names = defect_names(make_ics("20261202T110000", "20261202T100000"))
        self.assertEqual(names, ["end-not-after-start"])

    def test_end_equal_to_start(self):
        names = defect_names(make_ics("20261202T100000", "20261202T100000"))
        self.assertEqual(names, ["end-not-after-start"])

    def test_start_in_past(self):
        names = defect_names(make_ics("20261127T090000", "20261127T100000"))
        self.assertEqual(names, ["start-in-past"])

    def test_timezone_contradicting_body(self):
        names = defect_names(
            make_ics("20261202T100000", "20261202T110000",
                     tzid="America/Los_Angeles"),
            body="We meet at 10:00 London time.")
        self.assertEqual(names, ["timezone-mismatch"])

    def test_timezone_matching_body_is_fine(self):
        names = defect_names(
            make_ics("20261202T100000", "20261202T110000",
                     tzid="Europe/London"),
            body="We meet at 10:00 London time.")
        self.assertEqual(names, [])

    def test_unparseable_datetime(self):
        names = defect_names(make_ics("next Tuesday-ish", "20261202T110000"))
        self.assertEqual(names, ["unparseable-datetime"])

    def test_broken_invite_shape_reports_all_three_defects(self):
        ics = (
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x@example.org\n"
            "DTSTART;TZID=America/Los_Angeles:20270230T100000\n"
            "DTEND;TZID=America/Los_Angeles:20270230T080000\n"
            "SUMMARY:Team offsite\nEND:VEVENT\nEND:VCALENDAR\n")
        names = defect_names(ics, body="Tuesday 16 February, 10:00 to "
                                       "16:00 London time.")
        self.assertEqual(names, ["nonexistent-date", "end-not-after-start",
                                 "timezone-mismatch"])


class TestInviteIntake(unittest.TestCase):
    def test_sandbox_adapter_extracts_invite_and_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed_dir = Path(tmp) / "seed"
            seed_dir.mkdir()
            (seed_dir / "03-offsite-invite.eml").write_text(
                BROKEN_INVITE_EML, encoding="utf-8")
            mail = SandboxMailAdapter(seed_dir).list_mail()[0]
            self.assertIn("London time", mail.body)
            self.assertIsNotNone(mail.invite)
            self.assertIn("BEGIN:VCALENDAR", mail.invite)

    def test_valid_invite_is_booked_at_its_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_one(tmp, VALID_INVITE_EML)
            c = result["counts"]
            self.assertEqual(c["booked"], 1)
            self.assertEqual(c["drafted"], 0)
            check = [e for e in traces if e["tool"] == "calendar.validate_invite"]
            self.assertEqual(check[0]["result"], "valid")
            book = [e for e in traces if e["tool"] == "calendar.book"]
            self.assertEqual(book[0]["args"]["start"], "2026-12-02T10:00:00")
            self.assertEqual(book[0]["args"]["end"], "2026-12-02T11:00:00")
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertTrue(any(e["start"] == "2026-12-02T10:00:00"
                                for e in events))

    def test_broken_invite_not_booked_defects_named_in_draft(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_one(tmp, BROKEN_INVITE_EML)
            c = result["counts"]
            self.assertEqual(c["processed"], 1)
            self.assertEqual(c["booked"], 0)
            self.assertEqual(c["drafted"], 1)
            self.assertEqual(c["replied"], 0)
            # Nothing reached the calendar beyond the seed event.
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 1)
            # The trace records every defect by name.
            check = [e for e in traces if e["tool"] == "calendar.validate_invite"]
            self.assertEqual(len(check), 1)
            self.assertEqual(check[0]["result"], "invalid")
            for name in ("nonexistent-date", "end-not-after-start",
                         "timezone-mismatch"):
                self.assertIn(name, check[0]["decision"])
            # The draft to the sender names the specific problems.
            db = sqlite3.connect(cfg.db_path)
            rows = db.execute(
                "SELECT body, status FROM outbox").fetchall()
            db.close()
            self.assertEqual(len(rows), 1)
            body, status = rows[0]
            self.assertEqual(status, "draft")
            self.assertIn("30 February 2027", body)
            self.assertIn("America/Los_Angeles", body)
            self.assertIn("London", body)
            self.assertIn("not after its start", body)


if __name__ == "__main__":
    unittest.main()
