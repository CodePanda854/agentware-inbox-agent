"""Tests for the audit-fix round (optimisation round 5).

Each test names the audit finding it pins:
  1. find_slot could loop forever (candidate rounded BACKWARD after a
     conflict) and the kill switch was never checked inside the loop.
  2. No cancel/reschedule intent: "Please cancel our meeting tomorrow
     at 15:00" was BOOKED as a new meeting. Body-path meetings were
     never checked for a past start.
  3. is_free ignored the buffer policy and the workday start was
     defined but never used.
  4. One bad mail (or corrupt state) killed the run with no digest.
  5. The follow-up handler drafted a hardcoded venue-quote nudge for
     any follow-up mail, and follow-up beat meeting even when the
     mail named a concrete time.
  7. Dashboard rendered trace fields unescaped; real mode could
     record a "sent" it never performed; a quoted "unsubscribe"
     footer silently archived real meeting requests; the crash
     window between booking and mark-processed could double-book.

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

from inbox_agent import classifier, killswitch  # noqa: E402
from inbox_agent.calendar_sandbox import SandboxCalendar  # noqa: E402
from inbox_agent.config import load_config  # noqa: E402
from inbox_agent.dashboard import PAGE  # noqa: E402
from inbox_agent.loop import Agent  # noqa: E402
from inbox_agent.state import State  # noqa: E402

BOOK = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Quick sync tomorrow?
Date: Fri, 27 Nov 2026 09:12:00 +0000
Message-ID: <{mid}>
Content-Type: text/plain; charset=utf-8

Hi,

Can we meet tomorrow at 10:00 for 30 minutes to plan the launch?

Alice
"""

CANCEL = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Please cancel our meeting
Date: Fri, 27 Nov 2026 10:00:00 +0000
Message-ID: <{mid}>
Content-Type: text/plain; charset=utf-8

Hi,

Please cancel our meeting tomorrow at 10:00 - something has come up.

Thanks,
Alice
"""

RESCHEDULE = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Move our sync
Date: Fri, 27 Nov 2026 10:05:00 +0000
Message-ID: <{mid}>
Content-Type: text/plain; charset=utf-8

Hi,

Please reschedule our meeting to tomorrow at 14:00 for 30 minutes.

Alice
"""


def run_files(tmp, files, run_id="run-r5", **overrides):
    seed_dir = Path(tmp) / "seed"
    seed_dir.mkdir(exist_ok=True)
    for name, text in files.items():
        (seed_dir / name).write_text(text, encoding="utf-8")
    cfg = load_config(seed_dir=seed_dir, state_dir=Path(tmp) / "state",
                      trace_dir=Path(tmp) / "traces", **overrides)
    result = Agent(cfg).run(run_id=run_id)
    traces = [json.loads(l) for l in
              (Path(tmp) / "traces" / f"{run_id}.jsonl").read_text().splitlines()]
    return cfg, result, traces


def two_phase(tmp, first_files, second_files):
    """Run once, then replace the inbox and run again on the same state."""
    cfg1, r1, _ = run_files(tmp, first_files, run_id="run-p1")
    seed_dir = Path(tmp) / "seed"
    for f in seed_dir.glob("*.eml"):
        f.unlink()
    cfg2, r2, t2 = run_files(tmp, second_files, run_id="run-p2")
    return cfg2, r1, r2, t2


class TestFindSlotTerminates(unittest.TestCase):
    def test_search_across_45_minute_booking_returns(self):
        # Audit repro: a booking ending at :45 used to send the
        # candidate backwards (17:45 -> 17:30) forever.
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(state_dir=Path(tmp))
            cal = SandboxCalendar(Path(tmp), cfg)
            cal.book("Long workshop", datetime(2026, 11, 28, 16, 0),
                     datetime(2026, 11, 28, 16, 45))
            slot = cal.find_slot(datetime(2026, 11, 28, 16, 0), 30)
            self.assertEqual(slot, datetime(2026, 11, 28, 17, 30))

    def test_kill_switch_checked_inside_find_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(state_dir=Path(tmp))
            cal = SandboxCalendar(Path(tmp), cfg)
            killswitch.trigger(cfg, "test stop")
            with self.assertRaises(killswitch.Killed):
                cal.find_slot(datetime(2026, 11, 28, 15, 0), 30)


class TestBufferAndWorkday(unittest.TestCase):
    def test_is_free_applies_buffer_on_both_sides(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(state_dir=Path(tmp))
            cal = SandboxCalendar(Path(tmp), cfg)  # seed: 15:00-16:00 busy
            # Exactly at the busy event's end: buffer says NOT free.
            self.assertFalse(cal.is_free(datetime(2026, 11, 28, 16, 0),
                                         datetime(2026, 11, 28, 16, 30)))
            self.assertTrue(cal.is_free(datetime(2026, 11, 28, 16, 30),
                                        datetime(2026, 11, 28, 17, 0)))
            # Ending exactly one buffer before the event starts: free.
            self.assertTrue(cal.is_free(datetime(2026, 11, 28, 14, 0),
                                        datetime(2026, 11, 28, 14, 30)))
            # Ending inside the buffer before the event: not free.
            self.assertFalse(cal.is_free(datetime(2026, 11, 28, 14, 15),
                                         datetime(2026, 11, 28, 14, 45)))

    def test_workday_start_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(state_dir=Path(tmp))
            cal = SandboxCalendar(Path(tmp), cfg)
            self.assertFalse(cal.is_free(datetime(2026, 11, 29, 3, 0),
                                         datetime(2026, 11, 29, 3, 30)))
            slot = cal.find_slot(datetime(2026, 11, 29, 3, 0), 30)
            self.assertEqual(slot, datetime(2026, 11, 29, 9, 0))

    def test_1600_request_books_1630_not_back_to_back(self):
        mail = BOOK.format(mid="buf@x").replace("at 10:00", "at 16:00")
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(tmp, {"01.eml": mail})
            self.assertEqual(result["counts"]["booked"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            starts = [e["start"] for e in events]
            self.assertIn("2026-11-28T16:30:00", starts)
            self.assertNotIn("2026-11-28T16:00:00", starts)

    def test_0300_request_books_at_workday_start(self):
        mail = BOOK.format(mid="early@x").replace("at 10:00", "at 03:00")
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(tmp, {"01.eml": mail})
            self.assertEqual(result["counts"]["booked"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertIn("2026-11-28T09:00:00",
                          [e["start"] for e in events])


class TestCancelReschedule(unittest.TestCase):
    def test_cancel_removes_booking_and_books_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r1, r2, t2 = two_phase(
                tmp, {"01.eml": BOOK.format(mid="b1@x")},
                {"01.eml": CANCEL.format(mid="c1@x")})
            self.assertEqual(r1["counts"]["booked"], 1)
            self.assertEqual(r2["counts"]["booked"], 0)
            self.assertEqual(r2["counts"]["replied"], 1)  # confirmation sent
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 1)  # only the seed event remains
            db = sqlite3.connect(cfg.db_path)
            n = db.execute("SELECT COUNT(*) FROM bookings").fetchone()[0]
            db.close()
            self.assertEqual(n, 0)
            self.assertTrue(any(e["tool"] == "calendar.cancel" for e in t2))

    def test_cancel_nonexistent_booking_drafts_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(
                tmp, {"01.eml": CANCEL.format(mid="c9@x")})
            self.assertEqual(result["counts"]["booked"], 0)
            self.assertEqual(result["counts"]["drafted"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 1)  # seed only
            self.assertTrue(any(e["result"] == "not-found" for e in traces))

    def test_reschedule_leaves_exactly_one_booking_at_new_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, r1, r2, t2 = two_phase(
                tmp, {"01.eml": BOOK.format(mid="b1@x")},
                {"01.eml": RESCHEDULE.format(mid="r1@x")})
            self.assertEqual(r2["counts"]["booked"], 1)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            starts = sorted(e["start"] for e in events)
            self.assertEqual(starts, ["2026-11-28T14:00:00",
                                      "2026-11-28T15:00:00"])  # new + seed
            db = sqlite3.connect(cfg.db_path)
            rows = db.execute("SELECT start FROM bookings").fetchall()
            db.close()
            self.assertEqual(rows, [("2026-11-28T14:00:00",)])

    def test_body_path_past_meeting_is_not_booked(self):
        mail = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Sync today?
Date: Sat, 28 Nov 2026 12:00:00 +0000
Message-ID: <past@x>
Content-Type: text/plain; charset=utf-8

Hi, can we meet today at 10:00 for 30 minutes?

Alice
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(tmp, {"01.eml": mail})
            self.assertEqual(result["counts"]["booked"], 0)
            self.assertEqual(result["counts"]["drafted"], 1)
            self.assertTrue(any(e["result"] == "rejected-past"
                                for e in traces))
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 1)


class TestCrashProofing(unittest.TestCase):
    def test_corrupt_calendar_is_moved_aside_and_run_completes(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "calendar.json").write_text("{not json!!")
            cfg, result, traces = run_files(
                tmp, {"01.eml": BOOK.format(mid="cc@x")})
            self.assertIsNone(result["failed"])
            self.assertEqual(result["counts"]["booked"], 1)
            self.assertTrue(list(state.glob("calendar.json.corrupt-*")))
            self.assertTrue(any(e["step"] == "state-recovery"
                                for e in traces))

    def test_corrupt_db_is_moved_aside_and_run_completes(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "agent.db").write_bytes(b"this is not sqlite at all")
            cfg, result, traces = run_files(
                tmp, {"01.eml": BOOK.format(mid="cd@x")})
            self.assertIsNone(result["failed"])
            self.assertEqual(result["counts"]["booked"], 1)
            self.assertTrue(list(state.glob("agent.db.corrupt-*")))
            self.assertTrue(any(e["step"] == "state-recovery"
                                for e in traces))

    def test_one_bad_mail_stops_run_cleanly_with_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed_dir = Path(tmp) / "seed"
            seed_dir.mkdir()
            for i in (1, 2, 3):
                (seed_dir / f"0{i}.eml").write_text(
                    BOOK.format(mid=f"m{i}@x"), encoding="utf-8")
            cfg = load_config(seed_dir=seed_dir,
                              state_dir=Path(tmp) / "state",
                              trace_dir=Path(tmp) / "traces")
            agent = Agent(cfg)
            original = agent.process
            calls = {"n": 0}

            def flaky(mail):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise RuntimeError("simulated explosion")
                return original(mail)

            agent.process = flaky
            result = agent.run(run_id="run-fail")
            self.assertIn("RuntimeError", result["failed"])
            self.assertEqual(result["counts"]["processed"], 1)
            trace_path = Path(tmp) / "traces" / "run-fail.jsonl"
            events = [json.loads(l) for l in trace_path.read_text().splitlines()]
            self.assertTrue(any(e["step"] == "failed" for e in events))
            self.assertTrue(any(e["step"] == "run_end" for e in events))
            digest = (Path(tmp) / "traces" / "run-fail.md").read_text()
            self.assertIn("FAILED", digest)


class TestFollowUpHandler(unittest.TestCase):
    def test_nudge_is_built_from_the_actual_mail(self):
        mail = """From: Bob Li <bob.li@example.com>
To: you@agentware.test
Subject: Q3 budget spreadsheet
Date: Fri, 27 Nov 2026 11:00:00 +0000
Message-ID: <fu1@x>
Content-Type: text/plain; charset=utf-8

Hi, following up on the Q3 budget spreadsheet - still waiting on
the finance numbers. Could you chase them?

Bob
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(tmp, {"01.eml": mail})
            self.assertEqual(result["counts"]["followups"], 1)
            db = sqlite3.connect(cfg.db_path)
            nudges = db.execute(
                "SELECT subject, body FROM outbox WHERE kind='nudge'").fetchall()
            notes = db.execute("SELECT note FROM followups").fetchall()
            db.close()
            self.assertEqual(len(nudges), 1)
            self.assertIn("Q3 budget spreadsheet", nudges[0][0])
            self.assertIn("Q3 budget spreadsheet", nudges[0][1])
            self.assertNotIn("venue", nudges[0][1].lower())
            self.assertIn("Q3 budget spreadsheet", notes[0][0])

    def test_follow_up_with_concrete_time_books_the_meeting(self):
        mail = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Following up on our sync
Date: Fri, 27 Nov 2026 11:30:00 +0000
Message-ID: <fu2@x>
Content-Type: text/plain; charset=utf-8

Hi, following up - can we meet tomorrow at 10:00 for 30 minutes
to plan the launch?

Alice
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(tmp, {"01.eml": mail})
            self.assertEqual(result["counts"]["booked"], 1)
            self.assertEqual(result["counts"]["followups"], 0)


class TestSmallCorrectness(unittest.TestCase):
    def test_dashboard_escapes_trace_fields_and_title_matches_script(self):
        self.assertIn("<title>Inbox Duty Agent — live monitoring</title>", PAGE)
        self.assertIn("esc(e.decision)", PAGE)
        self.assertIn("esc(s.run_id)", PAGE)

    def test_real_mode_never_records_a_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, result, traces = run_files(
                tmp, {"01.eml": BOOK.format(mid="rm@x")}, mode="musemail")
            self.assertEqual(result["counts"]["replied"], 0)
            self.assertEqual(result["counts"]["drafted"], 1)
            db = sqlite3.connect(cfg.db_path)
            statuses = db.execute("SELECT DISTINCT status FROM outbox").fetchall()
            db.close()
            self.assertEqual(statuses, [("draft",)])

    def test_quoted_unsubscribe_footer_does_not_archive_a_meeting(self):
        mail = """From: Alice Chen <alice.chen@example.com>
To: you@agentware.test
Subject: Quick sync tomorrow?
Date: Fri, 27 Nov 2026 09:12:00 +0000
Message-ID: <q1@x>
Content-Type: text/plain; charset=utf-8

Hi,

Can we meet tomorrow at 10:00 for 30 minutes to plan the launch?

Alice

-----Original Message-----
From: Weekly Digest <newsletter@example-news.com>
... promotions below the fold. Unsubscribe at any time.
"""
        cls = classifier.classify(
            "Quick sync tomorrow?",
            mail.split("\n\n", 1)[1],
            "alice.chen@example.com", datetime(2026, 11, 27, 9, 12))
        self.assertEqual(cls.kind, "meeting_request")

    def test_booking_for_message_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = State(Path(tmp))
            st.add_booking("Quick sync tomorrow — Alice Chen",
                           "2026-11-28T16:30:00", "2026-11-28T17:00:00",
                           "alice.chen@example.com", "<m@x>", "t")
            hit = st.booking_for_message("<m@x>")
            self.assertEqual(hit["start"], "2026-11-28T16:30:00")
            self.assertIsNone(st.booking_for_message("<other@x>"))
            st.close()

    def test_crash_window_reprocess_does_not_double_book(self):
        # Simulate a run that booked (at the rescheduled slot) and
        # then died before marking the mail processed: the booking
        # exists under this message id, the processed row does not.
        with tempfile.TemporaryDirectory() as tmp:
            seed_dir = Path(tmp) / "seed"
            seed_dir.mkdir()
            mail = BOOK.format(mid="cw@x").replace("at 10:00", "at 15:00")
            (seed_dir / "01.eml").write_text(mail, encoding="utf-8")
            cfg = load_config(seed_dir=seed_dir,
                              state_dir=Path(tmp) / "state",
                              trace_dir=Path(tmp) / "traces")
            agent = Agent(cfg)
            title = "Quick sync tomorrow — Alice Chen"
            ev = agent.calendar.book(title, datetime(2026, 11, 28, 16, 30),
                                     datetime(2026, 11, 28, 17, 0))
            agent.state.add_booking(title, ev["start"], ev["end"],
                                    "alice.chen@example.com", "<cw@x>",
                                    "2026-11-28T00:00:00")
            result = agent.run(run_id="run-cw")
            self.assertEqual(result["counts"]["booked"], 0)
            events = SandboxCalendar(Path(tmp) / "state", cfg).events()
            self.assertEqual(len(events), 2)  # seed + the one booking
            traces = [json.loads(l) for l in
                      (Path(tmp) / "traces" / "run-cw.jsonl").read_text().splitlines()]
            self.assertTrue(any(e["step"] == "duplicate-booking-skipped"
                                for e in traces))


if __name__ == "__main__":
    unittest.main()
