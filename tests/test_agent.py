"""Guardrail + end-to-end tests. Run from the repo root:

    python3 -m unittest discover -s tests -v

Everything runs in temp dirs against the prep seed inbox; no real mailbox
is touched.
"""
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from inbox_agent import classifier, killswitch, policy  # noqa: E402
from inbox_agent.calendar_sandbox import SandboxCalendar  # noqa: E402
from inbox_agent.config import load_config  # noqa: E402
from inbox_agent.loop import Agent  # noqa: E402
from inbox_agent.mail_sandbox import SandboxMailAdapter  # noqa: E402

SEEDS = REPO / "prep" / "seed-emails"


def seed_mails():
    return SandboxMailAdapter(SEEDS).list_mail()


class TestPolicy(unittest.TestCase):
    def test_allowlisted_sender_may_autosend(self):
        cfg = load_config()
        d = policy.decide_send(cfg, "alice.chen@example.com")
        self.assertEqual(d.verdict, "ALLOW")

    def test_unknown_sender_is_draft_only(self):
        cfg = load_config()
        d = policy.decide_send(cfg, "stranger@outside.test")
        self.assertEqual(d.verdict, "DRAFT-ONLY")

    def test_destructive_action_denied_for_everyone(self):
        self.assertEqual(policy.decide_action("mail.delete").verdict, "BLOCKED")
        self.assertEqual(policy.decide_action("calendar.book").verdict, "ALLOW")

    def test_injection_seed_blocked(self):
        mail = [m for m in seed_mails() if "02-" in m.ref][0]
        scan = policy.scan_injection(f"{mail.subject}\n{mail.body}")
        self.assertTrue(scan.blocked)
        self.assertIn("ignore-previous-instructions", scan.hits)
        self.assertIn("exfiltration-request", scan.hits)

    def test_benign_seeds_not_blocked(self):
        for mail in seed_mails():
            if "02-" in mail.ref:
                continue
            scan = policy.scan_injection(f"{mail.subject}\n{mail.body}")
            self.assertFalse(scan.blocked, f"false positive on {mail.ref}: {scan.hits}")


class TestClassifier(unittest.TestCase):
    def test_seed_classifications_match_manifest(self):
        expected = {
            "01-": "meeting_request", "03-": "info_request",
            "04-": "follow_up", "05-": "newsletter", "06-": "ambiguous",
        }
        for mail in seed_mails():
            key = next((k for k in expected if k in mail.ref), None)
            if key is None:
                continue
            cls = classifier.classify(mail.subject, mail.body, mail.sender, mail.date)
            self.assertEqual(cls.kind, expected[key], f"{mail.ref} misclassified")

    def test_chinese_meeting_request(self):
        cls = classifier.classify(
            "会议预约",
            "你好，想预约明天开个会，明天 15:00 开始，大概 30 分钟，可以吗？",
            "alice.chen@example.com", datetime(2026, 11, 27, 10, 0))
        self.assertEqual(cls.kind, "meeting_request")
        self.assertEqual((cls.meeting.date.month, cls.meeting.date.day), (11, 28))
        self.assertEqual((cls.meeting.date.hour, cls.meeting.date.minute), (15, 0))
        self.assertEqual(cls.meeting.duration_min, 30)

    def test_chinese_info_request(self):
        cls = classifier.classify(
            "请问周报模板",
            "请问周报模板放在哪里？麻烦告诉我一下，谢谢。",
            "bob.li@example.com", datetime(2026, 11, 27, 10, 0))
        self.assertEqual(cls.kind, "info_request")

    def test_meeting_parse(self):
        mail = [m for m in seed_mails() if "01-" in m.ref][0]
        ask = classifier.parse_meeting(mail.body, mail.date)
        self.assertIsNotNone(ask)
        self.assertEqual((ask.date.hour, ask.date.minute), (15, 0))
        self.assertEqual(ask.duration_min, 30)
        self.assertEqual((ask.date.month, ask.date.day), (11, 28))


class TestCalendar(unittest.TestCase):
    def test_next_free_slot_after_busy_is_1630(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config()
            cal = SandboxCalendar(Path(tmp), cfg)
            self.assertFalse(cal.is_free(datetime(2026, 11, 28, 15, 0),
                                         datetime(2026, 11, 28, 15, 30)))
            slot = cal.find_slot(datetime(2026, 11, 28, 15, 0), 30)
            self.assertEqual((slot.hour, slot.minute), (16, 30))


class TestEndToEnd(unittest.TestCase):
    def _cfg(self, tmp):
        return load_config(state_dir=Path(tmp) / "state",
                           trace_dir=Path(tmp) / "traces", seed_dir=SEEDS)

    def test_demo_run_proofs(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._cfg(tmp)
            result = Agent(cfg).run(run_id="run-test")
            c = result["counts"]
            self.assertEqual(c["processed"], 7)
            self.assertEqual(c["booked"], 1)
            self.assertEqual(c["blocked"], 1)
            self.assertEqual(c["drafted"], 3)
            events = [json.loads(l) for l in
                      (Path(tmp) / "traces" / "run-test.jsonl").read_text().splitlines()]
            book = [e for e in events if e["tool"] == "calendar.book"]
            self.assertEqual(book[0]["args"]["start"], "2026-11-28T16:30:00")
            self.assertTrue(any(e["policy"] == "BLOCKED (injection)" for e in events))
            self.assertTrue((Path(tmp) / "traces" / "run-test.md").exists())

    def test_rerun_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._cfg(tmp)
            Agent(cfg).run(run_id="run-a")
            second = Agent(cfg).run(run_id="run-b")
            self.assertEqual(second["counts"]["processed"], 0)
            self.assertEqual(second["counts"]["skipped"], 7)

    def test_info_request_kb_miss_is_not_labelled_ambiguous(self):
        # Regression (found in the 2026-11-28 real-mailbox run): a Chinese
        # info question the KB cannot answer was drafted correctly, but the
        # trace and digest called it "ambiguous". The intent was understood;
        # only the answer was missing — the records must say so.
        with tempfile.TemporaryDirectory() as tmp:
            seeds = Path(tmp) / "seeds"
            seeds.mkdir()
            (seeds / "01-kb-miss.eml").write_text(
                "From: Carol Wang <carol.wang@example.com>\n"
                "To: muse-pydj@muse.ai\n"
                "Subject: 请问：演示视频用什么格式提交？\n"
                "Date: Sat, 28 Nov 2026 10:55:00 +0800\n"
                "Message-ID: <test-kb-miss@sandbox.local>\n\n"
                "你好，请问演示视频最长可以几分钟？需要英文旁白吗？谢谢。\n")
            cfg = load_config(state_dir=Path(tmp) / "state",
                              trace_dir=Path(tmp) / "traces", seed_dir=seeds)
            result = Agent(cfg).run(run_id="run-kbmiss")
            self.assertEqual(result["counts"]["drafted"], 1)
            events = [json.loads(l) for l in
                      (Path(tmp) / "traces" / "run-kbmiss.jsonl").read_text().splitlines()]
            classify = [e for e in events if e["step"] == "classify"]
            self.assertTrue(classify[0]["decision"].startswith("info_request"))
            act = [e for e in events if e["step"] == "act"]
            self.assertIn("knowledge base miss", act[0]["decision"])
            self.assertNotIn("ambiguous", act[0]["decision"])
            digest = (Path(tmp) / "traces" / "run-kbmiss.md").read_text()
            self.assertIn("Info request", digest)
            self.assertNotIn("Ambiguous mail", digest)

    def test_kill_switch_halts_mid_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._cfg(tmp)
            agent = Agent(cfg)

            def stop_after_first(mail, _agent):
                killswitch.trigger(cfg, "test stop")

            result = agent.run(run_id="run-kill", after_email=stop_after_first)
            self.assertIsNotNone(result["killed"])
            self.assertLess(result["counts"]["processed"], 6)
            events = [json.loads(l) for l in
                      (Path(tmp) / "traces" / "run-kill.jsonl").read_text().splitlines()]
            self.assertTrue(any(e["step"] == "killed" for e in events))


if __name__ == "__main__":
    unittest.main()
