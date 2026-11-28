"""Regression tests for the Muse Mail adapter, built from the REAL CLI
payload shapes (verified 2026-11-28 against /opt/hatch/bin/muse-mail on
muse-pydj@muse.ai):

  * `messages list` wraps the array in a top-level "data" key.
  * `messages get` returns a FLAT object whose sender/recipient/body keys
    are header_from / header_to (a list) / text_body / extracted_text —
    there are no "from" / "to" / "body" keys.
  * `date` is an RFC-2822 string, not ISO-8601.

The old adapter read data["messages"], full["from"], full["body"] and
datetime.fromisoformat(date), so in real mode it silently returned an
empty inbox. These tests fail on that code and pass on the fixed adapter.
No real mailbox is touched: the CLI runner is stubbed with fixtures whose
keys and value types match the recorded payloads exactly.
"""
import sys
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from inbox_agent import mail_musemail  # noqa: E402

# Fixture: one real-shaped message object, as it appears BOTH as an item
# of the list payload and as the flat result of `messages get`.
MESSAGE = {
    "attachment_status": "AVAILABLE",
    "attachments": [],
    "bcc_addresses": [],
    "created_at": 1795749300,
    "date": "Fri, 27 Nov 2026 10:15:00 +0800",
    "delivery_status": "DELIVERED",
    "direction": "INBOUND",
    "extracted_html": "<p>Hi, can we meet tomorrow at 15:00 for 30 minutes?</p>",
    "extracted_text": "Hi, can we meet tomorrow at 15:00 for 30 minutes?",
    "forwarded_messages": [],
    "header_cc": [],
    "header_from": "alice.chen@example.com",
    "header_from_name": "Alice Chen",
    "header_reply_to": ["alice.chen@example.com"],
    "header_to": ["muse-pydj@muse.ai"],
    "html_body": "<p>Hi, can we meet tomorrow at 15:00 for 30 minutes?</p>",
    "id": "2000000000000001",
    "in_reply_to": None,
    "preview": "Hi, can we meet tomorrow at 15:00 for 30 minutes?",
    "recipient_address": "muse-pydj@muse.ai",
    "recipient_kind": "PUBLIC_ADDRESS",
    "recommended_destination": None,
    "recommended_handling": None,
    "references": [],
    "rfc_message_id": "<fixture-001@example.com>",
    "sender_authentication": {"aligned_methods": [], "verdict": "PASS"},
    "sender_relationship": None,
    "subject": "Meeting tomorrow?",
    "text_body": "Hi, can we meet tomorrow at 15:00 for 30 minutes?",
    "thread_id": "2000000000000000",
}

OUTBOUND = dict(MESSAGE, id="2000000000000002", direction="OUTBOUND",
                rfc_message_id="<fixture-002@example.com>")

LIST_PAYLOAD = {"data": [MESSAGE, OUTBOUND]}


def fake_run_factory(get_payload=None):
    def fake_run(*args):
        if args[:2] == ("messages", "list"):
            return LIST_PAYLOAD
        if args[:2] == ("messages", "get"):
            return get_payload if get_payload is not None else MESSAGE
        raise AssertionError(f"unexpected CLI call: {args}")
    return fake_run


class TestMuseMailAdapterRealShapes(unittest.TestCase):
    def _list(self, get_payload=None):
        with mock.patch.object(mail_musemail, "_run",
                               side_effect=fake_run_factory(get_payload)):
            return mail_musemail.MuseMailAdapter().list_mail()

    def test_list_reads_data_key_and_filters_outbound(self):
        mails = self._list()
        self.assertEqual(len(mails), 1)
        self.assertEqual(mails[0].ref, "2000000000000001")

    def test_get_field_mapping(self):
        mail = self._list()[0]
        self.assertEqual(mail.sender, "alice.chen@example.com")
        self.assertEqual(mail.sender_name, "Alice Chen")
        self.assertEqual(mail.to, "muse-pydj@muse.ai")
        self.assertEqual(mail.subject, "Meeting tomorrow?")
        self.assertEqual(mail.body,
                         "Hi, can we meet tomorrow at 15:00 for 30 minutes?")
        self.assertEqual(mail.message_id, "<fixture-001@example.com>")

    def test_rfc2822_date_is_parsed_not_now(self):
        mail = self._list()[0]
        self.assertEqual(mail.date, datetime(2026, 11, 27, 10, 15, 0))

    def test_body_falls_back_to_extracted_text(self):
        payload = dict(MESSAGE, text_body="")
        mail = self._list(get_payload=payload)[0]
        self.assertEqual(mail.body, MESSAGE["extracted_text"])

    def test_iso_date_still_parses_via_fallback(self):
        payload = dict(MESSAGE, date="2026-11-27T10:15:00+00:00")
        mail = self._list(get_payload=payload)[0]
        self.assertEqual(mail.date, datetime(2026, 11, 27, 10, 15, 0))


if __name__ == "__main__":
    unittest.main()
