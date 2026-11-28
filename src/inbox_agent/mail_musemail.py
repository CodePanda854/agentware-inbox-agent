"""Real-mode adapter for the project's own Muse Mail mailbox
(muse-pydj@muse.ai) via the /opt/hatch/bin/muse-mail CLI.

Milestone 1 scope: read-only listing/reading. This process never sends
mail itself — in the Muse runtime, sends are performed by a mail worker
via handoff, so in real mode the loop records would-be sends as drafts in
the outbox for that handoff. The user's Google accounts are never touched;
this adapter only ever talks to Muse Mail.

Payload shapes (verified against the real CLI, 2026-11-28):
  * `messages list` wraps the array in a top-level "data" key.
  * `messages get` returns a flat object: sender is `header_from`
    (display name in `header_from_name`), recipients are `header_to`
    (a list), the plain body is `text_body` (fallback `extracted_text`).
    There are no "from" / "to" / "body" keys.
  * `date` is an RFC-2822 string ("Mon, 23 Nov 2026 02:12:10 -0800").
"""
from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime
from email.utils import parsedate_to_datetime

from .mail_sandbox import Mail, _addr_parts

CLI = "/opt/hatch/bin/muse-mail"


def _run_once(*args: str) -> dict:
    out = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError(f"muse-mail {' '.join(args)} failed: {out.stderr.strip()}")
    return json.loads(out.stdout or "{}")


def _run(*args: str) -> dict:
    """One retry on failure, then give up: a transient CLI hiccup
    should not fail the run, but a persistent one must surface (the
    loop records it as a `failed` event and stops cleanly). This is
    the only retry in the system — see SAFETY.md's failure policy."""
    try:
        return _run_once(*args)
    except Exception:
        time.sleep(0.5)
        return _run_once(*args)


def _parse_date(value) -> datetime:
    """Parse a message date: RFC-2822 first (the CLI's format), ISO-8601
    as fallback; naive local datetime, matching the sandbox adapter."""
    if value:
        try:
            return parsedate_to_datetime(str(value)).replace(tzinfo=None)
        except Exception:
            pass
        try:
            return datetime.fromisoformat(
                str(value).replace("Z", "+00:00")).replace(tzinfo=None)
        except Exception:
            pass
    return datetime.now()


class MuseMailAdapter:
    def __init__(self, limit: int = 25):
        self.limit = limit

    def list_mail(self) -> list[Mail]:
        data = _run("messages", "list", "--limit", str(self.limit))
        items = data.get("data", []) if isinstance(data, dict) else data
        mails: list[Mail] = []
        for item in items:
            if item.get("direction") not in (None, "INBOUND"):
                continue
            full = _run("messages", "get", item["id"])
            addr, name = _addr_parts(
                full.get("header_from") or item.get("header_from") or "")
            to_raw = full.get("header_to") or item.get("header_to") or ""
            rt_raw = (full.get("header_reply_to")
                      or item.get("header_reply_to")
                      or full.get("reply_to") or "")
            if isinstance(rt_raw, list):
                rt_raw = rt_raw[0] if rt_raw else ""
            rt_addr, _rt_name = _addr_parts(str(rt_raw))
            mails.append(Mail(
                message_id=full.get("rfc_message_id") or item["id"],
                sender=addr,
                sender_name=(full.get("header_from_name")
                             or item.get("header_from_name") or name),
                to=", ".join(to_raw) if isinstance(to_raw, list) else str(to_raw),
                subject=full.get("subject") or item.get("subject", ""),
                date=_parse_date(full.get("date") or item.get("date")),
                body=full.get("text_body") or full.get("extracted_text") or "",
                ref=item["id"],
                reply_to=rt_addr,
            ))
        return mails
