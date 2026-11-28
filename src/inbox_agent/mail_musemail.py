"""Real-mode adapter for the project's own Muse Mail mailbox
(muse-pydj@muse.ai) via the /opt/hatch/bin/muse-mail CLI.

Milestone 1 scope: read-only listing/reading. This process never sends
mail itself — in the Muse runtime, sends are performed by a mail worker
via handoff, so in real mode the loop records would-be sends as drafts in
the outbox for that handoff. The user's Google accounts are never touched;
this adapter only ever talks to Muse Mail.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime

from .mail_sandbox import Mail

CLI = "/opt/hatch/bin/muse-mail"


def _run(*args: str) -> dict:
    out = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError(f"muse-mail {' '.join(args)} failed: {out.stderr.strip()}")
    return json.loads(out.stdout or "{}")


class MuseMailAdapter:
    def __init__(self, limit: int = 25):
        self.limit = limit

    def list_mail(self) -> list[Mail]:
        data = _run("messages", "list", "--limit", str(self.limit))
        mails: list[Mail] = []
        for item in data.get("messages", data if isinstance(data, list) else []):
            if item.get("direction") not in (None, "INBOUND"):
                continue
            full = _run("messages", "get", item["id"])
            sender = (full.get("from") or item.get("from") or "")
            addr = sender.split("<")[-1].rstrip(">").strip().lower() if "<" in sender else sender.lower()
            try:
                date = datetime.fromisoformat((full.get("date") or item.get("date")).replace("Z", "+00:00")).replace(tzinfo=None)
            except Exception:
                date = datetime.now()
            mails.append(Mail(
                message_id=full.get("rfc_message_id") or item["id"],
                sender=addr, sender_name=addr, to=full.get("to", ""),
                subject=full.get("subject", item.get("subject", "")),
                date=date, body=(full.get("body") or full.get("text") or ""),
                ref=item["id"],
            ))
        return mails
