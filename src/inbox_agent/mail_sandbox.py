"""Sandbox mail adapter: reads .eml seed files; sends go to the SQLite
outbox (status "sent" only means *handed to the sandbox outbox* — no real
mailbox is touched in sandbox mode). Archive/draft are state records.
"""
from __future__ import annotations

import email
import email.policy
from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import html_part


@dataclass
class Mail:
    message_id: str
    sender: str
    sender_name: str
    to: str
    subject: str
    date: datetime
    body: str
    ref: str  # file name in sandbox mode; stored-message id in real mode
    # Raw .ics payload when the mail carries a calendar invite
    # (text/calendar part or .ics attachment); None otherwise. Only the
    # sandbox adapter can fill this — the Muse Mail payload exposes no
    # attachment fields, so real-mode mail always has invite=None.
    invite: str | None = None
    # The text/html part split by html_part.split_html into the text a
    # reader would see and the text styled invisible. Both empty when
    # the mail has no HTML part. Only the sandbox adapter fills these —
    # the Muse Mail payload exposes no HTML part, so real-mode mail
    # always has both empty.
    html_visible: str = ""
    html_hidden: str = ""


def _addr_parts(header: str) -> tuple[str, str]:
    name, _, addr = (header or "").partition("<")
    addr = addr.rstrip(">").strip().lower()
    name = name.strip().strip('"')
    if not addr and "@" in name:  # bare address, no display name
        return name.lower(), name
    return addr, name or addr


def _part_text(part) -> str:
    """Decoded text/plain content of one MIME part.

    Mail with no declared charset and non-ASCII bytes (common for CJK mail
    written by simple tools) decodes to U+FFFD replacement characters under
    policy.default; retry those raw bytes as UTF-8 before giving up."""
    try:
        content = part.get_content()
    except Exception:
        content = ""
    if (isinstance(content, str) and "�" in content
            and part.get_content_charset() is None):
        raw = part.get_payload(decode=True) or b""
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            pass  # keep the replacement-char version; nothing better exists
    return content if isinstance(content, str) else ""


def parse_eml(path: Path) -> Mail:
    # policy.default decodes RFC 2047 headers (e.g. subjects with em-dashes)
    # into plain str and exposes get_content() for decoded bodies.
    msg = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
    addr, name = _addr_parts(str(msg.get("From", "")))
    body = ""
    invite = None
    html_raw = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            filename = (part.get_filename() or "").lower()
            if ctype == "text/plain" and not body:
                body = _part_text(part)
            elif ctype == "text/html" and not html_raw:
                html_raw = _part_text(part)
            elif invite is None and (ctype == "text/calendar"
                                     or filename.endswith(".ics")):
                invite = _part_text(part)
    elif msg.get_content_type() == "text/plain":
        body = _part_text(msg)
    elif msg.get_content_type() == "text/calendar":
        invite = _part_text(msg)
    elif msg.get_content_type() == "text/html":
        html_raw = _part_text(msg)
    if invite is not None:
        invite = invite.strip() or None
    html_visible = html_hidden = ""
    if html_raw:
        html_visible, html_hidden = html_part.split_html(html_raw)
    if not body.strip() and html_visible:
        # HTML-only mail: the visible HTML text is the body. It goes
        # through the same injection scan and classifier as any plain
        # body; the hidden text is handled separately in the loop.
        body = html_visible
    try:
        date_hdr = msg["Date"]
        if hasattr(date_hdr, "datetime") and date_hdr.datetime is not None:
            date = date_hdr.datetime.replace(tzinfo=None)
        else:
            date = parsedate_to_datetime(str(date_hdr)).replace(tzinfo=None)
    except Exception:
        date = datetime.now()
    return Mail(
        message_id=str(msg.get("Message-ID", f"<{path.name}>")).strip(),
        sender=addr, sender_name=name, to=str(msg.get("To", "")),
        subject=str(msg.get("Subject", "")), date=date, body=body.strip(),
        ref=path.name, invite=invite,
        html_visible=html_visible, html_hidden=html_hidden,
    )


class SandboxMailAdapter:
    """Read-only over the seed inbox; writes are recorded, never sent."""

    def __init__(self, seed_dir: Path):
        self.seed_dir = Path(seed_dir)

    def list_mail(self) -> list[Mail]:
        files = sorted(self.seed_dir.glob("*.eml"))
        return [parse_eml(f) for f in files]
