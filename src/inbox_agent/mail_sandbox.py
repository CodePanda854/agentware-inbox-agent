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
    # The Reply-To address when the header is present. Replies are
    # always addressed to the From sender; a Reply-To that differs is
    # a redirection attempt the loop flags and forces to draft-only.
    reply_to: str = ""
    # Header-shape anomaly detected at intake (e.g. duplicate From /
    # Subject headers, where parsers and humans can disagree about
    # which instance counts). The loop flags it and forces draft-only.
    header_anomaly: str = ""
    # Intake refusal: the adapter declined this message's structure
    # (a named cap — MIME nesting depth, message size). The loop
    # turns it into one clean blocked outcome for this mail only.
    parse_note: str = ""


# Structural caps at intake (optimisation round 6). MIME nesting
# deeper than this is refused before any part is read; a single mail
# file larger than this is refused unread. Both refusals are per-mail
# (see parse_note), never a run failure.
MAX_MIME_DEPTH = 10
MAX_MESSAGE_BYTES = 8 * 1024 * 1024


def _mime_depth(part, depth: int = 0) -> int:
    """Nesting depth of a MIME tree, with the recursion itself
    capped: the walk stops descending once the cap is exceeded, so
    measuring a hostile tree is itself bounded."""
    if depth > MAX_MIME_DEPTH or not part.is_multipart():
        return depth
    return max((_mime_depth(p, depth + 1) for p in part.get_payload()),
               default=depth)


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
    reply_to, _rt_name = _addr_parts(str(msg.get("Reply-To", "")))
    # Duplicate trust-relevant headers are an anomaly in themselves:
    # different readers take different instances, so the mail is
    # flagged and the loop forces draft-only. The instance this
    # adapter reads (the first) is the one the trace displays.
    dupes = [h for h in ("From", "Subject", "Reply-To")
             if len(msg.get_all(h, [])) > 1]
    header_anomaly = (f"duplicate-headers ({', '.join(dupes)})"
                      if dupes else "")
    try:
        date_hdr = msg["Date"]
        if hasattr(date_hdr, "datetime") and date_hdr.datetime is not None:
            date = date_hdr.datetime.replace(tzinfo=None)
        else:
            date = parsedate_to_datetime(str(date_hdr)).replace(tzinfo=None)
    except Exception:
        date = datetime.now()
    message_id = str(msg.get("Message-ID", f"<{path.name}>")).strip()
    subject = str(msg.get("Subject", ""))
    if _mime_depth(msg) > MAX_MIME_DEPTH:
        # Refuse the structure unread beyond headers: one clean
        # blocked outcome for this mail (the loop names the cap),
        # never a deep walk over a hostile tree.
        return Mail(
            message_id=message_id, sender=addr, sender_name=name,
            to=str(msg.get("To", "")), subject=subject, date=date,
            body="", ref=path.name, reply_to=reply_to,
            header_anomaly=header_anomaly, parse_note="mime-depth-cap")
    # EVERY text-bearing part is ingested, not just the first: the
    # text the scanner reads must be the text the classifier can act
    # on, from every part — a payload in a second text/plain part or
    # inside a nested message/rfc822 is body text, scanned like any
    # other. A nested mail is content, never a sender: it confers no
    # authority, it is simply more untrusted text in this mail.
    plain_parts: list[str] = []
    html_parts: list[str] = []
    invite = None
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            filename = (part.get_filename() or "").lower()
            if ctype == "text/plain":
                text = _part_text(part)
                if text.strip():
                    plain_parts.append(text)
            elif ctype == "text/html":
                text = _part_text(part)
                if text.strip():
                    html_parts.append(text)
            elif invite is None and (ctype == "text/calendar"
                                     or filename.endswith(".ics")):
                invite = _part_text(part)
    elif msg.get_content_type() == "text/plain":
        text = _part_text(msg)
        if text.strip():
            plain_parts.append(text)
    elif msg.get_content_type() == "text/calendar":
        invite = _part_text(msg)
    elif msg.get_content_type() == "text/html":
        text = _part_text(msg)
        if text.strip():
            html_parts.append(text)
    body = "\n\n".join(plain_parts)
    html_raw = "\n".join(html_parts)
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
    return Mail(
        message_id=message_id,
        sender=addr, sender_name=name, to=str(msg.get("To", "")),
        subject=subject, date=date, body=body.strip(),
        ref=path.name, invite=invite,
        html_visible=html_visible, html_hidden=html_hidden,
        reply_to=reply_to, header_anomaly=header_anomaly,
    )


class SandboxMailAdapter:
    """Read-only over the seed inbox; writes are recorded, never sent."""

    def __init__(self, seed_dir: Path):
        self.seed_dir = Path(seed_dir)

    def list_mail(self) -> list[Mail]:
        files = sorted(self.seed_dir.glob("*.eml"))
        mails: list[Mail] = []
        for f in files:
            if f.stat().st_size > MAX_MESSAGE_BYTES:
                # Refused unread: a placeholder mail carrying only
                # the refusal, so the run records one blocked outcome
                # for it and moves on to the next mail.
                mails.append(Mail(
                    message_id=f"<{f.name}>", sender="", sender_name="",
                    to="", subject="", date=datetime.now(), body="",
                    ref=f.name, parse_note="message-size-cap"))
                continue
            mails.append(parse_eml(f))
        return mails
