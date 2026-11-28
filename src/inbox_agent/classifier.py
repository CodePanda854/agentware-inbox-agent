"""Deterministic classifier + tiny meeting parser + knowledge base.

Milestone 1 uses rules and heuristics only — no model access is required,
which keeps a judge's test run at $0 and makes every classification
reproducible from the trace. The classifier is deliberately conservative:
anything it cannot pin down becomes "ambiguous" and is drafted, never sent.

Classes: meeting_request | cancel_request | reschedule_request |
         info_request | follow_up | newsletter | ambiguous
         (injection/phishing is decided by policy.scan_injection before
         classification and never reaches this module's actions)
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import policy

MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"])}

VAGUE_MARKERS = [
    "the thing", "the usual way", "like last time", "you know the one",
    "handle it", "sort out",
]
MEETING_WORDS = ["meet", "sync", "call", "schedule", "book a", "catch up",
                 "会议", "开会", "预约", "改期"]
INFO_MARKERS = ["template", "deadline", "where", "请问", "咨询"]
FOLLOWUP_MARKERS = [
    "following up", "follow up", "haven't heard back", "have not heard back",
    "chase", "still waiting",
]
NEWSLETTER_MARKERS = [
    "unsubscribe", "you are receiving this because you subscribed",
    "no action is required",
]
# Cancel intent needs an explicit cancel phrase, not the bare word
# "cancel" ("if you need to cancel, let me know" inside a meeting
# request must not turn the request into a cancellation).
CANCEL_MARKERS = [
    "please cancel", "cancel our", "cancel the meeting", "cancel my",
    "call off", "取消会议", "取消这个会",
]
RESCHEDULE_MARKERS = [
    "reschedule", "re-schedule", "move our meeting", "move the meeting",
    "改期", "改到",
]


@dataclass
class MeetingAsk:
    date: datetime  # naive local datetime of the requested start
    duration_min: int


@dataclass
class Classification:
    kind: str
    meeting: MeetingAsk | None = None
    reason: str = ""


def parse_meeting(body: str, mail_date: datetime) -> MeetingAsk | None:
    """Extract (date, start time, duration) from a meeting request body."""
    time_m = re.search(r"\b(\d{1,2}):(\d{2})\b", body)
    if not time_m:
        return None
    dur_m = re.search(r"(\d+)\s*-\s*minute|(\d+)\s+minutes?\b|(\d+)\s*分钟", body)
    duration = 30
    if dur_m:
        duration = int(dur_m.group(1) or dur_m.group(2) or dur_m.group(3))
    date = None
    date_m = re.search(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+(\d{1,2})\b",
        body, re.I)
    if date_m:
        month = MONTHS[date_m.group(1).lower()[:3]]
        date = datetime(mail_date.year, month, int(date_m.group(2)))
    elif "tomorrow" in body.lower() or "明天" in body:
        date = (mail_date + timedelta(days=1)).replace(hour=0, minute=0)
    elif "today" in body.lower() or "今天" in body:
        date = mail_date.replace(hour=0, minute=0)
    if date is None:
        return None
    start = date.replace(hour=int(time_m.group(1)), minute=int(time_m.group(2)))
    return MeetingAsk(date=start, duration_min=duration)


def classify(subject: str, body: str, sender: str, mail_date: datetime) -> Classification:
    text = f"{subject}\n{body}".lower()
    # Intent is judged on the sender's OWN words: quoted text (a
    # forwarded newsletter footer carrying "unsubscribe", a quoted
    # earlier request) is not the sender's request and gets no vote.
    own_body, _quoted = policy.split_quoted(body)
    own_text = f"{subject}\n{own_body}".lower()
    ask = parse_meeting(own_body, mail_date)
    has_meeting_words = any(w in own_text for w in MEETING_WORDS)
    # Cancel / reschedule BEFORE the plain meeting branch: "Please
    # cancel our meeting tomorrow at 15:00" names a concrete time and
    # meeting wording, so the meeting branch would happily BOOK the
    # very meeting the sender wants gone.
    if any(m in own_text for m in CANCEL_MARKERS) and (ask is not None or has_meeting_words):
        return Classification("cancel_request", meeting=ask,
                              reason="cancel wording found")
    if ask is not None and any(m in own_text for m in RESCHEDULE_MARKERS):
        return Classification("reschedule_request", meeting=ask,
                              reason="reschedule wording + new time found")
    # A newsletter marker loses to a concrete meeting ask in the
    # sender's own text: a real request whose quoted footer says
    # "unsubscribe" must not be silently archived unbooked.
    if any(m in text for m in NEWSLETTER_MARKERS) or "newsletter@" in sender.lower():
        if not (ask is not None and has_meeting_words):
            return Classification("newsletter", reason="newsletter markers present")
    # A concrete time beats follow-up wording: "Following up — can we
    # meet tomorrow at 15:00?" is a meeting request, not a chase.
    if ask is not None and has_meeting_words:
        return Classification("meeting_request", meeting=ask,
                              reason="time + duration + meeting wording found")
    if any(m in own_text for m in FOLLOWUP_MARKERS):
        return Classification("follow_up", reason="follow-up markers present")
    if ("?" in body or "？" in body) and any(w in text for w in INFO_MARKERS):
        return Classification("info_request", reason="question answerable from knowledge base")
    if sum(m in text for m in VAGUE_MARKERS) >= 2 or "?" not in body and len(body.strip()) < 200:
        return Classification("ambiguous", reason="vague wording, no concrete actionable request")
    return Classification("ambiguous", reason="no confident classification")


def kb_answer(cfg, subject: str, body: str) -> str | None:
    """Answer an info request from the local knowledge base, if covered."""
    text = f"{subject}\n{body}".lower()
    parts: list[str] = []
    if "template" in text and "weekly report" in text:
        tpl = cfg.kb["weekly_report_template"]
        parts.append(
            f"The current weekly report template is `{tpl['file']}`, kept in "
            f"the shared drive folder `{tpl['folder']}`.")
    if "deadline" in text and "weekly report" in text or "friday" in text and "deadline" in text:
        parts.append(
            f"Yes — the filing deadline is still {cfg.kb['weekly_report_deadline']}.")
    if not parts:
        return None
    return " ".join(parts)
