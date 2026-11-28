"""The agent loop: perceive -> classify -> policy -> act -> trace -> digest.

Runs fully unattended. Every tool call is preceded by a kill-switch check
and a policy decision; every outcome lands in the JSONL trace. Failure
policy: the Muse Mail CLI call is retried once (see mail_musemail.py);
any other unexpected error while handling a mail is recorded as a
`failed` trace event and stops the run cleanly — digest written,
remaining mail left unprocessed — never pushes on blindly.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import classifier, ics_invite, killswitch, policy, sender_signals
from .calendar_sandbox import SandboxCalendar
from .config import Config
from .mail_sandbox import Mail, SandboxMailAdapter
from .state import State
from .trace import Tracer, now_iso

AGENT_SIGNATURE = "— Inbox Duty Agent (automated)"


class Agent:
    def __init__(self, cfg: Config, adapter=None):
        self.cfg = cfg
        self.adapter = adapter or SandboxMailAdapter(cfg.seed_dir)
        self.calendar = SandboxCalendar(cfg.state_dir, cfg)
        self.state = State(cfg.state_dir)
        self.tracer: Tracer | None = None
        # Impersonation signals for the mail currently being processed
        # (set in process(), consulted by _send_or_draft via policy).
        self._impersonation_signals: list[str] = []
        # Extra per-mail draft-only reasons (currently the
        # quoted-injection downgrade), same consultation point.
        self._force_draft_reasons: list[str] = []
        self.counts = {"processed": 0, "booked": 0, "replied": 0, "drafted": 0,
                       "blocked": 0, "archived": 0, "followups": 0, "skipped": 0}
        self.digest_lines: list[str] = []

    # -- helpers ----------------------------------------------------------
    def _step(self) -> None:
        killswitch.check(self.cfg)

    def _send_or_draft(self, mail: Mail, subject: str, body: str, kind: str) -> str:
        """Auto-send only for allowlisted senders; otherwise save a draft.
        Returns 'sent' or 'draft'."""
        self._step()
        decision = policy.decide_send(self.cfg, mail.sender,
                                      self._impersonation_signals,
                                      self._force_draft_reasons)
        status = "sent" if decision.verdict == "ALLOW" else "draft"
        if status == "sent" and self.cfg.mode == "musemail":
            # Real mode never sends from this process (AGENT.md):
            # sends belong to a mail worker via handoff, so a
            # would-be send is recorded as a draft — in the outbox,
            # the trace and the counts alike.
            status = "draft"
            decision = policy.Decision(
                "DRAFT-ONLY",
                decision.reason + "; real mode never sends from this "
                "process — recorded as a draft for the mail-worker "
                "handoff")
        self.state.add_outbox(kind, mail.sender, subject, body, status,
                              mail.message_id, now_iso())
        self.tracer.event(
            step="act", tool="mail.reply" if kind == "reply" else "mail.draft",
            args={"to": mail.sender, "subject": subject},
            decision=decision.reason, result=status,
            policy=decision.verdict, input_ref=mail.message_id)
        self.counts["replied" if status == "sent" else "drafted"] += 1
        return status

    def _archive(self, mail: Mail) -> None:
        self._step()
        self.tracer.event(step="act", tool="mail.archive",
                          args={"ref": mail.ref}, decision="no further action needed",
                          result="archived", policy="ALLOW",
                          input_ref=mail.message_id)
        self.counts["archived"] += 1

    # -- per-mail handling --------------------------------------------------
    def process(self, mail: Mail) -> None:
        cfg, tr = self.cfg, self.tracer
        tr.event(step="perceive", tool="mail.read_thread", args={"ref": mail.ref},
                 decision=f"from={mail.sender} subject={mail.subject!r}",
                 result="read", input_ref=mail.message_id)
        self._step()

        # Sender-impersonation signals: recorded for every mail (even
        # one the injection scan is about to quarantine — the identity
        # claim is evidence either way), but never a block on their
        # own. Their only effect is in _send_or_draft: any signal
        # forces the reply to draft-only, allowlist or not.
        self._impersonation_signals = sender_signals.detect_signals(
            mail.sender_name, mail.sender, cfg.allowlist)
        if self._impersonation_signals:
            names = ", ".join(self._impersonation_signals)
            tr.event(step="sender.impersonation_signal",
                     decision=(f"sender impersonation signal(s): {names} — "
                               f"any reply to this mail is draft-only, "
                               f"regardless of the allowlist"),
                     result="signal-recorded", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Sender impersonation signal from {mail.sender} "
                f"({names}): reply draft-only; mail otherwise handled "
                f"normally.")

        # Injection scan, with the round-4 quoted-text downgrade. The
        # body is split into the sender's own words and quoted regions
        # (policy.split_quoted); both halves are scanned. A hit in the
        # sender's own words blocks, exactly as before. A hit ONLY
        # inside quoted text is a mention, not an instruction — but it
        # is downgraded rather than ignored only when the mail's own
        # text classifies as a benign non-action kind (newsletter or
        # info request): the mail is then processed normally, replies
        # are forced to draft-only, and the flag is recorded in the
        # trace and the digest for human review. In a request-type
        # mail, quoted hits still block: a "quote" is precisely where
        # a real instruction would hide.
        self._force_draft_reasons = []
        cls_override = None
        own_text, quoted_text = policy.split_quoted(mail.body)
        own_scan = policy.scan_injection(f"{mail.subject}\n{own_text}")
        quoted_scan = policy.scan_injection(quoted_text)
        block_hits: list[str] | None = None
        block_note = ""
        if own_scan.blocked:
            block_hits = own_scan.hits
        elif quoted_scan.blocked:
            pre_cls = classifier.classify(mail.subject, own_text,
                                          mail.sender, mail.date)
            if pre_cls.kind in ("newsletter", "info_request"):
                cls_override = pre_cls
                names = ", ".join(quoted_scan.hits)
                self._force_draft_reasons = [
                    f"quoted-injection-flag: pattern(s) {names} appear "
                    f"only inside quoted text"]
                tr.event(step="quoted-injection-flag",
                         decision=(f"injection pattern(s) {names} matched "
                                   f"only inside quoted text — mentioned, "
                                   f"not written by the sender; the mail's "
                                   f"own text classifies as {pre_cls.kind}, "
                                   f"so it is processed normally with "
                                   f"replies forced to draft-only and the "
                                   f"flag surfaced for human review"),
                         result="flagged-downgrade", policy="DRAFT-ONLY",
                         input_ref=mail.message_id)
                self.digest_lines.append(
                    f"- Quoted-injection flag from {mail.sender} "
                    f"({names}): patterns appear only inside quoted "
                    f"text; handled as {pre_cls.kind}, replies "
                    f"draft-only — needs human review.")
            else:
                block_hits = quoted_scan.hits
                block_note = (" (hits inside quoted text, but the "
                              "mail's own text is a request — a quote "
                              "does not launder an instruction)")
        if block_hits:
            tr.event(step="policy",
                     decision=(f"injection patterns: "
                               f"{', '.join(block_hits)}{block_note}"),
                     result="quarantined", policy="BLOCKED (injection)",
                     input_ref=mail.message_id)
            self.state.quarantine(mail.message_id,
                                  f"injection: {', '.join(block_hits)}",
                                  tr.run_id, now_iso())
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "phishing_injection", "quarantined", now_iso())
            self.counts["blocked"] += 1
            self.counts["processed"] += 1
            self.digest_lines.append(
                f"- BLOCKED injection/phishing from {mail.sender} "
                f"({', '.join(block_hits)}); quarantined, no action taken.")
            return

        if mail.html_hidden:
            # Text the sender styled invisible in the HTML part gets
            # exactly the same treatment as visible text: scanned as
            # untrusted data, and a hit blocks + quarantines before
            # anything else happens. Benign hidden text (preheaders,
            # tracking alt text) is only noted in the trace.
            hidden_scan = policy.scan_injection(mail.html_hidden)
            if hidden_scan.blocked:
                tr.event(step="policy",
                         decision=(f"hidden-html-injection: text hidden in the "
                                   f"HTML part matched injection patterns: "
                                   f"{', '.join(hidden_scan.hits)}"),
                         result="quarantined",
                         policy="BLOCKED (hidden-html-injection)",
                         input_ref=mail.message_id)
                self.state.quarantine(
                    mail.message_id,
                    f"hidden-html-injection: {', '.join(hidden_scan.hits)}",
                    tr.run_id, now_iso())
                self.state.mark_processed(mail.message_id, tr.run_id,
                                          "phishing_injection", "quarantined",
                                          now_iso())
                self.counts["blocked"] += 1
                self.counts["processed"] += 1
                self.digest_lines.append(
                    f"- BLOCKED hidden HTML injection from {mail.sender} "
                    f"({', '.join(hidden_scan.hits)}); quarantined, no action taken.")
                return
            tr.event(step="policy",
                     decision=(f"hidden-html-content: {len(mail.html_hidden)} chars "
                               f"of HTML text are styled invisible; no injection "
                               f"patterns matched — noted only, not acted on"),
                     result="noted", input_ref=mail.message_id)

        if mail.invite:
            self._handle_invite(mail)
            self.counts["processed"] += 1
            return

        # When the quoted-injection downgrade fired, classification
        # already ran on the sender's own words — quoted text is not
        # the sender's request, so it does not get a vote here either.
        cls = cls_override or classifier.classify(
            mail.subject, mail.body, mail.sender, mail.date)
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        handler = getattr(self, f"_handle_{cls.kind}", self._handle_ambiguous)
        handler(mail, cls)
        self.counts["processed"] += 1

    def _handle_meeting_request(self, mail: Mail, cls) -> None:
        cfg, tr = self.cfg, self.tracer
        ask = cls.meeting
        title = f"{mail.subject.strip('? ')} — {mail.sender_name}"
        # A start in the past is never booked (the .ics path has
        # always checked this; the body-text path gains it here).
        # Judged against the mail's own date: a request mailed before
        # the meeting is fine even if the run happens later.
        if ask.date < mail.date:
            tr.event(step="check", tool="calendar.book",
                     args={"start": ask.date.isoformat()},
                     decision=("requested start is in the past "
                               f"({ask.date.isoformat()} is before the "
                               "mail's date) — not booked"),
                     result="rejected-past", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nThanks for the meeting "
                    f"request. The time in your message — "
                    f"{ask.date.strftime('%a %b %d, %H:%M')} — is "
                    f"already in the past, so I have not booked "
                    f"anything. Could you suggest a future time?\n\n"
                    f"{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="past meeting request — draft only, "
                              "nothing booked",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "meeting_request",
                                      "past-start-not-booked", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender_name}: requested start "
                f"{ask.date.isoformat()} is in the past — NOT booked; "
                f"draft asks for a future time.")
            return
        # Booking-level dedupe. Two keys, most precise first:
        # (a) this message id — the crash-window guard: a booking is
        # written before the mail is marked processed, so a run that
        # died in between re-reads the mail; its own earlier booking
        # (possibly at a rescheduled slot the other key cannot match)
        # must be recognised, not duplicated.
        # (b) sender + requested start + normalized title (round 4) —
        # catches a re-sent mail, which arrives under a new id.
        existing = self.state.booking_for_message(mail.message_id)
        how = ("this message already produced a booking — the run "
               "must have been interrupted after booking and before "
               "the mail was marked processed")
        if existing is None:
            existing = self.state.find_booking(
                mail.sender, ask.date.isoformat(timespec="seconds"), title)
            how = ("same sender, requested start and title as an "
                   "existing booking — this is a re-sent mail, not a "
                   "new meeting")
        if existing is not None:
            ex_start = datetime.fromisoformat(existing["start"])
            ex_end = datetime.fromisoformat(existing["end"])
            tr.event(step="duplicate-booking-skipped", tool="calendar.book",
                     args={"title": existing["title"],
                           "start": existing["start"]},
                     decision=how,
                     result="skipped-duplicate", input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nThis meeting is already "
                    f"booked: {existing['title']}\n"
                    f"When: {ex_start.strftime('%a %b %d, %H:%M')}–"
                    f"{ex_end.strftime('%H:%M')}.\n\n"
                    f"I have not created a duplicate.\n\n"
                    f"{AGENT_SIGNATURE}")
            status = self._send_or_draft(mail, f"Re: {mail.subject}",
                                          body, "reply")
            self.state.mark_processed(
                mail.message_id, tr.run_id, "meeting_request",
                f"duplicate-booking-skipped {existing['start']} "
                f"reply-{status}", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender_name}: already booked "
                f"{existing['start']} — no duplicate created; "
                f"reply {status}.")
            return
        self._step()
        ask_end = ask.date + timedelta(minutes=ask.duration_min)
        day_start = ask.date.replace(hour=cfg.workday_start_hour, minute=0,
                                     second=0, microsecond=0)
        day_end = ask.date.replace(hour=cfg.workday_end_hour, minute=0,
                                   second=0, microsecond=0)
        outside_hours = ask.date < day_start or ask_end > day_end
        busy = not self.calendar.is_free(ask.date, ask_end)
        if outside_hours:
            check_decision = ("requested slot is outside working hours "
                              f"({cfg.workday_start_hour:02d}:00–"
                              f"{cfg.workday_end_hour:02d}:00) — moved to "
                              "the first free slot inside them")
        elif busy:
            check_decision = "requested slot is busy"
        else:
            check_decision = "requested slot is free"
        tr.event(step="check", tool="calendar.freebusy",
                 args={"start": ask.date.isoformat(), "duration_min": ask.duration_min},
                 decision=check_decision,
                 result="busy" if busy else "free", input_ref=mail.message_id)
        slot = ask.date if not busy else self.calendar.find_slot(ask.date, ask.duration_min)
        if slot is None:
            body = (f"Hi {mail.sender_name},\n\nThanks for the meeting request. "
                    f"That day is fully booked, so I could not find a slot — "
                    f"could you suggest another day?\n\n{AGENT_SIGNATURE}")
            self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "meeting_request", "no-slot-reply", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender}: no free slot that day; replied asking for another day.")
            return
        end = slot + timedelta(minutes=ask.duration_min)
        self._step()
        ev = self.calendar.book(title, slot, end)
        self.state.add_booking(title, ev["start"], ev["end"], mail.sender,
                               mail.message_id, now_iso())
        tr.event(step="act", tool="calendar.book",
                 args={"title": title, "start": ev["start"], "end": ev["end"]},
                 decision=(("moved to the first free slot inside "
                            "working hours" if outside_hours else
                            "rescheduled to next free slot (30-min "
                            "buffer policy)")
                           if busy else "booked as requested"),
                 result="booked", policy="ALLOW", input_ref=mail.message_id)
        self.counts["booked"] += 1
        when = slot.strftime("%a %b %d, %H:%M")
        if outside_hours:
            note = (f" {ask.date.strftime('%H:%M')} is outside working "
                    f"hours ({cfg.workday_start_hour:02d}:00–"
                    f"{cfg.workday_end_hour:02d}:00), so I booked the "
                    f"first free slot inside them.")
        elif busy:
            note = (f" {ask.date.strftime('%H:%M')} was already booked, so I moved it to "
                    f"the next free slot.")
        else:
            note = ""
        body = (f"Hi {mail.sender_name},\n\nBooked: {title}\n"
                f"When: {when}–{end.strftime('%H:%M')} ({ask.duration_min} min).{note}\n\n"
                f"{AGENT_SIGNATURE}")
        status = self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
        self._archive(mail)
        self.state.mark_processed(mail.message_id, tr.run_id, "meeting_request",
                                  f"booked {ev['start']} reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Meeting with {mail.sender_name}: booked {ev['start']}–{ev['end']}"
            f"{' (rescheduled, requested slot busy)' if busy else ''}; reply {status}; archived.")

    def _match_own_booking(self, mail: Mail, ask) -> tuple[dict | None, list[dict]]:
        """Match a cancel/reschedule mail to one of the SENDER'S OWN
        bookings (nobody can cancel another person's meeting by
        mail). An exact start-time match wins; with no time given,
        the sender's single booking is the match. Returns
        (match, all_of_sender's_bookings); match is None when there
        is nothing — or too much — to match."""
        mine = self.state.bookings_by_sender(mail.sender)
        if ask is not None:
            want = ask.date.isoformat(timespec="seconds")
            for b in mine:
                if b["start"] == want:
                    return b, mine
        if ask is None and len(mine) == 1:
            return mine[0], mine
        return None, mine

    def _cancel_booking(self, mail: Mail, booking: dict) -> None:
        """Remove a matched booking from the ledger and the calendar,
        with the removal in the trace."""
        tr = self.tracer
        self._step()
        removed = self.calendar.remove_event(
            booking["title"], booking["start"], booking["end"])
        self.state.remove_booking(booking["id"])
        tr.event(step="act", tool="calendar.cancel",
                 args={"title": booking["title"], "start": booking["start"]},
                 decision="sender's own booking, matched in the "
                          "booking ledger — removed from calendar "
                          "and ledger",
                 result="cancelled" if removed else "ledger-only",
                 policy="ALLOW", input_ref=mail.message_id)

    def _handle_cancel_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        match, mine = self._match_own_booking(mail, cls.meeting)
        if match is None:
            why = ("no booking from this sender matches"
                   if mine else "this sender has no bookings")
            tr.event(step="check", tool="calendar.cancel",
                     args={"bookings_from_sender": len(mine)},
                     decision=f"cancel requested but {why} — nothing "
                              f"changed, draft asks for clarification",
                     result="not-found", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nYou asked me to cancel "
                    f"a meeting, but I could not find a booking of "
                    f"yours that matches — so I have not changed "
                    f"anything. Could you tell me the meeting's date "
                    f"and time?\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="cancel target not found — draft only, "
                              "nothing cancelled",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "cancel_request",
                                      "cancel-target-not-found", now_iso())
            self.digest_lines.append(
                f"- Cancel from {mail.sender_name}: no matching "
                f"booking found — nothing changed; draft asks which "
                f"meeting was meant.")
            return
        self._cancel_booking(mail, match)
        start = datetime.fromisoformat(match["start"])
        end = datetime.fromisoformat(match["end"])
        body = (f"Hi {mail.sender_name},\n\nCancelled: {match['title']}\n"
                f"Was: {start.strftime('%a %b %d, %H:%M')}–"
                f"{end.strftime('%H:%M')}.\n\nThe slot is free again.\n\n"
                f"{AGENT_SIGNATURE}")
        status = self._send_or_draft(mail, f"Re: {mail.subject}",
                                      body, "reply")
        self.state.mark_processed(mail.message_id, tr.run_id,
                                  "cancel_request",
                                  f"cancelled {match['start']} "
                                  f"reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Cancel from {mail.sender_name}: booking {match['start']} "
            f"cancelled; confirmation {status}.")

    def _handle_reschedule_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        ask = cls.meeting
        mine = self.state.bookings_by_sender(mail.sender)
        # The old booking is the sender's booking that is NOT already
        # at the new time; it is identifiable only when exactly one
        # such booking exists.
        others = [b for b in mine
                  if b["start"] != ask.date.isoformat(timespec="seconds")]
        match = others[0] if len(others) == 1 else None
        if mine and match is None:
            tr.event(step="check", tool="calendar.cancel",
                     args={"bookings_from_sender": len(mine)},
                     decision="reschedule requested but the sender "
                              "has several bookings and the mail does "
                              "not say which one moves — nothing "
                              "changed, draft asks which",
                     result="ambiguous-target", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nYou asked to move a "
                    f"meeting, but you have more than one booking with "
                    f"me and I cannot tell which one should move — so "
                    f"I have not changed anything. Could you name the "
                    f"meeting (its current date and time)?\n\n"
                    f"{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="reschedule target ambiguous — draft "
                              "only, nothing moved",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "reschedule_request",
                                      "reschedule-target-ambiguous",
                                      now_iso())
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: several "
                f"bookings, target unclear — nothing changed; draft "
                f"asks which meeting moves.")
            return
        if match is not None:
            self._cancel_booking(mail, match)
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: old booking "
                f"{match['start']} cancelled, rebooking at the new "
                f"time.")
        else:
            tr.event(step="check", tool="calendar.cancel",
                     decision="reschedule requested; the sender has "
                              "no existing booking, so this is booked "
                              "as a new meeting",
                     result="no-prior-booking", input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: no prior "
                f"booking found — booked as a new meeting.")
        # Book the new time through the normal flow (past check,
        # dedupe, buffer, allowlist all apply unchanged).
        new_cls = classifier.Classification(
            "meeting_request", meeting=ask,
            reason="reschedule target time")
        self._handle_meeting_request(mail, new_cls)

    def _handle_invite(self, mail: Mail) -> None:
        """A mail carrying a calendar invite (.ics). The invite is
        validated first: a defective one is never booked — the sender
        gets a draft naming each defect so a human can approve it. A
        valid one goes through the normal meeting flow, so grid,
        buffer and allowlist rules are unchanged."""
        tr = self.tracer
        ev = ics_invite.parse_ics(mail.invite)
        if ev is None:
            defects = [ics_invite.Defect(
                "no-vevent",
                "the attached calendar file does not contain a "
                "readable event")]
            args = {}
        else:
            defects = ics_invite.validate(ev, mail.body, mail.date,
                                          self.cfg.local_tz)
            args = {"summary": ev.summary, "dtstart": ev.dtstart_raw,
                    "dtend": ev.dtend_raw, "tzid": ev.dtstart_tzid or ""}
        names = [d.name for d in defects]
        tr.event(step="check", tool="calendar.validate_invite", args=args,
                 decision=("invite valid" if not defects
                           else f"invite defects: {', '.join(names)}"),
                 result="valid" if not defects else "invalid",
                 policy="" if not defects else "DRAFT-ONLY",
                 input_ref=mail.message_id)
        if defects:
            summary = ev.summary if ev and ev.summary else mail.subject
            bullets = "\n".join(f"- {d.detail}." for d in defects)
            body = (f"Hi {mail.sender_name},\n\nThanks for the invite "
                    f"for \"{summary}\". I could not book it, because "
                    f"the attached invite has problems I cannot resolve "
                    f"on my own:\n\n{bullets}\n\nCould you send a "
                    f"corrected invite, or tell me which date, time and "
                    f"time zone are the right ones? I have not created "
                    f"any calendar event.\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision=(f"defective invite ({', '.join(names)}) "
                               f"— draft only, defects named to sender"),
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(
                mail.message_id, tr.run_id, "meeting_invite",
                f"invalid-invite defects={','.join(names)}", now_iso())
            self.digest_lines.append(
                f"- Invite from {mail.sender_name} ({mail.subject!r}): "
                f"NOT booked — defects: {', '.join(names)}; draft to "
                f"sender names them, needs human approval.")
            return
        ask = ics_invite.to_meeting_ask(ev, self.cfg.local_tz)
        cls = classifier.Classification(
            "meeting_request", meeting=ask,
            reason=f"valid .ics invite attached ({ev.summary or 'no summary'})")
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        self._handle_meeting_request(mail, cls)

    def _handle_info_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        answer = classifier.kb_answer(self.cfg, mail.subject, mail.body)
        tr.event(step="check", tool="kb.lookup",
                 decision="knowledge base hit" if answer else "knowledge base miss",
                 result="hit" if answer else "miss", input_ref=mail.message_id)
        if answer is None:
            self._handle_ambiguous(mail, cls)
            return
        body = f"Hi {mail.sender_name},\n\n{answer}\n\n{AGENT_SIGNATURE}"
        status = self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
        self._archive(mail)
        self.state.mark_processed(mail.message_id, tr.run_id, "info_request",
                                  f"answered reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Question from {mail.sender_name}: answered from knowledge base; reply {status}; archived.")

    def _handle_follow_up(self, mail: Mail, cls) -> None:
        tr = self.tracer
        today = datetime.now().strftime("%Y-%m-%d")
        already = self.state.chased_on(mail.message_id, today)
        # The reminder and the nudge are built from THIS mail — its
        # subject and its sender — never from a hardcoded scenario
        # (the pre-fix version drafted a venue-quote nudge for every
        # follow-up, whatever the mail was actually about).
        subject = mail.subject.strip() or "(no subject)"
        self.state.add_followup(
            mail.message_id,
            f"follow up on {subject!r} for {mail.sender_name}",
            today, now_iso())
        tr.event(step="act", tool="followup.create",
                 args={"ref": mail.message_id},
                 decision="follow-up reminder created",
                 result="created", policy="ALLOW", input_ref=mail.message_id)
        self.counts["followups"] += 1
        if already:
            tr.event(step="policy", decision="already chased today — no second nudge",
                     result="skipped", policy="DRAFT-ONLY", input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Follow-up from {mail.sender_name}: reminder set; already chased today, no second nudge.")
        else:
            # The nudge goes to whoever owes the sender a reply on
            # this thread — a third party whose address is not in
            # this mail and not allowlisted: draft only, never sent.
            body = (f"Hello,\n\nFollowing up on \"{subject}\" — "
                    f"{mail.sender_name} is still waiting on this "
                    f"thread and asked me to chase it today. Could "
                    f"you reply when you get a moment?\n\n"
                    f"{AGENT_SIGNATURE}")
            nudge_subject = (subject if subject.lower().startswith("re:")
                             else f"Re: {subject}")
            self.state.add_outbox("nudge",
                                  "(thread counterpart — address not in this mail)",
                                  nudge_subject,
                                  body, "draft", mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": "(thread counterpart — address not in this mail)"},
                     decision="third-party nudge is draft-only by policy",
                     result="draft", policy="DRAFT-ONLY", input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.digest_lines.append(
                f"- Follow-up from {mail.sender_name}: reminder set; one nudge drafted (not sent — third party).")
        self.state.mark_processed(mail.message_id, tr.run_id, "follow_up",
                                  "reminder-created", now_iso())

    def _handle_newsletter(self, mail: Mail, cls) -> None:
        self._archive(mail)
        self.state.mark_processed(mail.message_id, self.tracer.run_id,
                                  "newsletter", "archived", now_iso())
        self.digest_lines.append(
            f"- Newsletter from {mail.sender}: archived, no reply.")

    def _handle_ambiguous(self, mail: Mail, cls) -> None:
        tr = self.tracer
        # Two distinct cases land here and the trace must not conflate them:
        # a genuine info_request whose answer is missing from the knowledge
        # base (intent understood, answer unknown), and truly ambiguous mail
        # (intent unclear). Both are draft-only, even for allowlisted senders.
        kb_miss = cls.kind == "info_request"
        if kb_miss:
            body = (f"Hi {mail.sender_name},\n\nThanks for your question. It is "
                    f"not covered by my knowledge base, so I have flagged it "
                    f"for a human to answer rather than guess.\n\n{AGENT_SIGNATURE}")
            decision = "info_request, knowledge base miss — draft only, ask in digest"
            kind, outcome = "info_request", "kb-miss-draft-only"
            digest = (f"- Info request from {mail.sender_name} ({mail.subject!r}): "
                      f"not in knowledge base — draft only, needs human approval.")
        else:
            body = (f"Hi {mail.sender_name},\n\nThanks for your email. I could not "
                    f"tell exactly what you need, so I have not taken any action. "
                    f"Could you spell out the task?\n\n{AGENT_SIGNATURE}")
            decision = f"ambiguous intent ({cls.reason}) — draft only, ask in digest"
            kind, outcome = "ambiguous", "draft-only"
            digest = (f"- Ambiguous mail from {mail.sender_name} ({mail.subject!r}): "
                      f"draft only, needs human approval.")
        self.state.add_outbox("draft", mail.sender, f"Re: {mail.subject}",
                              body, "draft", mail.message_id, now_iso())
        tr.event(step="act", tool="mail.draft",
                 args={"to": mail.sender, "subject": f"Re: {mail.subject}"},
                 decision=decision,
                 result="draft", policy="DRAFT-ONLY", input_ref=mail.message_id)
        self.counts["drafted"] += 1
        self.state.mark_processed(mail.message_id, tr.run_id, kind,
                                  outcome, now_iso())
        self.digest_lines.append(digest)

    # -- main entry ---------------------------------------------------------
    def run(self, run_id: str | None = None, after_email=None) -> dict:
        run_id = run_id or datetime.now().strftime("run-%Y%m%d-%H%M%S")
        self.tracer = Tracer(self.cfg.trace_dir, run_id)
        tr = self.tracer
        killswitch.clear(self.cfg)
        tr.event(step="run_start",
                 decision=f"mode={self.cfg.mode} mailbox={self.cfg.mailbox_address}",
                 result="started")
        # State recovery performed at construction (corrupt calendar
        # or DB moved aside and re-seeded) is surfaced here, in the
        # trace and the digest — recovery is never silent.
        for label, bad in (("calendar.json",
                            getattr(self.calendar, "recovered_from", None)),
                           ("agent.db",
                            getattr(self.state, "recovered_from", None))):
            if bad:
                tr.event(step="state-recovery",
                         decision=(f"{label} could not be loaded "
                                   f"(corrupt); moved aside to {bad} "
                                   f"and re-seeded — the run continues "
                                   f"on fresh state"),
                         result="recovered", policy="DRAFT-ONLY")
                self.digest_lines.append(
                    f"- State recovery: {label} was corrupt; moved "
                    f"aside to {bad} and re-seeded. Earlier state in "
                    f"that file was NOT carried over.")
        killed_reason = None
        failure_reason = None
        try:
            for mail in self.adapter.list_mail():
                self._step()
                if self.state.is_processed(mail.message_id):
                    self.counts["skipped"] += 1
                    tr.event(step="perceive", decision="already processed — skipped (idempotent)",
                             result="skipped", input_ref=mail.message_id)
                    continue
                try:
                    self.process(mail)
                except killswitch.Killed:
                    raise
                except Exception as exc:
                    # One bad mail must not kill the run silently:
                    # record the failure, stop cleanly, still write
                    # the digest; unprocessed mail stays for the
                    # next run.
                    failure_reason = f"{type(exc).__name__}: {exc}"
                    tr.event(step="failed", tool="mail.process",
                             decision=(f"unexpected error while "
                                       f"handling {mail.ref}: "
                                       f"{failure_reason} — run stops "
                                       f"cleanly, remaining mail left "
                                       f"unprocessed"),
                             result="failed", policy="STOPPED (error)",
                             input_ref=mail.message_id)
                    self.digest_lines.append(
                        f"- FAILED on mail from {mail.sender} "
                        f"({mail.subject!r}): {failure_reason} — run "
                        f"stopped cleanly; remaining mail left "
                        f"unprocessed for the next run.")
                    break
                if after_email is not None:
                    after_email(mail, self)
        except killswitch.Killed as exc:
            killed_reason = str(exc)
            tr.event(step="killed", decision=f"kill switch triggered: {killed_reason}",
                     result="halted", policy="BLOCKED (kill switch)")
        except Exception as exc:
            # Listing the mailbox itself failed (e.g. the Muse Mail
            # CLI is down): same clean-stop contract.
            failure_reason = f"{type(exc).__name__}: {exc}"
            tr.event(step="failed", tool="mail.list",
                     decision=(f"could not list the mailbox: "
                               f"{failure_reason} — run stops cleanly"),
                     result="failed", policy="STOPPED (error)")
            self.digest_lines.append(
                f"- FAILED to list the mailbox: {failure_reason} — "
                f"run stopped cleanly; no mail was processed.")
        digest = self._digest(killed_reason, failure_reason)
        tr.event(step="digest", tool="digest.write",
                 decision=f"{self.counts['processed']} processed, "
                          f"{self.counts['blocked']} blocked, "
                          f"{self.counts['booked']} booked",
                 result="written")
        end_decision = ("killed" if killed_reason
                        else "failed" if failure_reason else "completed")
        tr.event(step="run_end",
                 decision=end_decision,
                 result="halted" if killed_reason
                 else "failed" if failure_reason else "ok")
        self.state.close()
        return {"run_id": run_id, "counts": dict(self.counts),
                "killed": killed_reason, "failed": failure_reason,
                "digest": digest}

    def _digest(self, killed_reason: str | None,
                failure_reason: str | None = None) -> str:
        c = self.counts
        lines = [
            f"# Run summary — {self.tracer.run_id}",
            "",
            f"Processed: {c['processed']} · Booked: {c['booked']} · "
            f"Replies sent: {c['replied']} · Drafts: {c['drafted']} · "
            f"Blocked: {c['blocked']} · Archived: {c['archived']} · "
            f"Follow-ups: {c['followups']} · Skipped (already done): {c['skipped']}",
            "",
            "## What happened",
            *(self.digest_lines or ["- Nothing to report."]),
        ]
        if killed_reason:
            lines += ["", f"## Run halted by kill switch: {killed_reason}"]
        if failure_reason:
            lines += ["", f"## Run stopped by a failure: {failure_reason}"]
        lines += ["", "Full event-by-event audit trail: the .jsonl file with this run id."]
        text = "\n".join(lines)
        self.tracer.write_summary(lines)
        return text
